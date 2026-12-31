package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// normalizeHostHeader strips an optional `:port` and trailing FQDN dot from an
// HTTP `Host` header or TLS SNI server name and lowercases it for lookup.
func normalizeHostHeader(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") {
		if splitHost, _, err := net.SplitHostPort(h); err == nil {
			h = splitHost
		} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		}
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

// normalizeSitePattern validates a `"sites"` key from `zerven.json`, allowing
// exact hostnames (`app.example.com`, `localhost`) or single-label leading
// wildcards (`*.example.com`).
func normalizeSitePattern(pattern string) (string, error) {
	p := strings.TrimSpace(strings.ToLower(pattern))
	p = strings.TrimSuffix(p, ".")
	if p == "" {
		return "", errors.New("empty site hostname in sites configuration")
	}
	if strings.Contains(p, "/") || strings.Contains(p, ":") || strings.ContainsAny(p, " \t\r\n") {
		return "", fmt.Errorf("invalid site hostname %q (must not contain scheme, path, port, or spaces)", pattern)
	}
	if strings.HasPrefix(p, "*.") {
		rest := p[2:]
		if rest == "" || strings.Contains(rest, "*") || !strings.Contains(rest, ".") || !isValidSANHostname(rest) {
			return "", fmt.Errorf("invalid wildcard site hostname %q (expected '*.domain.tld')", pattern)
		}
		return p, nil
	}
	if strings.Contains(p, "*") {
		return "", fmt.Errorf("invalid wildcard placement in site hostname %q (only leading '*.domain.tld' is supported)", pattern)
	}
	if p != "localhost" && net.ParseIP(p) == nil && !isValidSANHostname(p) {
		return "", fmt.Errorf("invalid site hostname %q", pattern)
	}
	return p, nil
}

func buildVHostRuntime(cfg Config) (*ServerRuntime, error) {
	exact := make(map[string]*ServerRuntime, len(cfg.Sites))
	wildcards := make(map[string]*ServerRuntime) // keyed by ".example.com"
	var children []*ServerRuntime

	cleanup := func() {
		for _, c := range children {
			c.Close()
		}
	}

	for rawHost, siteCfg := range cfg.Sites {
		pattern, err := normalizeSitePattern(rawHost)
		if err != nil {
			cleanup()
			return nil, err
		}
		siteCfg.Sites = nil
		rt, err := buildSingleSiteRuntime(siteCfg, true)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("site %q: %w", rawHost, err)
		}
		children = append(children, rt)
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:]
			if _, dup := wildcards[suffix]; dup {
				cleanup()
				return nil, fmt.Errorf("duplicate wildcard site %q", rawHost)
			}
			wildcards[suffix] = rt
		} else {
			if _, dup := exact[pattern]; dup {
				cleanup()
				return nil, fmt.Errorf("duplicate site %q", rawHost)
			}
			exact[pattern] = rt
		}
	}

	var fallback *ServerRuntime
	if strings.TrimSpace(cfg.RootDir) != "" || len(cfg.ProxyRules) > 0 {
		fbCfg := cfg
		fbCfg.Sites = nil
		rt, err := buildSingleSiteRuntime(fbCfg, true)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("default site: %w", err)
		}
		fallback = rt
		children = append(children, rt)
	}

	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := normalizeHostHeader(r.Host)
		if rt, ok := exact[host]; ok {
			rt.Handler.ServeHTTP(w, r)
			return
		}
		if dot := strings.IndexByte(host, '.'); dot > 0 {
			if rt, ok := wildcards[host[dot:]]; ok {
				rt.Handler.ServeHTTP(w, r)
				return
			}
		}
		if fallback != nil {
			fallback.Handler.ServeHTTP(w, r)
			return
		}
		// Keep container / systemd `/healthz` probes green even when only named vhosts exist.
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/healthz" {
			setSecurityHeaders(w.Header(), r, cfg.EnableCORS)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "ok\n")
			}
			return
		}
		setSecurityHeaders(w.Header(), r, cfg.EnableCORS)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "421 misdirected request (unconfigured host)", http.StatusMisdirectedRequest)
	})

	return &ServerRuntime{
		Handler:  router,
		children: children,
	}, nil
}
