package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ReloadableRuntime wraps an active `*ServerRuntime` (and optional `*MultiCertSelector`)
// behind lock-free `atomic.Pointer`s so `SIGHUP` (`systemctl reload zerven`) swaps
// routes, virtual hosts, rate limiters, and TLS certificates while draining
// in-flight requests on the retiring runtime. Listener mode switches (plain HTTP <->
// HTTPS) are explicitly rejected on SIGHUP so a reload never silently half-applies.
type ReloadableRuntime struct {
	activeRT             atomic.Pointer[ServerRuntime]
	activeCert           atomic.Pointer[MultiCertSelector]
	tlsCheck             time.Duration
	tlsListenerActive    bool
	ephemeralHTTPSActive bool
	reloadMu             sync.Mutex
}

func checkConflictingTLSFlags(cfg Config) error {
	if !cfg.HTTPS {
		return nil
	}
	if strings.TrimSpace(cfg.TLSCert) != "" || strings.TrimSpace(cfg.TLSKey) != "" {
		return errors.New("conflicting TLS settings: cannot combine -https (ephemeral local CA) with -tls-cert/-tls-key")
	}
	for hostKey, sc := range cfg.Sites {
		if strings.TrimSpace(sc.TLSCert) != "" || strings.TrimSpace(sc.TLSKey) != "" {
			return fmt.Errorf("conflicting TLS settings: cannot combine top-level 'https: true' with site %q 'tls-cert'/'tls-key'", hostKey)
		}
	}
	return nil
}

func inspectProxySpecsPure(scope string, specs []string, strategy string) ([]string, error) {
	st := strings.ToLower(strings.TrimSpace(strategy))
	if st != "" && st != "round-robin" && st != "least-conn" {
		return nil, fmt.Errorf("%sunsupported -lb-strategy %q (expected round-robin or least-conn)", scope, strategy)
	}
	var warnings []string
	for _, rawSpec := range specs {
		spec := strings.TrimSpace(rawSpec)
		if spec == "" {
			continue
		}
		if strings.HasPrefix(spec, "strip:") {
			spec = strings.TrimSpace(strings.TrimPrefix(spec, "strip:"))
		}
		eq := strings.IndexByte(spec, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("%sinvalid -proxy rule %q (expected [strip:]/prefix/=http://host1:port[,http://host2:port])", scope, rawSpec)
		}
		prefix := strings.TrimSpace(spec[:eq])
		rp, pErr := ParseRoutePrefix(prefix)
		if pErr != nil {
			return nil, fmt.Errorf("%sproxy prefix %q: %w", scope, prefix, pErr)
		}
		targets := strings.Split(spec[eq+1:], ",")
		count := 0
		for _, rawTarget := range targets {
			rawTarget = strings.TrimSpace(rawTarget)
			if rawTarget == "" {
				continue
			}
			u, err := url.Parse(rawTarget)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, fmt.Errorf("%sinvalid proxy upstream %q for prefix %q (expected http:// or https:// host[:port])", scope, rawTarget, rp.Clean())
			}
			if u.User != nil {
				warnings = append(warnings, fmt.Sprintf("%sproxy %q upstream %s embeds URL userinfo credentials; prefer upstream service tokens or mTLS", scope, rp.Clean(), formatRedactedUpstreamLabel(u)))
			}
			if u.RawQuery != "" || u.Fragment != "" {
				warnings = append(warnings, fmt.Sprintf("%sproxy %q upstream %s includes a static query/fragment component", scope, rp.Clean(), formatRedactedUpstreamLabel(u)))
			}
			count++
		}
		if count == 0 {
			return nil, fmt.Errorf("%sproxy rule for %q has no upstream URLs", scope, rp.Clean())
		}
	}
	return warnings, nil
}

func inspectSingleSitePure(scope string, cfg Config, allowProxyOnly bool) ([]string, error) {
	if cfg.LogFormat != "" && cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		return nil, fmt.Errorf("%sinvalid log format %q (want text or json)", scope, cfg.LogFormat)
	}
	if cfg.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("%sinvalid max-body-bytes %d (must be >= 0)", scope, cfg.MaxBodyBytes)
	}

	var warnings []string

	rootless := allowProxyOnly && strings.TrimSpace(cfg.RootDir) == ""
	if err := checkRootlessSiteHasRoutes(cfg, rootless); err != nil {
		return nil, fmt.Errorf("%s%w", scope, err)
	}
	if !rootless {
		rootAbs, err := filepath.Abs(cfg.RootDir)
		if err != nil {
			return nil, fmt.Errorf("%s%w", scope, err)
		}
		info, err := os.Stat(rootAbs)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("%sroot directory %q does not exist or is not a directory", scope, rootAbs)
		}
	}

	trustedNets, err := ParseTrustedProxyNets(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("%s%w", scope, err)
	}
	if cfg.TrustProxy && len(trustedNets) == 0 {
		warnings = append(warnings, fmt.Sprintf("%strust-proxy is enabled without trusted-proxies CIDRs (trusts X-Forwarded-* from all peers)", scope))
	}

	for _, imm := range cfg.ImmutablePrefixes {
		if strings.TrimSpace(imm) == "" {
			continue
		}
		if _, err := ParseRoutePrefix(imm); err != nil {
			return nil, fmt.Errorf("%simmutable prefix %q: %w", scope, imm, err)
		}
	}

	if _, err := ParseRewriteRules(cfg.RewriteSpecs); err != nil {
		return nil, fmt.Errorf("%s%w", scope, err)
	}

	pw, err := inspectProxySpecsPure(scope, cfg.ProxyRules, cfg.LBStrategy)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, pw...)

	authGuard, err := ParseBasicAuthGuard(cfg.BasicAuthSpecs)
	if err != nil {
		return nil, fmt.Errorf("%s%w", scope, err)
	}
	if authGuard.HasLegacySHA256() {
		warnings = append(warnings, fmt.Sprintf("%sbasic-auth uses unsalted 'sha256:' digest(s); migrate to salted 600k-iter PBKDF2 via 'zerven hash-password'", scope))
	}

	if strings.TrimSpace(cfg.EnvPrefix) != "" {
		if _, err := ValidateEnvPrefixes(cfg.EnvPrefix); err != nil {
			return nil, fmt.Errorf("%s%w", scope, err)
		}
		globalVar := cfg.EnvGlobal
		if globalVar == "" {
			globalVar = "__ENV__"
		}
		if !validJSIdentRe.MatchString(globalVar) {
			return nil, fmt.Errorf("%sinvalid -env-global identifier %q", scope, globalVar)
		}
	}
	return warnings, nil
}

// InspectConfig validates a `Config` purely—without spawning background rate-limiter,
// health-check, or file-watcher goroutines—and returns any security hygiene warnings
// (which `zerven validate -strict` promotes to a non-zero CI failure).
func InspectConfig(cfg Config) ([]string, error) {
	if err := checkConflictingTLSFlags(cfg); err != nil {
		return nil, err
	}

	var warnings []string
	if len(cfg.Sites) == 0 {
		w, err := inspectSingleSitePure("", cfg, false)
		if err != nil {
			return nil, err
		}
		warnings = append(warnings, w...)
	} else {
		if cfg.LogFormat != "" && cfg.LogFormat != "text" && cfg.LogFormat != "json" {
			return nil, fmt.Errorf("invalid log format %q (want text or json)", cfg.LogFormat)
		}
		exact := make(map[string]bool, len(cfg.Sites))
		wildcards := make(map[string]bool)
		for rawHost, siteCfg := range cfg.Sites {
			if siteCfg.HTTPS {
				return nil, fmt.Errorf("site %q: 'https' is a listener-level setting and cannot be configured per site", rawHost)
			}
			if siteCfg.Watch {
				return nil, fmt.Errorf("site %q: 'watch' is a listener-level setting and cannot be configured per site", rawHost)
			}
			pattern, err := normalizeSitePattern(rawHost)
			if err != nil {
				return nil, err
			}
			if strings.HasPrefix(pattern, "*.") {
				suffix := pattern[1:]
				if wildcards[suffix] {
					return nil, fmt.Errorf("duplicate wildcard site %q", rawHost)
				}
				wildcards[suffix] = true
			} else {
				if exact[pattern] {
					return nil, fmt.Errorf("duplicate site %q", rawHost)
				}
				exact[pattern] = true
			}
			sw, sErr := inspectSingleSitePure(fmt.Sprintf("site %q: ", rawHost), siteCfg, true)
			if sErr != nil {
				return nil, sErr
			}
			warnings = append(warnings, sw...)
		}
		if strings.TrimSpace(cfg.RootDir) != "" || len(cfg.ProxyRules) > 0 {
			dw, dErr := inspectSingleSitePure("default site: ", cfg, true)
			if dErr != nil {
				return nil, dErr
			}
			warnings = append(warnings, dw...)
		}
	}

	if _, err := BuildMultiCertSelector(cfg, time.Hour); err != nil {
		return nil, err
	}
	return warnings, nil
}

// ValidateConfig verifies a `Config` (including all virtual hosts, RE2 regexes,
// upstream URLs, static root directories, trusted proxy CIDRs, and TLS certificate
// keypairs) without spawning background goroutines or binding a network listener.
func ValidateConfig(cfg Config) error {
	_, err := InspectConfig(cfg)
	return err
}

// ValidateConfigStrict runs `InspectConfig` and fails closed when any security
// warning is present (for example bare `trust-proxy: true` without `trusted-proxies`
// or legacy unsalted `sha256:` Basic Auth hashes).
func ValidateConfigStrict(cfg Config) ([]string, error) {
	warnings, err := InspectConfig(cfg)
	if err != nil {
		return warnings, err
	}
	if len(warnings) > 0 {
		return warnings, fmt.Errorf("strict validation failed with %d security warning(s): %s", len(warnings), strings.Join(warnings, "; "))
	}
	return nil, nil
}

func NewReloadableRuntime(cfg Config, tlsCheckInterval time.Duration) (*ReloadableRuntime, *MultiCertSelector, error) {
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		return nil, nil, err
	}
	sel, err := BuildMultiCertSelector(cfg, tlsCheckInterval)
	if err != nil {
		rt.Close()
		return nil, nil, err
	}
	rr := &ReloadableRuntime{
		tlsCheck:             tlsCheckInterval,
		tlsListenerActive:    sel != nil,
		ephemeralHTTPSActive: sel == nil && cfg.HTTPS,
	}
	rr.activeRT.Store(rt)
	if sel != nil {
		rr.activeCert.Store(sel)
	}
	return rr, sel, nil
}

func (rr *ReloadableRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for {
		rt := rr.activeRT.Load()
		if rt == nil {
			http.Error(w, "service shutting down", http.StatusServiceUnavailable)
			return
		}
		if !rt.tryAcquireRequest() {
			// Retiring runtime just closed while loading pointer; retry with newly swapped runtime.
			continue
		}
		defer rt.releaseRequest()
		rt.Handler.ServeHTTP(w, r)
		return
	}
}

func (rr *ReloadableRuntime) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sel := rr.activeCert.Load()
	return sel.GetCertificate(hello)
}

// Reload validates and constructs a fresh runtime + TLS selector from `nextCfg`
// before atomically swapping it in. If validation fails — or if `nextCfg` attempts
// to switch the listener between plain HTTP and HTTPS — the reload is rejected
// with an error and the active runtime continues serving uninterrupted.
func (rr *ReloadableRuntime) Reload(nextCfg Config) error {
	rr.reloadMu.Lock()
	defer rr.reloadMu.Unlock()

	nextRT, err := NewServerRuntime(nextCfg)
	if err != nil {
		return err
	}
	nextSel, err := BuildMultiCertSelector(nextCfg, rr.tlsCheck)
	if err != nil {
		nextRT.Close()
		return err
	}

	nextTLSListener := nextSel != nil
	nextEphemeral := nextSel == nil && nextCfg.HTTPS

	if nextTLSListener != rr.tlsListenerActive || nextEphemeral != rr.ephemeralHTTPSActive {
		nextRT.Close()
		return errors.New("cannot switch listener TLS mode (HTTP <-> HTTPS) via SIGHUP reload; restart the process to recreate the listener")
	}

	rr.activeCert.Store(nextSel)
	oldRT := rr.activeRT.Swap(nextRT)
	if oldRT != nil {
		go drainAndCloseRuntime(oldRT, 30*time.Second)
	}
	return nil
}

func drainAndCloseRuntime(rt *ServerRuntime, maxWait time.Duration) {
	rt.waitAndClose(maxWait)
}

func (rr *ReloadableRuntime) Close() {
	if rr == nil {
		return
	}
	if rt := rr.activeRT.Swap(nil); rt != nil {
		rt.Close()
	}
}
