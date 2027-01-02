package proxy

import (
	"net"
	"net/url"
	"strings"

	"github.com/lwangapatrick/zerven/v2/internal/ingress"
)

func canonicalAuthority(scheme, hostPort string) string {
	s := strings.ToLower(strings.TrimSpace(scheme))
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return ""
	}
	host := hp
	port := ""
	if h, p, err := net.SplitHostPort(hp); err == nil {
		host = h
		port = p
	} else if strings.HasPrefix(hp, "[") && strings.HasSuffix(hp, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(hp, "["), "]")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if port == "" {
		switch s {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}

func sameUpstreamAuthority(locURL, targetURL *url.URL) bool {
	if locURL == nil || targetURL == nil || locURL.Host == "" || targetURL.Host == "" {
		return false
	}
	locScheme := locURL.Scheme
	if locScheme == "" {
		// Protocol-relative redirect (`//127.0.0.1:8001/path`).
		locScheme = targetURL.Scheme
	}
	if !strings.EqualFold(locScheme, targetURL.Scheme) {
		return false
	}
	return canonicalAuthority(locScheme, locURL.Host) == canonicalAuthority(targetURL.Scheme, targetURL.Host)
}

func joinPublicPrefixAndRest(publicPrefix, rest string) string {
	cleanPrefix := strings.TrimRight(publicPrefix, "/")
	if cleanPrefix == "" {
		if rest == "" {
			return "/"
		}
		if strings.HasPrefix(rest, "/") {
			return rest
		}
		return "/" + rest
	}
	if rest == "" {
		return cleanPrefix
	}
	if rest == "/" {
		return cleanPrefix + "/"
	}
	return cleanPrefix + "/" + strings.TrimLeft(rest, "/")
}

func remapUpstreamRedirectPath(upPath, targetBasePath, publicPrefix string, stripPrefix, matchedAuthority bool) (string, bool) {
	base := strings.TrimRight(targetBasePath, "/")
	if base == "/" {
		base = ""
	}
	p := upPath
	if p == "" {
		p = "/"
	}

	if stripPrefix {
		if base != "" {
			if p == base {
				return joinPublicPrefixAndRest(publicPrefix, ""), true
			}
			if strings.HasPrefix(p, base+"/") {
				return joinPublicPrefixAndRest(publicPrefix, p[len(base):]), true
			}
			return p, matchedAuthority
		}
		if !matchedAuthority {
			// Origin-relative redirect (e.g. `Location: /dashboard` from an OAuth callback)
			// when targetURL has no base path is already in the public root namespace.
			return upPath, false
		}
		if upPath == "" {
			return joinPublicPrefixAndRest(publicPrefix, ""), true
		}
		return joinPublicPrefixAndRest(publicPrefix, p), true
	}

	if base != "" {
		if p == base {
			if strings.HasSuffix(upPath, "/") {
				return "/", true
			}
			return "/", true
		}
		if strings.HasPrefix(p, base+"/") {
			return p[len(base):], true
		}
	}
	return p, matchedAuthority
}

// RewriteUpstreamLocation performs NGINX's `proxy_redirect default` inverse coordinate
// transform on upstream 3xx/201 Location response headers.
func RewriteUpstreamLocation(rawLoc string, targetURL *url.URL, routePrefix ingress.RoutePrefix, stripPrefix bool, clientProto, clientHost string) string {
	return RewriteUpstreamLocationWithUnix(rawLoc, targetURL, false, routePrefix, stripPrefix, clientProto, clientHost)
}

// RewriteUpstreamLocationWithUnix rewrites upstream Location headers for both TCP and Unix-socket
// backends (where outbound Host was aligned to clientHost or "localhost" over plain HTTP).
func RewriteUpstreamLocationWithUnix(rawLoc string, targetURL *url.URL, isUnix bool, routePrefix ingress.RoutePrefix, stripPrefix bool, clientProto, clientHost string) string {
	if rawLoc == "" || targetURL == nil {
		return rawLoc
	}
	for i := 0; i < len(rawLoc); i++ {
		if rawLoc[i] < 0x20 || rawLoc[i] == 0x7f {
			return rawLoc
		}
	}
	locURL, err := url.Parse(rawLoc)
	if err != nil {
		return rawLoc
	}

	if locURL.Host != "" {
		matchedAuth := sameUpstreamAuthority(locURL, targetURL)
		if !matchedAuth && isUnix {
			// Unix-socket requests receive `Host: clientHost` (or "localhost") over plain HTTP.
			locScheme := locURL.Scheme
			if locScheme == "" {
				locScheme = "http"
			}
			if strings.EqualFold(locScheme, "http") || strings.EqualFold(locScheme, "https") {
				if clientHost != "" && canonicalAuthority(locScheme, locURL.Host) == canonicalAuthority(locScheme, clientHost) {
					matchedAuth = true
				} else if canonicalAuthority(locScheme, locURL.Host) == canonicalAuthority("http", "localhost") {
					matchedAuth = true
				}
			}
		}
		if !matchedAuth {
			return rawLoc
		}
		newPath, _ := remapUpstreamRedirectPath(locURL.Path, targetURL.Path, routePrefix.Clean(), stripPrefix, true)
		proto := strings.ToLower(strings.TrimSpace(clientProto))
		if proto != "http" && proto != "https" {
			proto = "http"
		}
		host := strings.TrimSpace(clientHost)
		out := *locURL
		out.Path = newPath
		out.RawPath = ""
		out.User = nil
		if host != "" {
			out.Scheme = proto
			out.Host = host
		} else {
			out.Scheme = ""
			out.Host = ""
		}
		return out.String()
	}

	if locURL.Scheme == "" && locURL.Opaque == "" && strings.HasPrefix(locURL.Path, "/") {
		newPath, changed := remapUpstreamRedirectPath(locURL.Path, targetURL.Path, routePrefix.Clean(), stripPrefix, false)
		if !changed {
			return rawLoc
		}
		out := *locURL
		out.Path = newPath
		out.RawPath = ""
		return out.String()
	}

	return rawLoc
}
