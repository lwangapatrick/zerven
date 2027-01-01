package ingress

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

// IngressRequest is the sealed request envelope admitted by IngressGate.
type IngressRequest struct {
	Raw               *http.Request
	InitialPath       CanonicalPath
	Path              CanonicalPath
	Client            ClientIdentity
	ConsumedBasicAuth bool
}

// IngressGate enforces zerven's single front-door admission pipeline.
type IngressGate struct {
	EnableCORS  bool
	TrustProxy  bool
	TrustedNets []*net.IPNet
	Limiter     *RateLimiter
	AuthGuard   *BasicAuthGuard
	Rewrites    []RewriteRule
}

func isSafeRedirectTarget(target string, ruleTarget string) bool {
	if target == "" || hasControlOrBackslash(target) {
		return false
	}
	ruleIsAbsolute := strings.HasPrefix(ruleTarget, "http://") || strings.HasPrefix(ruleTarget, "https://")
	if ruleIsAbsolute {
		u, err := url.Parse(target)
		return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
	}
	if strings.HasPrefix(target, "//") || !strings.HasPrefix(target, "/") {
		return false
	}
	return true
}

func splitInternalRewriteTarget(target string) (pathPart, queryPart string, hasQuery bool) {
	if qIdx := strings.IndexByte(target, '?'); qIdx >= 0 {
		return target[:qIdx], target[qIdx+1:], true
	}
	return target, "", false
}

// Admit runs the full front-door security pipeline on (w, r). When handled == true,
// IngressGate has already written the final HTTP response.
func (g *IngressGate) Admit(w http.ResponseWriter, r *http.Request) (ing *IngressRequest, handled bool) {
	cp, err := ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		httpx.SetSecurityHeaders(w.Header(), r, g.EnableCORS)
		w.Header().Set("Cache-Control", "no-store")
		httpx.SetNote(w, "400-bad-path")
		http.Error(w, "bad request", http.StatusBadRequest)
		return nil, true
	}

	if cp.Clean() == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		httpx.WriteHealthzOK(w, r, g.EnableCORS)
		return nil, true
	}

	clientID := ResolveClientIdentity(r, g.TrustProxy, g.TrustedNets)
	httpx.SetAccessIdentity(w, clientID.ClientIP, clientID.ForwardedHost, "")

	if g.Limiter != nil {
		allowed, remaining, retryAfter := g.Limiter.AllowIP(clientID.ClientIP)
		g.Limiter.WriteRateHeaders(w.Header(), remaining)
		if !allowed {
			httpx.SetSecurityHeaders(w.Header(), r, g.EnableCORS)
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.Header().Set("Cache-Control", "no-store")
			httpx.SetNote(w, "429-ratelimit")
			http.Error(w, "429 too many requests", http.StatusTooManyRequests)
			return nil, true
		}
	}

	consumedAuth := false
	if g.AuthGuard != nil {
		dec := g.AuthGuard.AuthorizeIngress(r, cp, clientID.ClientIP)
		if !dec.Authorized {
			if dec.TooManyRequests {
				writeBasicAuthRateLimited(w, r, g.EnableCORS, dec.RetryAfterSecs)
			} else {
				writeBasicAuthChallenge(w, r, g.EnableCORS)
			}
			return nil, true
		}
		if dec.MatchedScope {
			consumedAuth = true
			httpx.SetAccessIdentity(w, "", "", dec.User)
		}
	}

	initialCP := cp

	if len(g.Rewrites) > 0 {
		if target, code, ruleTarget, matched := EvaluateRewritesWithRule(cp.WirePath(), g.Rewrites); matched {
			if code != 0 {
				pathOnlyForLog, _, _ := splitInternalRewriteTarget(target)
				if !isSafeRedirectTarget(target, ruleTarget) {
					httpx.SetSecurityHeaders(w.Header(), r, g.EnableCORS)
					w.Header().Set("Cache-Control", "no-store")
					httpx.SetNote(w, "400-unsafe-redirect")
					http.Error(w, "bad request", http.StatusBadRequest)
					return nil, true
				}
				httpx.SetNote(w, fmt.Sprintf("redirect:%d->%s", code, pathOnlyForLog))
				finalTarget := target
				if r.URL.RawQuery != "" && !strings.Contains(finalTarget, "?") {
					finalTarget += "?" + r.URL.RawQuery
				}
				httpx.SetSecurityHeaders(w.Header(), r, g.EnableCORS)
				http.Redirect(w, r, finalTarget, code)
				return nil, true
			}

			rewrittenPath, rewrittenQuery, hasRewrittenQuery := splitInternalRewriteTarget(target)
			nextCP, pErr := ParseCanonicalPath(rewrittenPath, "")
			if pErr != nil {
				httpx.SetSecurityHeaders(w.Header(), r, g.EnableCORS)
				w.Header().Set("Cache-Control", "no-store")
				httpx.SetNote(w, "400-bad-rewrite")
				http.Error(w, "bad request", http.StatusBadRequest)
				return nil, true
			}
			httpx.SetNote(w, "rewrite:"+nextCP.WirePath())
			if hasRewrittenQuery {
				if r.URL.RawQuery != "" {
					r.URL.RawQuery = rewrittenQuery + "&" + r.URL.RawQuery
				} else {
					r.URL.RawQuery = rewrittenQuery
				}
			}

			if g.AuthGuard != nil {
				dec := g.AuthGuard.AuthorizeIngress(r, nextCP, clientID.ClientIP)
				if !dec.Authorized {
					if dec.TooManyRequests {
						writeBasicAuthRateLimited(w, r, g.EnableCORS, dec.RetryAfterSecs)
					} else {
						writeBasicAuthChallenge(w, r, g.EnableCORS)
					}
					return nil, true
				}
				if dec.MatchedScope {
					consumedAuth = true
					if dec.User != "" {
						httpx.SetAccessIdentity(w, "", "", dec.User)
					}
				}
			}
			cp = nextCP
		}
	}

	r.URL.Path = cp.WirePath()
	r.URL.RawPath = ""

	return &IngressRequest{
		Raw:               r,
		InitialPath:       initialCP,
		Path:              cp,
		Client:            clientID,
		ConsumedBasicAuth: consumedAuth,
	}, false
}
