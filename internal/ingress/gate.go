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
	FoldedPath        string
	Client            ClientIdentity
	RequestID         string
	ConsumedBasicAuth bool
	releaseConn       func()
}

// Release frees any active stream concurrency slot acquired during IngressGate.Admit.
func (ir *IngressRequest) Release() {
	if ir != nil && ir.releaseConn != nil {
		ir.releaseConn()
	}
}

// IngressGate enforces zerven's single front-door admission pipeline.
type IngressGate struct {
	EnableCORS    bool
	HeaderPolicy  *httpx.HeaderPolicy
	ProxyPrefixes []RoutePrefix
	TrustProxy    bool
	TrustedNets   []*net.IPNet
	Limiter       *RateLimiter
	ConnLimiter   *ConcurrencyLimiter
	IPACL         *IPAccessControl
	AuthGuard     *BasicAuthGuard
	Rewrites      []RewriteRule
}

func (g *IngressGate) policy() *httpx.HeaderPolicy {
	if g.HeaderPolicy != nil {
		return g.HeaderPolicy
	}
	return &httpx.HeaderPolicy{EnableCORS: g.EnableCORS}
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
	pol := g.policy()
	reqID := httpx.EnsureRequestID(w, r)

	cp, err := ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		pol.Apply(w.Header(), r, "/", false)
		w.Header().Set("Cache-Control", "no-store")
		httpx.SetNote(w, "400-bad-path")
		http.Error(w, "bad request", http.StatusBadRequest)
		return nil, true
	}

	if cp.Clean() == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		httpx.WriteHealthzOKWithPolicy(w, r, pol)
		return nil, true
	}

	foldedCP := FoldPathForScopeMatch(cp.Clean())
	clientID := ResolveClientIdentity(r, g.TrustProxy, g.TrustedNets)
	httpx.SetAccessIdentity(w, clientID.ClientIP, clientID.ForwardedHost, "")

	if g.IPACL != nil && !g.IPACL.Allows(cp, clientID.ClientIP) {
		pol.Apply(w.Header(), r, foldedCP, false)
		w.Header().Set("Cache-Control", "no-store")
		httpx.SetNote(w, "403-ip-acl")
		http.Error(w, "403 forbidden", http.StatusForbidden)
		return nil, true
	}

	if g.Limiter != nil {
		allowed, remaining, retryAfter := g.Limiter.AllowIP(clientID.ClientIP)
		g.Limiter.WriteRateHeaders(w.Header(), remaining)
		if !allowed {
			pol.Apply(w.Header(), r, foldedCP, false)
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.Header().Set("Cache-Control", "no-store")
			httpx.SetNote(w, "429-ratelimit")
			http.Error(w, "429 too many requests", http.StatusTooManyRequests)
			return nil, true
		}
	}

	var releaseConn func()
	if g.ConnLimiter != nil {
		var denyStatus int
		var denyNote string
		releaseConn, denyStatus, denyNote = g.ConnLimiter.Acquire(clientID.ClientIP)
		if denyStatus != 0 {
			pol.Apply(w.Header(), r, foldedCP, false)
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Cache-Control", "no-store")
			httpx.SetNote(w, denyNote)
			if denyStatus == http.StatusTooManyRequests {
				http.Error(w, "429 too many concurrent connections", http.StatusTooManyRequests)
			} else {
				http.Error(w, "503 service busy (connection limit reached)", http.StatusServiceUnavailable)
			}
			return nil, true
		}
	}
	admitted := false
	defer func() {
		if !admitted && releaseConn != nil {
			releaseConn()
		}
	}()

	// Browser CORS preflight OPTIONS requests omit credentials by W3C Fetch spec.
	// Handle active CORS preflights directly at the edge with 204 No Content (zero body,
	// no upstream mutation, rate-limited above) before Basic Auth credential challenges.
	if r.Method == http.MethodOptions {
		preflightCP := cp
		preflightFolded := foldedCP
		if len(g.Rewrites) > 0 {
			if target, code, _, matched := EvaluateRewritesWithRule(cp.WirePath(), g.Rewrites); matched && code == 0 {
				rewrittenPath, _, _ := splitInternalRewriteTarget(target)
				if nextCP, pErr := ParseCanonicalPath(rewrittenPath, ""); pErr == nil {
					preflightCP = nextCP
					preflightFolded = FoldPathForScopeMatch(nextCP.Clean())
				}
			}
		}
		if pol.IsCORSPreflight(r, preflightFolded) {
			isProxied := MatchesAnyRoutePrefix(preflightCP, g.ProxyPrefixes)
			pol.WriteCORSPreflight(w, r, preflightFolded, isProxied)
			return nil, true
		}
	}

	consumedAuth := false
	if g.AuthGuard != nil {
		dec := g.AuthGuard.AuthorizeIngress(r, cp, clientID.ClientIP)
		if !dec.Authorized {
			if dec.TooManyRequests {
				writeBasicAuthRateLimitedWithPolicy(w, r, pol, foldedCP, dec.RetryAfterSecs)
			} else {
				writeBasicAuthChallengeWithPolicy(w, r, pol, foldedCP)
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
					pol.Apply(w.Header(), r, foldedCP, false)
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
				pol.Apply(w.Header(), r, foldedCP, true)
				http.Redirect(w, r, finalTarget, code)
				return nil, true
			}

			rewrittenPath, rewrittenQuery, hasRewrittenQuery := splitInternalRewriteTarget(target)
			nextCP, pErr := ParseCanonicalPath(rewrittenPath, "")
			if pErr != nil {
				pol.Apply(w.Header(), r, foldedCP, false)
				w.Header().Set("Cache-Control", "no-store")
				httpx.SetNote(w, "400-bad-rewrite")
				http.Error(w, "bad request", http.StatusBadRequest)
				return nil, true
			}
			nextFolded := FoldPathForScopeMatch(nextCP.Clean())
			httpx.SetNote(w, "rewrite:"+nextCP.WirePath())
			if hasRewrittenQuery {
				if r.URL.RawQuery != "" {
					r.URL.RawQuery = rewrittenQuery + "&" + r.URL.RawQuery
				} else {
					r.URL.RawQuery = rewrittenQuery
				}
			}

			if g.IPACL != nil && !g.IPACL.Allows(nextCP, clientID.ClientIP) {
				pol.Apply(w.Header(), r, nextFolded, false)
				w.Header().Set("Cache-Control", "no-store")
				httpx.SetNote(w, "403-ip-acl")
				http.Error(w, "403 forbidden", http.StatusForbidden)
				return nil, true
			}

			if g.AuthGuard != nil {
				dec := g.AuthGuard.AuthorizeIngress(r, nextCP, clientID.ClientIP)
				if !dec.Authorized {
					if dec.TooManyRequests {
						writeBasicAuthRateLimitedWithPolicy(w, r, pol, nextFolded, dec.RetryAfterSecs)
					} else {
						writeBasicAuthChallengeWithPolicy(w, r, pol, nextFolded)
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
			foldedCP = nextFolded
		}
	}

	r.URL.Path = cp.WirePath()
	r.URL.RawPath = ""

	admitted = true
	return &IngressRequest{
		Raw:               r,
		InitialPath:       initialCP,
		Path:              cp,
		FoldedPath:        foldedCP,
		Client:            clientID,
		RequestID:         reqID,
		ConsumedBasicAuth: consumedAuth,
		releaseConn:       releaseConn,
	}, false
}
