package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CanonicalPath is a sealed, parse-once representation of a validated HTTP URL path.
// Downstream subsystems (BasicAuthGuard, RateLimiter, RewriteRules, UpstreamPool,
// and static filesystem resolution) accept CanonicalPath rather than raw strings,
// guaranteeing at compile time that `//`, `/./`, `%2F`, `\`, NUL, control characters,
// and single- or multi-encoded `..` traversal segments cannot create parser differentials.
type CanonicalPath struct {
	clean         string
	trailingSlash bool
}

// Clean returns the normalized, single-slash, non-trailing-slash path (e.g. "/admin/secret.txt" or "/").
func (cp CanonicalPath) Clean() string {
	if cp.clean == "" {
		return "/"
	}
	return cp.clean
}

// WirePath returns Clean() while preserving a single trailing slash for non-root directory/API paths
// (e.g. "/docs/" when the caller requested "/docs/" or "//docs//").
func (cp CanonicalPath) WirePath() string {
	c := cp.Clean()
	if cp.trailingSlash && c != "/" {
		return c + "/"
	}
	return c
}

// HasTrailingSlash reports whether a non-root request path ended with '/'.
func (cp CanonicalPath) HasTrailingSlash() bool {
	return cp.trailingSlash && cp.Clean() != "/"
}

func fromHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func validateStrictPercentEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) {
			return false
		}
		if _, ok1 := fromHexNibble(s[i+1]); !ok1 {
			return false
		}
		if _, ok2 := fromHexNibble(s[i+2]); !ok2 {
			return false
		}
		i += 2
	}
	return true
}

func decodePercentLenientOnce(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexNibble(s[i+1])
			lo, ok2 := fromHexNibble(s[i+2])
			if ok1 && ok2 {
				sb.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func hasControlOrBackslash(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
	}
	return false
}

func hasEncodedSeparatorOrNull(s string) bool {
	if strings.IndexByte(s, '%') < 0 {
		return false
	}
	lower := strings.ToLower(s)
	return strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00")
}

func hasDotDotPathSegment(p string) bool {
	for len(p) > 0 {
		var seg string
		if idx := strings.IndexByte(p, '/'); idx >= 0 {
			seg = p[:idx]
			p = p[idx+1:]
		} else {
			seg = p
			p = ""
		}
		if seg == ".." ||
			strings.EqualFold(seg, "%2e%2e") ||
			strings.EqualFold(seg, ".%2e") ||
			strings.EqualFold(seg, "%2e.") {
			return true
		}
	}
	return false
}

// ParseCanonicalPath validates and normalizes an incoming HTTP path once at the front door.
// It rejects control characters, NUL bytes, backslashes, encoded path separators (`%2F`, `%5C`),
// malformed wire percent-escapes, and literal or single-/multi-encoded `..` traversal segments,
// then collapses duplicate slashes (`//`) and dot segments (`/./`) into a single canonical path.
func ParseCanonicalPath(rawPath, escapedPath string) (CanonicalPath, error) {
	if hasControlOrBackslash(rawPath) || hasEncodedSeparatorOrNull(rawPath) || hasDotDotPathSegment(rawPath) {
		return CanonicalPath{}, errors.New("malformed or traversal request path")
	}
	if escapedPath != "" {
		if !validateStrictPercentEscapes(escapedPath) ||
			hasControlOrBackslash(escapedPath) ||
			hasEncodedSeparatorOrNull(escapedPath) ||
			hasDotDotPathSegment(escapedPath) {
			return CanonicalPath{}, errors.New("malformed or encoded-separator request path")
		}
	}

	// Inspect up to 3 progressive percent-decoding passes on rawPath so mixed/double-encoded
	// payloads like `/%252e.%252fadmin` or `/%252e%252e/admin` are rejected at ingress with 400
	// while legitimate filenames containing literal '%' (e.g. `/report-50%-off.pdf`) remain valid.
	cur := rawPath
	for pass := 0; pass < 3 && strings.IndexByte(cur, '%') >= 0; pass++ {
		if hasEncodedSeparatorOrNull(cur) {
			return CanonicalPath{}, errors.New("encoded path separator or null byte")
		}
		next := decodePercentLenientOnce(cur)
		if hasControlOrBackslash(next) || hasDotDotPathSegment(next) {
			return CanonicalPath{}, errors.New("encoded traversal or control byte in path")
		}
		if next == cur {
			break
		}
		cur = next
	}

	withSlash := rawPath
	if withSlash == "" {
		withSlash = "/"
	} else if !strings.HasPrefix(withSlash, "/") {
		withSlash = "/" + withSlash
	}
	clean := path.Clean(withSlash)
	trailing := clean != "/" && strings.HasSuffix(withSlash, "/")
	return CanonicalPath{
		clean:         clean,
		trailingSlash: trailing,
	}, nil
}

// isMalformedOrTraversalPath retains compatibility for callers/fuzzers testing path rejection directly.
func isMalformedOrTraversalPath(rawPath, rawEscaped string) bool {
	_, err := ParseCanonicalPath(rawPath, rawEscaped)
	return err != nil
}

// RoutePrefix is a canonicalized, segment-boundary URL prefix shared identically across
// BasicAuthGuard, UpstreamPool reverse proxies, and 1-year immutable asset rules.
// Because all three subsystems match via RoutePrefix.Matches(CanonicalPath), `/api`
// matches `/api` and `/api/...` everywhere and never `/apixyz` anywhere.
type RoutePrefix struct {
	clean string
}

// ParseRoutePrefix canonicalizes and validates a configured URL prefix (e.g. `/api/`, `/admin`, `/`).
func ParseRoutePrefix(raw string) (RoutePrefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return RoutePrefix{}, errors.New("route prefix must not be empty")
	}
	if !strings.HasPrefix(s, "/") {
		return RoutePrefix{}, fmt.Errorf("route prefix %q must start with '/'", raw)
	}
	if strings.ContainsAny(s, "?#") {
		return RoutePrefix{}, fmt.Errorf("route prefix %q must not contain query or fragment", raw)
	}
	cp, err := ParseCanonicalPath(s, "")
	if err != nil {
		return RoutePrefix{}, fmt.Errorf("invalid route prefix %q: %w", raw, err)
	}
	return RoutePrefix{clean: cp.Clean()}, nil
}

// Clean returns the canonical prefix string ("/" or "/segment...").
func (rp RoutePrefix) Clean() string {
	if rp.clean == "" {
		return "/"
	}
	return rp.clean
}

// Matches reports whether cp falls within rp on an exact path-segment boundary.
func (rp RoutePrefix) Matches(cp CanonicalPath) bool {
	p := rp.Clean()
	if p == "/" {
		return true
	}
	c := cp.Clean()
	return c == p || strings.HasPrefix(c, p+"/")
}

// Strip removes rp from cp, preserving cp's trailing slash for downstream upstreams.
func (rp RoutePrefix) Strip(cp CanonicalPath) string {
	p := rp.Clean()
	w := cp.WirePath()
	if p == "/" {
		return w
	}
	if cp.Clean() == p {
		return "/"
	}
	if strings.HasPrefix(w, p+"/") {
		rest := w[len(p):]
		if rest == "" {
			return "/"
		}
		return rest
	}
	return w
}

func foldRuneForScopeMatch(r rune) rune {
	if r >= utf8.RuneSelf {
		// Smallest member of the simple case-folding orbit, so that e.g. the Kelvin
		// sign (U+212A) and long s (U+017F) land on the same rune as `k` and `s`.
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < least {
				least = f
			}
		}
		r = least
	}
	if r >= 'A' && r <= 'Z' {
		r += 'a' - 'A'
	}
	return r
}

// foldPathForScopeMatch returns the most permissive reading of a canonical path that
// a proxied backend or a filesystem might apply, for fail-closed access-control
// matching only (the request itself is forwarded unchanged):
//   - `;params` are dropped from every segment (Tomcat, Jetty and Spring ignore them),
//     which turns `..;` into `..` and resolves it as those servers would;
//   - letters are case-folded (case-insensitive routers and filesystems).
func foldPathForScopeMatch(clean string) string {
	plain := true
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if c == ';' || (c >= 'A' && c <= 'Z') || c >= utf8.RuneSelf {
			plain = false
			break
		}
	}
	if plain {
		return clean
	}
	segs := strings.Split(clean, "/")
	for i, seg := range segs {
		if semi := strings.IndexByte(seg, ';'); semi >= 0 {
			seg = seg[:semi]
		}
		segs[i] = strings.Map(foldRuneForScopeMatch, seg)
	}
	return path.Clean("/" + strings.Join(segs, "/"))
}

// SortByRoutePrefixDesc sorts items longest-prefix-first (most specific segment prefix wins),
// preserving original configuration order for equal-length prefixes.
func SortByRoutePrefixDesc[T any](items []T, get func(T) RoutePrefix) {
	slices.SortStableFunc(items, func(a, b T) int {
		return cmp.Compare(len(get(b).Clean()), len(get(a).Clean()))
	})
}

// ClientIdentity holds the single canonical client IP and sanitized forwarding metadata
// resolved once at ingress and shared identically between RateLimiter and ReverseProxy.
type ClientIdentity struct {
	ClientIP       string
	PeerIP         string
	PeerTrusted    bool
	ForwardedFor   string
	ForwardedHost  string
	ForwardedProto string
}

func parseIPTokenStripPort(raw string) (net.IP, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	host := peerHostFromRemoteAddr(s)
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, false
	}
	return ip, true
}

func sanitizeSingleForwardedToken(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return ""
		}
	}
	return s
}

// ResolveClientIdentity derives ClientIP, X-Forwarded-For, X-Forwarded-Host, and
// X-Forwarded-Proto once at the front door, folding all X-Forwarded-For header lines
// identically to net/http/httputil so multi-header XFF smuggling cannot desynchronize
// rate limiting from upstream reverse proxying.
func ResolveClientIdentity(r *http.Request, trustAll bool, trustedNets []*net.IPNet) ClientIdentity {
	peerHost := peerHostFromRemoteAddr(r.RemoteAddr)
	if parsedPeer, ok := parseIPTokenStripPort(peerHost); ok {
		peerHost = parsedPeer.String()
	}
	peerTrusted := isTrustedProxyPeer(r.RemoteAddr, trustAll, trustedNets)

	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	host := sanitizeSingleForwardedToken(r.Host)

	id := ClientIdentity{
		ClientIP:       peerHost,
		PeerIP:         peerHost,
		PeerTrusted:    peerTrusted,
		ForwardedFor:   peerHost,
		ForwardedHost:  host,
		ForwardedProto: proto,
	}
	if !peerTrusted {
		return id
	}

	// Fold every X-Forwarded-For header line in wire order (preventing multi-header split bypasses).
	var validHops []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(line, ",") {
			if ip, ok := parseIPTokenStripPort(part); ok {
				validHops = append(validHops, ip.String())
			}
		}
	}

	resolvedFromHeader := false
	if len(validHops) > 0 {
		if len(trustedNets) > 0 {
			for i := len(validHops) - 1; i >= 0; i-- {
				if !isTrustedProxyPeer(validHops[i], false, trustedNets) {
					id.ClientIP = validHops[i]
					resolvedFromHeader = true
					break
				}
			}
			if !resolvedFromHeader {
				id.ClientIP = validHops[0]
				resolvedFromHeader = true
			}
		} else {
			id.ClientIP = validHops[0]
			resolvedFromHeader = true
		}
	}
	if !resolvedFromHeader {
		if xriIP, ok := parseIPTokenStripPort(r.Header.Get("X-Real-IP")); ok {
			id.ClientIP = xriIP.String()
		}
	}

	chain := append([]string(nil), validHops...)
	if len(chain) == 0 && id.ClientIP != "" && id.ClientIP != peerHost {
		chain = append(chain, id.ClientIP)
	}
	if peerHost != "" {
		chain = append(chain, peerHost)
	}
	id.ForwardedFor = strings.Join(chain, ", ")

	if priorHost := sanitizeSingleForwardedToken(r.Header.Get("X-Forwarded-Host")); priorHost != "" {
		id.ForwardedHost = priorHost
	}
	if priorProto := strings.ToLower(sanitizeSingleForwardedToken(r.Header.Get("X-Forwarded-Proto"))); priorProto == "http" || priorProto == "https" {
		id.ForwardedProto = priorProto
	}
	return id
}

// IngressRequest is the sealed request envelope admitted by IngressGate.
// Every downstream handler (reverse proxy, static file server, SPA fallback, directory
// listing) receives *IngressRequest rather than raw strings, making it impossible at
// compile time to serve or proxy a route without canonicalization, identity resolution,
// rate limiting, rewrite validation, and pre/post-rewrite Basic Auth checks.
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

func writeHealthzOK(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	setSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	setNote(w, "healthz")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok\n")
	}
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
	// Relative redirect rules must NEVER emit protocol-relative `//evil.com` or scheme-injected `https://evil.com` open redirects.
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
// IngressGate has already written the final HTTP response (200 /healthz, 3xx redirect,
// 400 bad path/open-redirect, 401 Basic Auth challenge, or 429 rate limit).
func (g *IngressGate) Admit(w http.ResponseWriter, r *http.Request) (ing *IngressRequest, handled bool) {
	cp, err := ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		setSecurityHeaders(w.Header(), r, g.EnableCORS)
		w.Header().Set("Cache-Control", "no-store")
		setNote(w, "400-bad-path")
		http.Error(w, "bad request", http.StatusBadRequest)
		return nil, true
	}

	// Built-in /healthz probe short-circuits before rewrites/auth so /healthz cannot
	// be rewritten into a protected route or lock out container healthchecks.
	if cp.Clean() == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		writeHealthzOK(w, r, g.EnableCORS)
		return nil, true
	}

	clientID := ResolveClientIdentity(r, g.TrustProxy, g.TrustedNets)
	setAccessIdentity(w, clientID.ClientIP, clientID.ForwardedHost, "")

	// 1. Per-IP token-bucket rate limiter (keyed on canonical ClientIdentity.ClientIP)
	if g.Limiter != nil {
		allowed, remaining, retryAfter := g.Limiter.AllowIP(clientID.ClientIP)
		g.Limiter.WriteRateHeaders(w.Header(), remaining)
		if !allowed {
			setSecurityHeaders(w.Header(), r, g.EnableCORS)
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.Header().Set("Cache-Control", "no-store")
			setNote(w, "429-ratelimit")
			http.Error(w, "429 too many requests", http.StatusTooManyRequests)
			return nil, true
		}
	}

	consumedAuth := false
	// 2. Pre-rewrite HTTP Basic Auth check against CanonicalPath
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
			setAccessIdentity(w, "", "", dec.User)
		}
	}

	initialCP := cp

	// 3. Single-pass RE2 rewrite / redirect evaluation on canonical WirePath
	if len(g.Rewrites) > 0 {
		if target, code, ruleTarget, matched := EvaluateRewritesWithRule(cp.WirePath(), g.Rewrites); matched {
			if code != 0 {
				pathOnlyForLog, _, _ := splitInternalRewriteTarget(target)
				if !isSafeRedirectTarget(target, ruleTarget) {
					setSecurityHeaders(w.Header(), r, g.EnableCORS)
					w.Header().Set("Cache-Control", "no-store")
					setNote(w, "400-unsafe-redirect")
					http.Error(w, "bad request", http.StatusBadRequest)
					return nil, true
				}
				// Record redirect note BEFORE appending query parameters so OAuth ?code= / tokens never enter stderr logs.
				setNote(w, fmt.Sprintf("redirect:%d->%s", code, pathOnlyForLog))
				finalTarget := target
				if r.URL.RawQuery != "" && !strings.Contains(finalTarget, "?") {
					finalTarget += "?" + r.URL.RawQuery
				}
				setSecurityHeaders(w.Header(), r, g.EnableCORS)
				http.Redirect(w, r, finalTarget, code)
				return nil, true
			}

			rewrittenPath, rewrittenQuery, hasRewrittenQuery := splitInternalRewriteTarget(target)
			nextCP, pErr := ParseCanonicalPath(rewrittenPath, "")
			if pErr != nil {
				setSecurityHeaders(w.Header(), r, g.EnableCORS)
				w.Header().Set("Cache-Control", "no-store")
				setNote(w, "400-bad-rewrite")
				http.Error(w, "bad request", http.StatusBadRequest)
				return nil, true
			}
			setNote(w, "rewrite:"+nextCP.WirePath())
			if hasRewrittenQuery {
				if r.URL.RawQuery != "" {
					r.URL.RawQuery = rewrittenQuery + "&" + r.URL.RawQuery
				} else {
					r.URL.RawQuery = rewrittenQuery
				}
			}

			// Re-verify Basic Auth on the rewritten destination so public URLs can never rewrite into protected scopes unchecked.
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
						setAccessIdentity(w, "", "", dec.User)
					}
				}
			}
			cp = nextCP
		}
	}

	// Normalize r.URL to the admitted canonical path so downstream ReverseProxy / ServeContent
	// see the exact same canonical path that RateLimiter and BasicAuthGuard authorized.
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
