package ingress

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"slices"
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

// CleanPath constructs a CanonicalPath from an already-clean internal path (such as "/index.html" or path.Join(cleanDir, "index.html")).
func CleanPath(clean string) CanonicalPath {
	if clean == "" {
		clean = "/"
	}
	return CanonicalPath{clean: path.Clean(clean)}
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

// IsMalformedOrTraversalPath reports whether (rawPath, rawEscaped) fails canonical path validation.
func IsMalformedOrTraversalPath(rawPath, rawEscaped string) bool {
	_, err := ParseCanonicalPath(rawPath, rawEscaped)
	return err != nil
}

// RoutePrefix is a canonicalized, segment-boundary URL prefix shared identically across
// BasicAuthGuard, UpstreamPool reverse proxies, and 1-year immutable asset rules.
type RoutePrefix struct {
	clean string
}

// MustRoutePrefix constructs a RoutePrefix from a known-valid constant prefix such as "/api".
func MustRoutePrefix(raw string) RoutePrefix {
	rp, err := ParseRoutePrefix(raw)
	if err != nil {
		panic(err)
	}
	return rp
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

// MatchesAnyRoutePrefix reports whether cp matches any prefix in prefixes.
func MatchesAnyRoutePrefix(cp CanonicalPath, prefixes []RoutePrefix) bool {
	for _, rp := range prefixes {
		if rp.Matches(cp) {
			return true
		}
	}
	return false
}

// IsBlockedDotPath reports whether cp contains any dot-prefixed path segment
// (such as `/.env`, `/.git/config`, or `/sub/.hidden/x`), allowing RFC 8615
// `/.well-known/...` entries unless a nested segment inside `/.well-known` starts with `.`.
func IsBlockedDotPath(cp CanonicalPath) bool {
	clean := cp.Clean()
	if clean == "/" {
		return false
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, seg := range segs {
		if i == 0 && seg == ".well-known" {
			continue
		}
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func foldRuneForScopeMatch(r rune) rune {
	if r >= utf8.RuneSelf {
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

// FoldPathForScopeMatch returns the most permissive reading of a canonical path that
// a proxied backend or a filesystem might apply, for fail-closed access-control matching only.
func FoldPathForScopeMatch(clean string) string {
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
