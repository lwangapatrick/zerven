package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
)

// BuiltinMIMETypes maps lowercase file extensions to standard Content-Type headers.
var BuiltinMIMETypes = map[string]string{
	".avif":        "image/avif",
	".css":         "text/css; charset=utf-8",
	".csv":         "text/csv; charset=utf-8",
	".gif":         "image/gif",
	".htm":         "text/html; charset=utf-8",
	".html":        "text/html; charset=utf-8",
	".ico":         "image/x-icon",
	".jpeg":        "image/jpeg",
	".jpg":         "image/jpeg",
	".js":          "text/javascript; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".md":          "text/markdown; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".mp4":         "video/mp4",
	".otf":         "font/otf",
	".pdf":         "application/pdf",
	".png":         "image/png",
	".svg":         "image/svg+xml",
	".ttf":         "font/ttf",
	".txt":         "text/plain; charset=utf-8",
	".wasm":        "application/wasm",
	".webm":        "video/webm",
	".webmanifest": "application/manifest+json; charset=utf-8",
	".webp":        "image/webp",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".xml":         "application/xml; charset=utf-8",
}

// CompressibleExts identifies text-based asset extensions eligible for gzip/br/zstd.
var CompressibleExts = map[string]bool{
	".css":         true,
	".csv":         true,
	".htm":         true,
	".html":        true,
	".js":          true,
	".json":        true,
	".map":         true,
	".md":          true,
	".mjs":         true,
	".svg":         true,
	".txt":         true,
	".webmanifest": true,
	".xml":         true,
}

const (
	defaultPermissionsPolicy = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
	defaultHSTSValue         = "max-age=63072000; includeSubDomains"
	defaultCORSExposeHeaders = "ETag, Last-Modified, Content-Length, Content-Range, Accept-Ranges"
	defaultCORSAllowHeaders  = "Authorization, Content-Type, Accept, Origin, Range, If-None-Match, If-Modified-Since, If-Range, X-Requested-With"
	maxCORSPreflightHdrLen   = 512
)

var forbiddenCustomHeaders = map[string]bool{
	"Connection":          true,
	"Content-Encoding":    true,
	"Content-Length":      true,
	"Content-Range":       true,
	"Etag":                true,
	"Host":                true,
	"Keep-Alive":          true,
	"Last-Modified":       true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Www-Authenticate":    true,
}

// MIMEForPath returns the built-in Content-Type for filePath or application/octet-stream.
func MIMEForPath(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	if ct, ok := BuiltinMIMETypes[ext]; ok {
		return ct
	}
	return "application/octet-stream"
}

// IsCompressibleExt reports whether filePath has a compressible text/SVG/JSON extension.
func IsCompressibleExt(filePath string) bool {
	return CompressibleExts[strings.ToLower(filepath.Ext(filePath))]
}

// IsKnownNonHTMLAssetExt reports whether ext (lowercase, including leading '.') is a known non-HTML static asset extension.
func IsKnownNonHTMLAssetExt(ext string) bool {
	if ext == "" || ext == ".html" || ext == ".htm" {
		return false
	}
	_, ok := BuiltinMIMETypes[ext]
	return ok
}

func isHTTPFieldTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// IsValidHeaderName reports whether name is a valid RFC 9110 §5.1 HTTP field-name token (1..128 bytes).
func IsValidHeaderName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isHTTPFieldTokenChar(name[i]) {
			return false
		}
	}
	return true
}

// ValidateAndNormalizeHeaderPair parses `"Header-Name: [Value]"` into a canonicalized HTTP
// header key and sanitized value (empty value means delete/suppress a default header),
// rejecting CR/LF/control bytes and forbidden transport/framing/validator headers.
func ValidateAndNormalizeHeaderPair(rawPair string) (canonicalName string, value string, err error) {
	colon := strings.IndexByte(rawPair, ':')
	if colon <= 0 {
		return "", "", fmt.Errorf("invalid header specification %q (expected 'Header-Name: value' or 'Header-Name:' to suppress a default header)", rawPair)
	}
	rawName := strings.TrimSpace(rawPair[:colon])
	if !IsValidHeaderName(rawName) {
		return "", "", fmt.Errorf("invalid HTTP header name %q", rawName)
	}
	canon := textproto.CanonicalMIMEHeaderKey(rawName)
	if forbiddenCustomHeaders[canon] {
		return "", "", fmt.Errorf("header %q is managed by HTTP framing/validators and cannot be overridden via -header", canon)
	}
	rawVal := strings.TrimSpace(rawPair[colon+1:])
	for i := 0; i < len(rawVal); i++ {
		c := rawVal[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return "", "", fmt.Errorf("header %q value contains forbidden control character (0x%02x)", canon, c)
		}
	}
	if len(rawVal) > 8192 {
		return "", "", fmt.Errorf("header %q value exceeds 8192-byte safety cap", canon)
	}
	return canon, rawVal, nil
}

// AddVaryToken appends token to h["Vary"] if not already present (case-insensitive).
func AddVaryToken(h http.Header, token string) {
	if token == "" {
		return
	}
	for _, line := range h.Values("Vary") {
		for _, part := range strings.Split(line, ",") {
			p := strings.TrimSpace(part)
			if p == "*" || strings.EqualFold(p, token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

// HeaderRule represents one validated response-header override or suppression rule,
// scoped either site-wide (FoldedPrefix == "/") or to a canonical folded route prefix.
type HeaderRule struct {
	FoldedPrefix string
	Name         string
	Value        string
	IsCacheCtrl  bool
}

func (hr HeaderRule) matchesFoldedPath(foldedPath string) bool {
	if hr.FoldedPrefix == "" || hr.FoldedPrefix == "/" {
		return true
	}
	if foldedPath == "" {
		return false
	}
	return foldedPath == hr.FoldedPrefix || strings.HasPrefix(foldedPath, hr.FoldedPrefix+"/")
}

// HeaderPolicy unifies default security headers, RFC/Fetch-compliant CORS + preflight
// responses, and Declare-Once `-header` overrides across static, ingress, and proxied routes.
type HeaderPolicy struct {
	EnableCORS bool
	Rules      []HeaderRule
}

// NewHeaderPolicy orders rules deterministically from broadest scope ("/") to most specific
// route prefix (preserving declaration order on ties) so subpath rules override site-wide rules.
func NewHeaderPolicy(enableCORS bool, rules []HeaderRule) *HeaderPolicy {
	copied := append([]HeaderRule(nil), rules...)
	slices.SortStableFunc(copied, func(a, b HeaderRule) int {
		la := len(a.FoldedPrefix)
		if a.FoldedPrefix == "/" {
			la = 0
		}
		lb := len(b.FoldedPrefix)
		if b.FoldedPrefix == "/" {
			lb = 0
		}
		return la - lb
	})
	return &HeaderPolicy{
		EnableCORS: enableCORS,
		Rules:      copied,
	}
}

// Effective returns p if non-nil, or a zero-rule default policy with EnableCORS=false.
func (p *HeaderPolicy) Effective() *HeaderPolicy {
	if p != nil {
		return p
	}
	return &defaultHeaderPolicy
}

var defaultHeaderPolicy = HeaderPolicy{}

// CORSActiveFor reports whether CORS handling is active for foldedPath (either via -cors
// or an explicit non-empty Access-Control-Allow-Origin rule matching foldedPath).
func (p *HeaderPolicy) CORSActiveFor(foldedPath string) bool {
	ep := p.Effective()
	active := ep.EnableCORS
	for _, r := range ep.Rules {
		if !r.matchesFoldedPath(foldedPath) {
			continue
		}
		if r.Name == "Access-Control-Allow-Origin" {
			active = r.Value != ""
		}
	}
	return active
}

// IsCORSPreflight reports whether r is a browser CORS preflight OPTIONS request for an active CORS route.
func (p *HeaderPolicy) IsCORSPreflight(r *http.Request, foldedPath string) bool {
	return r != nil &&
		r.Method == http.MethodOptions &&
		r.Header.Get("Origin") != "" &&
		r.Header.Get("Access-Control-Request-Method") != "" &&
		p.CORSActiveFor(foldedPath)
}

func (p *HeaderPolicy) applyMatchingRules(h http.Header, foldedPath string, allowCacheCtrl bool) {
	ep := p.Effective()
	for _, rule := range ep.Rules {
		if !rule.matchesFoldedPath(foldedPath) {
			continue
		}
		if rule.IsCacheCtrl && !allowCacheCtrl {
			continue
		}
		if rule.Value == "" {
			h.Del(rule.Name)
			continue
		}
		h.Set(rule.Name, rule.Value)
		if rule.Name == "Access-Control-Allow-Origin" && rule.Value != "*" {
			AddVaryToken(h, "Origin")
		}
	}
}

var (
	hdrValNosniff           = []string{"nosniff"}[:1:1]
	hdrValSameOrigin        = []string{"SAMEORIGIN"}[:1:1]
	hdrValReferrerPolicy    = []string{"strict-origin-when-cross-origin"}[:1:1]
	hdrValPermissionsPolicy = []string{defaultPermissionsPolicy}[:1:1]
	hdrValHSTS              = []string{defaultHSTSValue}[:1:1]
	hdrValCORSWildcard      = []string{"*"}[:1:1]
	hdrValCORSMethods       = []string{"GET, HEAD, OPTIONS"}[:1:1]
	hdrValCORSExpose        = []string{defaultCORSExposeHeaders}[:1:1]
)

// Apply writes zerven's default security headers, optional CORS headers, and any matching
// custom `-header` overrides/suppressions onto h.
func (p *HeaderPolicy) Apply(h http.Header, r *http.Request, foldedPath string, allowCacheCtrl bool) {
	ep := p.Effective()
	h["X-Content-Type-Options"] = hdrValNosniff
	h["X-Frame-Options"] = hdrValSameOrigin
	h["Referrer-Policy"] = hdrValReferrerPolicy
	h["Permissions-Policy"] = hdrValPermissionsPolicy
	if ShouldEmitHSTS(r) {
		h["Strict-Transport-Security"] = hdrValHSTS
	}
	if ep.EnableCORS {
		h["Access-Control-Allow-Origin"] = hdrValCORSWildcard
		h["Access-Control-Allow-Methods"] = hdrValCORSMethods
		h["Access-Control-Expose-Headers"] = hdrValCORSExpose
	}
	if len(ep.Rules) > 0 {
		ep.applyMatchingRules(h, foldedPath, allowCacheCtrl)
	}
}

// ApplyProxyResponse applies baseline security & CORS headers to an upstream reverse-proxy
// response without clobbering headers already emitted by the upstream application, then
// applies any explicit user `-header` overrides/suppressions.
func (p *HeaderPolicy) ApplyProxyResponse(h http.Header, r *http.Request, foldedPath string) {
	ep := p.Effective()
	setIfAbsent := func(k, v string) {
		if len(h.Values(k)) == 0 {
			h.Set(k, v)
		}
	}
	setIfAbsent("X-Content-Type-Options", "nosniff")
	setIfAbsent("X-Frame-Options", "SAMEORIGIN")
	setIfAbsent("Referrer-Policy", "strict-origin-when-cross-origin")
	setIfAbsent("Permissions-Policy", defaultPermissionsPolicy)
	if ShouldEmitHSTS(r) {
		setIfAbsent("Strict-Transport-Security", defaultHSTSValue)
	}
	if ep.EnableCORS {
		setIfAbsent("Access-Control-Allow-Origin", "*")
		setIfAbsent("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		setIfAbsent("Access-Control-Expose-Headers", defaultCORSExposeHeaders)
	}
	ep.applyMatchingRules(h, foldedPath, true)
}

func sanitizeRequestedCORSHeaders(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxCORSPreflightHdrLen {
		return defaultCORSAllowHeaders
	}
	var valid []string
	for _, part := range strings.Split(s, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if !IsValidHeaderName(tok) {
			return defaultCORSAllowHeaders
		}
		valid = append(valid, textproto.CanonicalMIMEHeaderKey(tok))
	}
	if len(valid) == 0 {
		return defaultCORSAllowHeaders
	}
	return strings.Join(valid, ", ")
}

// WriteCORSPreflight writes a complete 204 No Content CORS preflight / OPTIONS response.
func (p *HeaderPolicy) WriteCORSPreflight(w http.ResponseWriter, r *http.Request, foldedPath string, allowProxyMethods bool) {
	ep := p.Effective()
	h := w.Header()
	ep.Apply(h, r, foldedPath, false)

	hasExplicitMethods := false
	hasExplicitAllowHdrs := false
	hasExplicitMaxAge := false
	for _, rule := range ep.Rules {
		if !rule.matchesFoldedPath(foldedPath) || rule.Value == "" {
			continue
		}
		switch rule.Name {
		case "Access-Control-Allow-Methods":
			hasExplicitMethods = true
		case "Access-Control-Allow-Headers":
			hasExplicitAllowHdrs = true
		case "Access-Control-Max-Age":
			hasExplicitMaxAge = true
		}
	}

	if !hasExplicitMethods {
		if allowProxyMethods {
			h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		} else {
			h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		}
	}
	if !hasExplicitAllowHdrs {
		h.Set("Access-Control-Allow-Headers", sanitizeRequestedCORSHeaders(r.Header.Get("Access-Control-Request-Headers")))
	}
	if !hasExplicitMaxAge {
		h.Set("Access-Control-Max-Age", "86400")
	}

	AddVaryToken(h, "Origin")
	AddVaryToken(h, "Access-Control-Request-Method")
	AddVaryToken(h, "Access-Control-Request-Headers")
	h.Set("Cache-Control", "no-store")
	SetNote(w, "cors-preflight")
	w.WriteHeader(http.StatusNoContent)
}

type suppressHSTSContextKey struct{}

// WithSuppressedHSTS marks r so SetSecurityHeaders omits Strict-Transport-Security (used in local -https dev mode).
func WithSuppressedHSTS(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), suppressHSTSContextKey{}, true))
}

// ShouldEmitHSTS reports whether Strict-Transport-Security should be emitted on r.
func ShouldEmitHSTS(r *http.Request) bool {
	if r == nil || r.TLS == nil {
		return false
	}
	if suppress, _ := r.Context().Value(suppressHSTSContextKey{}).(bool); suppress {
		return false
	}
	return !IsLoopbackOrIPHost(r.Host)
}

// SetSecurityHeaders writes zerven's default response security headers (and optional CORS).
func SetSecurityHeaders(h http.Header, r *http.Request, enableCORS bool) {
	(&HeaderPolicy{EnableCORS: enableCORS}).Apply(h, r, "/", false)
}

// WriteHealthzOKWithPolicy writes a 200 OK plain-text healthcheck response applying policy.
func WriteHealthzOKWithPolicy(w http.ResponseWriter, r *http.Request, policy *HeaderPolicy) {
	policy.Effective().Apply(w.Header(), r, "/healthz", false)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	SetNote(w, "healthz")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok\n")
	}
}

// WriteHealthzOK writes a 200 OK plain-text healthcheck response.
func WriteHealthzOK(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	WriteHealthzOKWithPolicy(w, r, &HeaderPolicy{EnableCORS: enableCORS})
}

// WriteNotFoundWithPolicy writes a hardened 404 plain-text response applying policy.
func WriteNotFoundWithPolicy(w http.ResponseWriter, r *http.Request, policy *HeaderPolicy, foldedPath string) {
	policy.Effective().Apply(w.Header(), r, foldedPath, false)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "404 page not found\n")
	}
}

// WriteNotFound writes a hardened 404 plain-text response.
func WriteNotFound(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	WriteNotFoundWithPolicy(w, r, &HeaderPolicy{EnableCORS: enableCORS}, "/")
}

// ClientPrefersHTML reports whether r's Accept header explicitly requests text/html
// (browser navigation) with higher priority than application/json, so custom /50x.html
// pages are served strictly to browsers while API/CLI callers receive plain-text/JSON errors.
func ClientPrefersHTML(r *http.Request) bool {
	if r == nil {
		return false
	}
	var htmlQ, jsonQ float64 = -1, -1
	for _, line := range r.Header.Values("Accept") {
		rem := line
		for rem != "" {
			var part string
			part, rem, _ = strings.Cut(rem, ",")
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			media, params, hasParams := strings.Cut(part, ";")
			media = strings.ToLower(strings.TrimSpace(media))
			q := 1.0
			if hasParams {
				for params != "" {
					var p string
					p, params, _ = strings.Cut(params, ";")
					k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
					if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
						v = strings.TrimSpace(v)
						if v == "0" || v == "0.0" || v == "0.00" || v == "0.000" {
							q = 0
						}
					}
				}
			}
			if q <= 0 {
				continue
			}
			switch {
			case media == "text/html" || media == "application/xhtml+xml":
				if q > htmlQ {
					htmlQ = q
				}
			case media == "application/json" || strings.HasSuffix(media, "+json"):
				if q > jsonQ {
					jsonQ = q
				}
			}
		}
	}
	return htmlQ > 0 && htmlQ >= jsonQ
}

// ErrInvalidHeaderRule indicates a malformed -header / "header" rule.
var ErrInvalidHeaderRule = errors.New("invalid header rule")
