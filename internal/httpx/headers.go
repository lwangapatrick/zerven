package httpx

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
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
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
	if ShouldEmitHSTS(r) {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
	if enableCORS {
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
	}
}

// ETagMatches evaluates weak/strong If-None-Match header matching against etag.
func ETagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" {
		return false
	}
	if strings.TrimSpace(ifNoneMatch) == "*" {
		return true
	}
	weakStripped := strings.TrimPrefix(etag, "W/")
	for _, cand := range strings.Split(ifNoneMatch, ",") {
		c := strings.TrimSpace(cand)
		if c == etag || strings.TrimPrefix(c, "W/") == weakStripped {
			return true
		}
	}
	return false
}

// WriteHealthzOK writes a 200 OK plain-text healthcheck response.
func WriteHealthzOK(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	SetSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	SetNote(w, "healthz")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok\n")
	}
}

// WriteNotFound writes a hardened 404 plain-text response.
func WriteNotFound(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	SetSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "404 page not found\n")
}
