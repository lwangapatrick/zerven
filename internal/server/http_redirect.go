package server

import (
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/static"
)

const (
	// MaxACMEChallengeBytes caps ACME HTTP-01 key-authorization files served from -acme-webroot.
	MaxACMEChallengeBytes = 16 * 1024
	acmeChallengePrefix   = "/.well-known/acme-challenge/"
	acmeChallengeDirClean = "/.well-known/acme-challenge"
)

// IsValidACMEToken reports whether tok conforms strictly to RFC 8555 §8.3 base64url token syntax
// (1..256 bytes of [A-Za-z0-9_-], with zero dots, slashes, percent-escapes, or control bytes).
func IsValidACMEToken(tok string) bool {
	if len(tok) == 0 || len(tok) > 256 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isValidRedirectRawHost(rawHost string) bool {
	if rawHost == "" {
		return false
	}
	for i := 0; i < len(rawHost); i++ {
		c := rawHost[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	bare := httpx.NormalizeHostHeader(rawHost)
	return bare == "localhost" || net.ParseIP(bare) != nil || httpx.IsValidSANHostname(bare)
}

func isValidRedirectRawQuery(rawQuery string) bool {
	for i := 0; i < len(rawQuery); i++ {
		c := rawQuery[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func extractHTTPSRedirectPort(httpsListenAddr string) string {
	trimmed := strings.TrimSpace(httpsListenAddr)
	if trimmed == "" {
		return "443"
	}
	if _, port, err := httpx.ParseListenAddr(trimmed); err == nil {
		return strconv.Itoa(port)
	}
	if _, portStr, err := net.SplitHostPort(trimmed); err == nil {
		return portStr
	}
	return "443"
}

func writePlainStatus(w http.ResponseWriter, r *http.Request, policy *httpx.HeaderPolicy, foldedPath string, code int, note, body string) {
	policy.Effective().Apply(w.Header(), r, foldedPath, false)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if note != "" {
		httpx.SetNote(w, note)
	}
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

// NewHTTPRedirectHandler constructs the companion HTTP->HTTPS redirect and RFC 8555 ACME HTTP-01
// challenge handler backed by rr's live host/certificate policy and *os.Root-confined acme-webroot.
func (rr *ReloadableRuntime) NewHTTPRedirectHandler(httpsListenAddr string) http.Handler {
	httpsPort := extractHTTPSRedirectPort(httpsListenAddr)
	defaultPolicy := (&httpx.HeaderPolicy{}).Effective()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt := rr.activeRT.Load()
		if rt == nil {
			http.Error(w, "service shutting down", http.StatusServiceUnavailable)
			return
		}
		policy := defaultPolicy
		if rt.topPolicy != nil {
			policy = rt.topPolicy
		}

		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = httpx.EnsureRequestID(w, r)
			cp, err := ingress.ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
			if err != nil {
				writePlainStatus(w, r, policy, "/", http.StatusBadRequest, "400-bad-path", "bad request\n")
				return
			}
			cleanPath := cp.Clean()
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cleanPath == "/healthz" {
				httpx.WriteHealthzOKWithPolicy(w, r, policy)
				return
			}

			folded := ingress.FoldPathForScopeMatch(cleanPath)
			if !isValidRedirectRawHost(r.Host) || !isValidRedirectRawQuery(r.URL.RawQuery) {
				writePlainStatus(w, r, policy, folded, http.StatusBadRequest, "400-bad-host", "bad request\n")
				return
			}
			bareHost := httpx.NormalizeHostHeader(r.Host)
			if !rr.AllowsRoutedHost(bareHost) {
				writePlainStatus(w, r, policy, folded, http.StatusMisdirectedRequest, "421-unconfigured-host", "421 misdirected request (unconfigured host)\n")
				return
			}

			if acme := rr.activeACME.Load(); acme != nil && (cleanPath == acmeChallengeDirClean || strings.HasPrefix(cleanPath, acmeChallengePrefix)) {
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					w.Header().Set("Allow", "GET, HEAD")
					writePlainStatus(w, r, policy, folded, http.StatusMethodNotAllowed, "405-acme-method", "405 method not allowed\n")
					return
				}
				if cleanPath == acmeChallengeDirClean {
					writePlainStatus(w, r, policy, folded, http.StatusNotFound, "acme-not-found", "404 page not found\n")
					return
				}
				token := strings.TrimPrefix(cleanPath, acmeChallengePrefix)
				if !IsValidACMEToken(token) {
					writePlainStatus(w, r, policy, folded, http.StatusNotFound, "acme-invalid-token", "404 page not found\n")
					return
				}
				challengeCP := ingress.CleanPath(acmeChallengePrefix + token)
				f, _, fi, ok := static.OpenRegularFileWithinRoot(acme.root, acme.realPath, challengeCP)
				if !ok {
					writePlainStatus(w, r, policy, folded, http.StatusNotFound, "acme-not-found", "404 page not found\n")
					return
				}
				defer func() { _ = f.Close() }()
				if fi.Size() > MaxACMEChallengeBytes {
					writePlainStatus(w, r, policy, folded, http.StatusNotFound, "acme-oversize", "404 page not found\n")
					return
				}
				body, readErr := io.ReadAll(io.LimitReader(f, MaxACMEChallengeBytes+1))
				if readErr != nil || len(body) > MaxACMEChallengeBytes {
					writePlainStatus(w, r, policy, folded, http.StatusNotFound, "acme-read-error", "404 page not found\n")
					return
				}
				policy.Effective().Apply(w.Header(), r, folded, false)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				httpx.SetNote(w, "acme-http01")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write(body)
				}
				return
			}

			if !rr.AllowsTLSRedirectHost(bareHost) {
				writePlainStatus(w, r, policy, folded, http.StatusMisdirectedRequest, "421-unconfigured-host", "421 misdirected request (unconfigured host)\n")
				return
			}

			authority := bareHost
			if httpsPort != "" && httpsPort != "443" {
				authority = net.JoinHostPort(bareHost, httpsPort)
			} else if strings.Contains(bareHost, ":") {
				authority = "[" + bareHost + "]"
			}
			location := "https://" + authority + cp.WirePath()
			if r.URL.RawQuery != "" {
				location += "?" + r.URL.RawQuery
			}
			w.Header().Set("Location", location)
			writePlainStatus(w, r, policy, folded, http.StatusPermanentRedirect, "http-redirect-308", "308 permanent redirect\n")
		})

		httpx.WrapAccessLogger(inner, rt.quiet, rt.logFormat, rt.identityResolver).ServeHTTP(w, r)
	})
}
