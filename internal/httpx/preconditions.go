package httpx

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// FormatStrongETag formats an RFC 9110 strong entity-tag for an exact byte representation.
// Pass a non-empty variant (e.g. "br", "zstd", "gzip") for compressed representations so
// distinct Content-Encoding payloads never collide on the same validator.
func FormatStrongETag(modNano, size int64, variant string) string {
	if variant == "" {
		return fmt.Sprintf(`"%x-%x"`, modNano, size)
	}
	return fmt.Sprintf(`"%x-%x-%s"`, modNano, size, variant)
}

// FormatWeakETag formats an RFC 9110 weak entity-tag (used for dynamically streamed gzip
// where exact output framing is not materialized prior to header transmission).
func FormatWeakETag(modNano, size int64, variant string) string {
	if variant == "" {
		return fmt.Sprintf(`W/"%x-%x"`, modNano, size)
	}
	return fmt.Sprintf(`W/"%x-%x-%s"`, modNano, size, variant)
}

func isETagChar(b byte) bool {
	return b == 0x21 || (b >= 0x23 && b <= 0x7e) || b >= 0x80
}

// scanETag extracts the leading RFC 9110 §8.8.3 entity-tag (`"..."` or `W/"..."`) from s,
// returning the scanned tag and remaining suffix, or ("", "") if malformed.
func scanETag(s string) (etag string, remain string) {
	s = strings.TrimLeft(s, " \t")
	start := 0
	if strings.HasPrefix(s, "W/") {
		start = 2
	}
	if len(s)-start < 2 || s[start] != '"' {
		return "", ""
	}
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			return s[:i+1], s[i+1:]
		}
		if !isETagChar(c) {
			return "", ""
		}
	}
	return "", ""
}

func advancePastComma(s string) string {
	idx := strings.IndexByte(s, ',')
	if idx < 0 {
		return ""
	}
	return s[idx+1:]
}

// ETagStrongMatch implements RFC 9110 §8.8.3.2 strong comparison (required by If-Match and If-Range):
// both entity-tags MUST be strong (no `W/` prefix) and character-by-character identical.
func ETagStrongMatch(headerVal, targetETag string) bool {
	target, rem := scanETag(targetETag)
	if target == "" || strings.TrimSpace(rem) != "" || strings.HasPrefix(target, "W/") {
		return false
	}
	if strings.TrimSpace(headerVal) == "*" {
		return true
	}
	s := headerVal
	for s != "" {
		s = strings.TrimLeft(s, " \t,")
		if s == "" {
			break
		}
		cand, rest := scanETag(s)
		if cand == "" {
			s = advancePastComma(s)
			continue
		}
		if !strings.HasPrefix(cand, "W/") && cand == target {
			return true
		}
		s = rest
	}
	return false
}

// ETagWeakMatch implements RFC 9110 §8.8.3.2 weak comparison (used by If-None-Match on GET/HEAD):
// two valid entity-tags match when their opaque-tags match, regardless of `W/` prefix on either side.
func ETagWeakMatch(headerVal, targetETag string) bool {
	target, rem := scanETag(targetETag)
	if target == "" || strings.TrimSpace(rem) != "" {
		return false
	}
	if strings.TrimSpace(headerVal) == "*" {
		return true
	}
	targetOpaque := strings.TrimPrefix(target, "W/")
	s := headerVal
	for s != "" {
		s = strings.TrimLeft(s, " \t,")
		if s == "" {
			break
		}
		cand, rest := scanETag(s)
		if cand == "" {
			s = advancePastComma(s)
			continue
		}
		if strings.TrimPrefix(cand, "W/") == targetOpaque {
			return true
		}
		s = rest
	}
	return false
}

// ETagMatches evaluates weak If-None-Match entity-tag equivalence against etag.
func ETagMatches(ifNoneMatch, etag string) bool {
	return ETagWeakMatch(ifNoneMatch, etag)
}

func stripRepresentationBodyHeaders(h http.Header) {
	h.Del("Content-Type")
	h.Del("Content-Length")
	h.Del("Content-Encoding")
	h.Del("Content-Range")
	h.Del("Accept-Ranges")
}

func writePreconditionFailed(w http.ResponseWriter, r *http.Request, note string) {
	h := w.Header()
	stripRepresentationBodyHeaders(h)
	h.Del("ETag")
	h.Del("Last-Modified")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	SetNote(w, note)
	w.WriteHeader(http.StatusPreconditionFailed)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "412 precondition failed\n")
	}
}

// EvaluatePreconditions sets ETag and Last-Modified for the already-selected representation
// and evaluates RFC 9110 §13.2.2 conditional request headers (If-Match, If-Unmodified-Since,
// If-None-Match, If-Modified-Since) in strict RFC precedence order.
// When handled == true, the final 304 Not Modified or 412 Precondition Failed response has been written.
func EvaluatePreconditions(w http.ResponseWriter, r *http.Request, etag string, lastMod time.Time, notePrefix304 string) (handled bool) {
	h := w.Header()
	if etag != "" {
		h.Set("ETag", etag)
	}
	hasLastMod := !lastMod.IsZero()
	if hasLastMod {
		h.Set("Last-Modified", lastMod.UTC().Format(http.TimeFormat))
	}

	// Step 1: If-Match (RFC 9110 §13.1.1 — requires strong comparison).
	if imVals := r.Header.Values("If-Match"); len(imVals) > 0 {
		im := strings.TrimSpace(strings.Join(imVals, ", "))
		if im != "" {
			matched := (im == "*" && (etag != "" || hasLastMod)) || (etag != "" && ETagStrongMatch(im, etag))
			if !matched {
				writePreconditionFailed(w, r, "412-if-match")
				return true
			}
		}
	} else if hasLastMod {
		// Step 2: If-Unmodified-Since (RFC 9110 §13.1.4 — evaluated only when If-Match is absent).
		if ius := strings.TrimSpace(r.Header.Get("If-Unmodified-Since")); ius != "" {
			if t, err := http.ParseTime(ius); err == nil {
				if lastMod.UTC().Truncate(time.Second).After(t.UTC().Truncate(time.Second)) {
					writePreconditionFailed(w, r, "412-if-unmodified")
					return true
				}
			}
		}
	}

	// Step 3: If-None-Match (RFC 9110 §13.1.2 — weak comparison; when present, overrides If-Modified-Since).
	if inmVals := r.Header.Values("If-None-Match"); len(inmVals) > 0 {
		inm := strings.TrimSpace(strings.Join(inmVals, ", "))
		if inm != "" {
			matched := (inm == "*" && (etag != "" || hasLastMod)) || (etag != "" && ETagWeakMatch(inm, etag))
			if matched {
				if r.Method == http.MethodGet || r.Method == http.MethodHead {
					stripRepresentationBodyHeaders(h)
					SetNote(w, notePrefix304+"etag")
					w.WriteHeader(http.StatusNotModified)
					return true
				}
				writePreconditionFailed(w, r, "412-if-none-match")
				return true
			}
			// RFC 9110 §13.1.3: a recipient MUST ignore If-Modified-Since if the request contains If-None-Match.
			return false
		}
	}

	// Step 4: If-Modified-Since (RFC 9110 §13.1.3 — evaluated only on GET/HEAD when If-None-Match is absent).
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && hasLastMod {
		if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
			if t, err := http.ParseTime(ims); err == nil {
				if !lastMod.UTC().Truncate(time.Second).After(t.UTC().Truncate(time.Second)) {
					stripRepresentationBodyHeaders(h)
					SetNote(w, notePrefix304+"ims")
					w.WriteHeader(http.StatusNotModified)
					return true
				}
			}
		}
	}

	return false
}
