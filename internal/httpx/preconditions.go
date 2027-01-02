package httpx

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func formatEntityTag(weak bool, modNano, size int64, variant string) string {
	var buf [64]byte
	b := buf[:0]
	if weak {
		b = append(b, 'W', '/', '"')
	} else {
		b = append(b, '"')
	}
	b = strconv.AppendInt(b, modNano, 16)
	b = append(b, '-')
	b = strconv.AppendInt(b, size, 16)
	if variant != "" {
		b = append(b, '-')
		b = append(b, variant...)
	}
	b = append(b, '"')
	return string(b)
}

// FormatStrongETag formats an RFC 9110 strong entity-tag for an exact byte representation
// using a stack buffer without fmt.Sprintf reflection.
func FormatStrongETag(modNano, size int64, variant string) string {
	return formatEntityTag(false, modNano, size, variant)
}

// FormatWeakETag formats an RFC 9110 weak entity-tag (used for dynamically streamed gzip
// where exact output framing is not materialized prior to header transmission).
func FormatWeakETag(modNano, size int64, variant string) string {
	return formatEntityTag(true, modNano, size, variant)
}

// WeakenETag converts a strong RFC 9110 entity-tag (`"..."`) into its weak form (`W/"..."`)
// when an intermediate encoder dynamically transforms the response body (e.g. live proxy gzip).
func WeakenETag(etag string) string {
	tag, rem := scanETag(etag)
	if tag == "" || strings.TrimSpace(rem) != "" || strings.HasPrefix(tag, "W/") {
		return etag
	}
	return "W/" + tag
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
	if imVals := r.Header["If-Match"]; len(imVals) > 0 {
		im := imVals[0]
		if len(imVals) > 1 {
			im = strings.Join(imVals, ", ")
		}
		im = strings.TrimSpace(im)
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
	if inmVals := r.Header["If-None-Match"]; len(inmVals) > 0 {
		inm := inmVals[0]
		if len(inmVals) > 1 {
			inm = strings.Join(inmVals, ", ")
		}
		inm = strings.TrimSpace(inm)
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
