package httpx

import (
	"net/http"
	"strconv"
	"strings"
)

// EncodingSpec represents one negotiated Content-Encoding option ordered by client quality weight.
type EncodingSpec struct {
	Name string
	Ext  string
	Q    float64
	Prio int
}

// NegotiatedEncodings holds up to 3 negotiated encodings (`br`, `zstd`, `gzip`) on the stack
// with zero heap allocations on the request hot path.
type NegotiatedEncodings struct {
	Items [3]EncodingSpec
	Len   int
}

// Has reports whether encoding name (e.g. "gzip") was accepted with q > 0.
func (ne NegotiatedEncodings) Has(name string) bool {
	for i := 0; i < ne.Len; i++ {
		if ne.Items[i].Name == name {
			return true
		}
	}
	return false
}

func parseQualityValue(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if s == "1" || s == "1.0" || s == "1.00" || s == "1.000" {
		return 1.0, true
	}
	if s == "0" || s == "0.0" || s == "0.00" || s == "0.000" {
		return 0.0, true
	}
	if len(s) <= 6 && s[0] == '0' && len(s) >= 3 && s[1] == '.' {
		var frac float64
		scale := 0.1
		ok := true
		for i := 2; i < len(s); i++ {
			c := s[i]
			if c < '0' || c > '9' {
				ok = false
				break
			}
			frac += float64(c-'0') * scale
			scale *= 0.1
		}
		if ok {
			return frac, true
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || v > 1 {
		return 0, false
	}
	return v, true
}

func encodingLess(b, a EncodingSpec) bool {
	if b.Q != a.Q {
		return b.Q > a.Q
	}
	return b.Prio > a.Prio
}

// NegotiateEncodings parses Accept-Encoding (RFC 9110 §12.5.3) with zero heap allocations,
// returning accepted encodings ordered by descending quality `q` and breaking ties by wire
// compactness (`br > zstd > gzip`). Returns an empty list whenever a Range header is present.
func NegotiateEncodings(r *http.Request) NegotiatedEncodings {
	if r == nil || r.Header.Get("Range") != "" {
		return NegotiatedEncodings{}
	}
	lines := r.Header.Values("Accept-Encoding")
	if len(lines) == 0 {
		return NegotiatedEncodings{}
	}

	var (
		qBr, qZst, qGz       float64
		hasBr, hasZst, hasGz bool
		wildcardQ            = -1.0
	)

	for _, line := range lines {
		rem := line
		for rem != "" {
			var part string
			if comma := strings.IndexByte(rem, ','); comma >= 0 {
				part = rem[:comma]
				rem = rem[comma+1:]
			} else {
				part = rem
				rem = ""
			}
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}

			encToken, params, hasParams := strings.Cut(part, ";")
			encToken = strings.TrimSpace(encToken)
			if encToken == "" {
				continue
			}

			q := 1.0
			validQ := true
			for hasParams {
				var param string
				param, params, hasParams = strings.Cut(params, ";")
				k, v, hasEq := strings.Cut(strings.TrimSpace(param), "=")
				if hasEq && strings.EqualFold(strings.TrimSpace(k), "q") {
					if parsed, ok := parseQualityValue(v); ok {
						q = parsed
					} else {
						validQ = false
					}
				}
			}
			if !validQ {
				continue
			}

			switch {
			case encToken == "*":
				wildcardQ = q
			case strings.EqualFold(encToken, "br"):
				hasBr = true
				qBr = q
			case strings.EqualFold(encToken, "zstd"):
				hasZst = true
				qZst = q
			case strings.EqualFold(encToken, "gzip") || strings.EqualFold(encToken, "x-gzip"):
				hasGz = true
				qGz = q
			}
		}
	}

	var out NegotiatedEncodings
	addIfPositive := func(name, ext string, prio int, explicit bool, q float64) {
		if !explicit && wildcardQ > 0 {
			q = wildcardQ
		} else if !explicit {
			return
		}
		if q > 0 {
			out.Items[out.Len] = EncodingSpec{Name: name, Ext: ext, Q: q, Prio: prio}
			out.Len++
		}
	}

	addIfPositive("br", ".br", 3, hasBr, qBr)
	addIfPositive("zstd", ".zst", 2, hasZst, qZst)
	addIfPositive("gzip", ".gz", 1, hasGz, qGz)

	// 3-element optimal sorting network on stack.
	if out.Len >= 2 && encodingLess(out.Items[1], out.Items[0]) {
		out.Items[0], out.Items[1] = out.Items[1], out.Items[0]
	}
	if out.Len == 3 {
		if encodingLess(out.Items[2], out.Items[1]) {
			out.Items[1], out.Items[2] = out.Items[2], out.Items[1]
			if encodingLess(out.Items[1], out.Items[0]) {
				out.Items[0], out.Items[1] = out.Items[1], out.Items[0]
			}
		}
	}
	return out
}

// AcceptsGzip reports whether r accepts Content-Encoding: gzip (q > 0) and is not a Range request.
func AcceptsGzip(r *http.Request) bool {
	return NegotiateEncodings(r).Has("gzip")
}

// IsCompressibleContentType reports whether an HTTP Content-Type header value (such as
// "application/json; charset=utf-8" or "text/html") is eligible for live gzip compression,
// strictly excluding "text/event-stream" (SSE) and binary media types.
func IsCompressibleContentType(contentType string) bool {
	base, _, _ := strings.Cut(contentType, ";")
	base = strings.TrimSpace(base)
	if base == "" {
		return false
	}
	if strings.EqualFold(base, "text/event-stream") {
		return false
	}
	if len(base) > 5 && strings.EqualFold(base[:5], "text/") {
		return true
	}
	if strings.EqualFold(base, "application/json") ||
		strings.EqualFold(base, "application/javascript") ||
		strings.EqualFold(base, "application/x-javascript") ||
		strings.EqualFold(base, "application/ecmascript") ||
		strings.EqualFold(base, "application/xml") ||
		strings.EqualFold(base, "image/svg+xml") {
		return true
	}
	if len(base) > 5 {
		tail := base[len(base)-5:]
		if strings.EqualFold(tail, "+json") {
			return true
		}
	}
	if len(base) > 4 {
		tail := base[len(base)-4:]
		if strings.EqualFold(tail, "+xml") {
			return true
		}
	}
	return false
}
