package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestETagStrongAndWeakComparisonRFC9110(t *testing.T) {
	strong := FormatStrongETag(0x1900, 0x400, "")
	strongBr := FormatStrongETag(0x1900, 0x220, "br")
	weakGz := FormatWeakETag(0x1900, 0x400, "gzip")

	if strong != `"1900-400"` || strongBr != `"1900-220-br"` || weakGz != `W/"1900-400-gzip"` {
		t.Fatalf("unexpected formatted tags: %s | %s | %s", strong, strongBr, weakGz)
	}

	// Strong match rejects W/ on either side, matches exact strong tags and *.
	if !ETagStrongMatch(`"other", "1900-400"`, strong) {
		t.Fatal("expected strong match in tag list")
	}
	if !ETagStrongMatch("*", strong) {
		t.Fatal("expected * to match strong target")
	}
	if ETagStrongMatch(`W/"1900-400"`, strong) {
		t.Fatal("strong match must reject weak client tag")
	}
	if ETagStrongMatch(`"1900-400-gzip"`, weakGz) || ETagStrongMatch(weakGz, weakGz) {
		t.Fatal("strong match must reject weak target tag")
	}
	if ETagStrongMatch(`"1900-400"`, strongBr) {
		t.Fatal("representation-distinct tags must not match")
	}

	// Weak match accepts W/ on either or both sides when opaque-tag matches, and rejects unquoted junk.
	if !ETagWeakMatch(`W/"1900-400"`, strong) || !ETagWeakMatch(strong, `W/"1900-400"`) {
		t.Fatal("weak match must equate strong and weak forms of identical opaque-tag")
	}
	if !ETagWeakMatch(`"miss", W/"1900-400-gzip"`, weakGz) {
		t.Fatal("weak match failed on multi-tag header")
	}
	if ETagWeakMatch(`1900-400`, strong) || ETagWeakMatch(`w/"1900-400"`, strong) {
		t.Fatal("must reject unquoted tags and lowercase 'w/' prefix per RFC 9110 §8.8.3")
	}
}

func TestEvaluatePreconditionsPrecedenceAnd304HeaderHygiene(t *testing.T) {
	mod := time.Date(2027, 1, 2, 1, 30, 45, 900_000_000, time.UTC)
	etag := `"abc-123"`

	// 1. Matching If-None-Match returns 304 and strips representation payload headers while keeping validators.
	req304 := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	req304.Header.Set("If-None-Match", `W/"abc-123"`)
	rec304 := httptest.NewRecorder()
	rec304.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	rec304.Header().Set("Content-Encoding", "br")
	rec304.Header().Set("Cache-Control", "public, max-age=3600")
	AddVaryToken(rec304.Header(), "Accept-Encoding")

	if !EvaluatePreconditions(rec304, req304, etag, mod, "304-") {
		t.Fatal("expected 304 handled=true")
	}
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("code = %d, want 304", rec304.Code)
	}
	for _, forbidden := range []string{"Content-Type", "Content-Encoding", "Content-Length"} {
		if got := rec304.Header().Get(forbidden); got != "" {
			t.Fatalf("304 response retained representation body header %s=%q", forbidden, got)
		}
	}
	if rec304.Header().Get("ETag") != etag || rec304.Header().Get("Last-Modified") == "" || rec304.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("304 response dropped required validator/cache headers: %+v", rec304.Header())
	}

	// 2. RFC 9110 §13.1.3: Non-matching If-None-Match MUST ignore a fresh If-Modified-Since!
	reqPrecedence := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	reqPrecedence.Header.Set("If-None-Match", `"stale-tag"`)
	reqPrecedence.Header.Set("If-Modified-Since", mod.Add(10*time.Minute).Format(http.TimeFormat))
	recPrecedence := httptest.NewRecorder()
	if EvaluatePreconditions(recPrecedence, reqPrecedence, etag, mod, "304-") {
		t.Fatalf("If-Modified-Since must be ignored when If-None-Match is present and misses (got status %d)", recPrecedence.Code)
	}

	// 3. Sub-second modtime truncation: If-Modified-Since equal to Last-Modified returns 304.
	reqIMS := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	reqIMS.Header.Set("If-Modified-Since", mod.UTC().Format(http.TimeFormat))
	recIMS := httptest.NewRecorder()
	if !EvaluatePreconditions(recIMS, reqIMS, etag, mod, "304-") || recIMS.Code != http.StatusNotModified {
		t.Fatalf("sub-second modtime did not match HTTP-date If-Modified-Since: code=%d", recIMS.Code)
	}

	// 4. If-Match requires strong comparison (weak tag -> 412 Precondition Failed).
	reqIM := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	reqIM.Header.Set("If-Match", `W/"abc-123"`)
	recIM := httptest.NewRecorder()
	if !EvaluatePreconditions(recIM, reqIM, etag, mod, "304-") || recIM.Code != http.StatusPreconditionFailed {
		t.Fatalf("weak If-Match must return 412, got %d", recIM.Code)
	}
}

func TestHeaderPolicyValidationAndPrecedence(t *testing.T) {
	for _, bad := range []string{
		"MissingColon",
		"Bad Name: 1",
		"X-Test: line1\r\nEvil: 2",
		"X-Test: nul\x00byte",
		"Transfer-Encoding: chunked",
		"Content-Length: 99",
		"ETag: \"spoof\"",
		"WWW-Authenticate: Basic",
		"Connection: close",
	} {
		if _, _, err := ValidateAndNormalizeHeaderPair(bad); err == nil {
			t.Errorf("ValidateAndNormalizeHeaderPair(%q) succeeded, expected error", bad)
		}
	}

	pol := NewHeaderPolicy(false, []HeaderRule{
		{FoldedPrefix: "/embed", Name: "X-Frame-Options", Value: ""},
		{FoldedPrefix: "/", Name: "X-Frame-Options", Value: "DENY"},
		{FoldedPrefix: "/api", Name: "Access-Control-Allow-Origin", Value: "https://portal.example.com"},
		{FoldedPrefix: "/", Name: "Cache-Control", Value: "public, max-age=120", IsCacheCtrl: true},
	})

	// Site-wide `/` gets X-Frame-Options: DENY; `/embed/widget` suppresses X-Frame-Options despite declaration order.
	hRoot := http.Header{}
	pol.Apply(hRoot, nil, "/about", true)
	if hRoot.Get("X-Frame-Options") != "DENY" || hRoot.Get("Cache-Control") != "public, max-age=120" {
		t.Fatalf("unexpected /about headers: %+v", hRoot)
	}

	hEmbed := http.Header{}
	pol.Apply(hEmbed, nil, "/embed/widget", false)
	if hEmbed.Get("X-Frame-Options") != "" {
		t.Fatalf("expected X-Frame-Options suppressed under /embed, got %q", hEmbed.Get("X-Frame-Options"))
	}
	if hEmbed.Get("Cache-Control") != "" {
		t.Fatalf("allowCacheCtrl=false must not apply custom Cache-Control: %q", hEmbed.Get("Cache-Control"))
	}

	hAPI := http.Header{}
	pol.Apply(hAPI, nil, "/api/v1/users", true)
	if hAPI.Get("Access-Control-Allow-Origin") != "https://portal.example.com" || !strings.Contains(hAPI.Get("Vary"), "Origin") {
		t.Fatalf("non-wildcard Access-Control-Allow-Origin must append Vary: Origin, got %+v", hAPI)
	}
}

func TestZeroAllocAcceptEncodingAndCompressibleMediaTypes(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip;q=0.8, deflate, br;q=1.0, zstd;q=0.9")

	allocs := testing.AllocsPerRun(200, func() {
		neg := NegotiateEncodings(req)
		if neg.Len != 3 || neg.Items[0].Name != "br" || neg.Items[1].Name != "zstd" || neg.Items[2].Name != "gzip" {
			t.Fatalf("unexpected order: %+v", neg)
		}
	})
	if allocs != 0 {
		t.Fatalf("NegotiateEncodings allocated %.2f objects/op, want exact 0", allocs)
	}

	reqDisabled := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	reqDisabled.Header.Set("Accept-Encoding", "gzip;q=0, *;q=0")
	if AcceptsGzip(reqDisabled) {
		t.Fatal("gzip;q=0 must not accept gzip")
	}

	if got := WeakenETag(`"v1-json"`); got != `W/"v1-json"` {
		t.Fatalf("WeakenETag strong = %q, want W/\"v1-json\"", got)
	}
	if got := WeakenETag(`W/"already-weak"`); got != `W/"already-weak"` {
		t.Fatalf("WeakenETag weak = %q", got)
	}

	for _, yes := range []string{
		"application/json",
		"application/json; charset=utf-8",
		"application/problem+json",
		"application/vnd.api+json",
		"text/html; charset=utf-8",
		"text/plain",
		"image/svg+xml",
	} {
		if !IsCompressibleContentType(yes) {
			t.Errorf("IsCompressibleContentType(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{
		"",
		"text/event-stream",
		"text/event-stream; charset=utf-8",
		"image/png",
		"video/mp4",
		"application/octet-stream",
		"application/wasm",
	} {
		if IsCompressibleContentType(no) {
			t.Errorf("IsCompressibleContentType(%q) = true, want false", no)
		}
	}
}
