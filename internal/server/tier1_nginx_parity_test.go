package server

import (
	"bytes"
	"compress/gzip"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
)

func TestTier1RepresentationValidatorsIfRange206AndIfModifiedSince(t *testing.T) {
	root := t.TempDir()
	videoBytes := "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	writeTestFile(t, root, "media/clip.mp4", videoBytes)

	jsRaw := strings.Repeat("export const v = 'zerven-tier1';\n", 80)
	writeTestFile(t, root, "assets/app.js", jsRaw)
	writeTestFile(t, root, "assets/app.js.br", "BROTLI_PAYLOAD_BYTES")
	writeTestFile(t, root, "assets/app.js.gz", "GZIP_SIDECAR_PAYLOAD")
	writeTestFile(t, root, "assets/live.js", jsRaw)
	writeTestFile(t, root, "index.html", "<!doctype html><html><head></head><body>SPA</body></html>")

	// Pin deterministic modification time (with non-zero nanoseconds to test 1-second HTTP-date truncation).
	fixedMod := time.Date(2027, 1, 2, 2, 0, 15, 456_789_000, time.UTC)
	for _, rel := range []string{"media/clip.mp4", "assets/app.js", "assets/app.js.br", "assets/app.js.gz", "assets/live.js", "index.html"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.Chtimes(p, fixedMod, fixedMod); err != nil {
			t.Fatal(err)
		}
	}

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		SPAMode:           true,
		EnableCompression: true,
		Quiet:             true,
		EnvPrefix:         "PUBLIC_",
		Environ:           []string{"PUBLIC_MODE=prod"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Raw media file emits a STRONG ETag (`"..."`) so Range + If-Range resumes with 206 Partial Content!
	recFull := serveOnce(t, rt.Handler, "", "/media/clip.mp4", nil)
	if recFull.Code != http.StatusOK {
		t.Fatalf("GET /media/clip.mp4 = %d, want 200", recFull.Code)
	}
	videoETag := recFull.Header().Get("ETag")
	videoLastMod := recFull.Header().Get("Last-Modified")
	if videoETag == "" || strings.HasPrefix(videoETag, "W/") {
		t.Fatalf("raw file must emit strong ETag for If-Range compatibility, got %q", videoETag)
	}

	recResume := serveOnce(t, rt.Handler, "", "/media/clip.mp4", func(r *http.Request) {
		r.Header.Set("Range", "bytes=10-15")
		r.Header.Set("If-Range", videoETag)
	})
	if recResume.Code != http.StatusPartialContent || recResume.Body.String() != "ABCDEF" {
		t.Fatalf("If-Range with strong ETag failed: code=%d body=%q (want 206 \"ABCDEF\")", recResume.Code, recResume.Body.String())
	}

	recStaleIfRange := serveOnce(t, rt.Handler, "", "/media/clip.mp4", func(r *http.Request) {
		r.Header.Set("Range", "bytes=10-15")
		r.Header.Set("If-Range", `"stale-validator"`)
	})
	if recStaleIfRange.Code != http.StatusOK || recStaleIfRange.Body.String() != videoBytes {
		t.Fatalf("stale If-Range must return 200 full body, got code=%d len=%d", recStaleIfRange.Code, recStaleIfRange.Body.Len())
	}

	recDateIfRange := serveOnce(t, rt.Handler, "", "/media/clip.mp4", func(r *http.Request) {
		r.Header.Set("Range", "bytes=0-3")
		r.Header.Set("If-Range", videoLastMod)
	})
	if recDateIfRange.Code != http.StatusPartialContent || recDateIfRange.Body.String() != "0123" {
		t.Fatalf("If-Range with Last-Modified date failed: code=%d body=%q", recDateIfRange.Code, recDateIfRange.Body.String())
	}

	// 2. Representation-distinct ETags across identity, .br sidecar, .gz sidecar, and live-gzip.
	recIdentity := serveOnce(t, rt.Handler, "", "/assets/app.js", nil)
	recBr := serveOnce(t, rt.Handler, "", "/assets/app.js", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "br, gzip")
	})
	recGz := serveOnce(t, rt.Handler, "", "/assets/app.js", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "gzip")
	})
	recLiveGz := serveOnce(t, rt.Handler, "", "/assets/live.js", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "gzip")
	})

	etagIdentity := recIdentity.Header().Get("ETag")
	etagBr := recBr.Header().Get("ETag")
	etagGz := recGz.Header().Get("ETag")
	etagLive := recLiveGz.Header().Get("ETag")

	if etagIdentity == "" || etagBr == "" || etagGz == "" || etagLive == "" {
		t.Fatalf("missing ETag(s): id=%q br=%q gz=%q live=%q", etagIdentity, etagBr, etagGz, etagLive)
	}
	if etagIdentity == etagBr || etagIdentity == etagGz || etagBr == etagGz {
		t.Fatalf("representation ETag collision! id=%q br=%q gz=%q", etagIdentity, etagBr, etagGz)
	}
	if strings.HasPrefix(etagIdentity, "W/") || strings.HasPrefix(etagBr, "W/") || strings.HasPrefix(etagGz, "W/") {
		t.Fatalf("exact on-disk/sidecar representations must use strong ETags: id=%q br=%q gz=%q", etagIdentity, etagBr, etagGz)
	}
	if !strings.HasPrefix(etagLive, "W/") {
		t.Fatalf("dynamically streamed live-gzip must emit weak ETag, got %q", etagLive)
	}

	// Cross-representation safety: sending the .br ETag while requesting identity MUST return 200 raw JS (not a poisoned 304!).
	recCrossRep := serveOnce(t, rt.Handler, "", "/assets/app.js", func(r *http.Request) {
		r.Header.Set("If-None-Match", etagBr)
	})
	if recCrossRep.Code != http.StatusOK || recCrossRep.Body.String() != jsRaw {
		t.Fatalf("If-None-Match with .br ETag on identity request returned %d (want 200 raw)", recCrossRep.Code)
	}
	// Matching .br ETag with Accept-Encoding: br returns 304 Not Modified.
	recMatchBr := serveOnce(t, rt.Handler, "", "/assets/app.js", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "br")
		r.Header.Set("If-None-Match", etagBr)
	})
	if recMatchBr.Code != http.StatusNotModified || recMatchBr.Body.Len() != 0 {
		t.Fatalf("matching .br If-None-Match returned %d len=%d, want 304", recMatchBr.Code, recMatchBr.Body.Len())
	}

	// 3. If-Modified-Since (without If-None-Match) returns 304 across .br sidecar, live-gzip, raw file, and InMemoryAsset.
	imsDate := fixedMod.UTC().Format(http.TimeFormat)
	for _, tc := range []struct {
		path string
		ae   string
		ims  string
	}{
		{"/assets/app.js", "br", imsDate},
		{"/assets/live.js", "gzip", imsDate},
		{"/media/clip.mp4", "", imsDate},
		{"/__env.js", "gzip", time.Now().UTC().Add(time.Minute).Format(http.TimeFormat)},
		{"/", "gzip", time.Now().UTC().Add(time.Minute).Format(http.TimeFormat)},
	} {
		rec := serveOnce(t, rt.Handler, "", tc.path, func(r *http.Request) {
			if tc.ae != "" {
				r.Header.Set("Accept-Encoding", tc.ae)
			}
			r.Header.Set("If-Modified-Since", tc.ims)
		})
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("If-Modified-Since on %s (ae=%q) = %d len=%d, want 304", tc.path, tc.ae, rec.Code, rec.Body.Len())
		}
	}
}

func TestTier1SymmetricProxyRedirectAndTrustedOriginSafety(t *testing.T) {
	// Backend 1: plain upstream mounted at `/api/` (no strip) and `strip:/stripped/`
	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/api/login":
			w.Header().Set("Location", base+"/api/session?ok=1")
			w.WriteHeader(http.StatusFound)
		case "/users":
			// FastAPI-style trailing-slash redirect using inbound Host (`127.0.0.1:PORT`)
			w.Header().Set("Location", base+"/users/?active=true")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/":
			w.Header().Set("Location", base+"/")
			w.WriteHeader(http.StatusMovedPermanently)
		case "/oauth/callback":
			// Origin-relative redirect to frontend SPA route — must NOT be prefixed with /stripped!
			w.Header().Set("Location", "/dashboard?welcome=1")
			w.WriteHeader(http.StatusFound)
		case "/oauth/google":
			// External OAuth redirect — must NEVER be rewritten!
			w.Header().Set("Location", "https://accounts.google.com/o/oauth2/v2/auth?client_id=xyz")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer b1.Close()

	// Backend 2: upstream with base path `/v1` (`strip:/v1api/=http://127.0.0.1:PORT/v1`)
	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/abs":
			w.Header().Set("Location", "http://"+r.Host+"/v1/items?page=2")
			w.WriteHeader(http.StatusFound)
		case "/v1/rel":
			w.Header().Set("Location", "/v1/items?page=2")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer b2.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "home")

	rt, err := NewServerRuntime(config.Config{
		RootDir:        root,
		SPAMode:        true,
		Quiet:          true,
		TrustedProxies: []string{"10.0.0.0/8"},
		ProxyRules: []string{
			"/api/=" + b1.URL,
			"strip:/stripped/=" + b1.URL,
			"strip:/v1api/=" + b2.URL + "/v1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Direct untrusted peer spoofing X-Forwarded-Host / X-Forwarded-Proto MUST NOT poison Location!
	recUntrusted := serveOnce(t, rt.Handler, "app.example.com", "/api/login", func(r *http.Request) {
		r.RemoteAddr = "198.51.100.77:54321"
		r.Header.Set("X-Forwarded-Host", "evil.attacker.tld")
		r.Header.Set("X-Forwarded-Proto", "https")
	})
	if recUntrusted.Code != http.StatusFound || recUntrusted.Header().Get("Location") != "http://app.example.com/api/session?ok=1" {
		t.Fatalf("untrusted X-Forwarded-Host/Proto affected Location: code=%d loc=%q", recUntrusted.Code, recUntrusted.Header().Get("Location"))
	}

	// 2. Trusted edge proxy (`10.0.0.2`) supplying X-Forwarded-Proto: https & X-Forwarded-Host rewrites cleanly to https://shop.example.com!
	recTrusted := serveOnce(t, rt.Handler, "internal-pod:8080", "/api/login", func(r *http.Request) {
		r.RemoteAddr = "10.0.0.2:41234"
		r.Header.Set("X-Forwarded-Host", "shop.example.com")
		r.Header.Set("X-Forwarded-Proto", "https")
	})
	if recTrusted.Header().Get("Location") != "https://shop.example.com/api/session?ok=1" {
		t.Fatalf("trusted proxy Location = %q, want https://shop.example.com/api/session?ok=1", recTrusted.Header().Get("Location"))
	}

	// 3. `strip:/stripped/` maps upstream `http://127.0.0.1:PORT/users/?active=true` -> `http://app.example.com/stripped/users/?active=true`
	// and preserves trailing slash on root `http://127.0.0.1:PORT/` -> `http://app.example.com/stripped/`.
	recStrip := serveOnce(t, rt.Handler, "app.example.com", "/stripped/users", nil)
	if recStrip.Header().Get("Location") != "http://app.example.com/stripped/users/?active=true" {
		t.Fatalf("strip Location = %q, want http://app.example.com/stripped/users/?active=true", recStrip.Header().Get("Location"))
	}
	recStripRoot := serveOnce(t, rt.Handler, "app.example.com", "/stripped", nil)
	if recStripRoot.Header().Get("Location") != "http://app.example.com/stripped/" {
		t.Fatalf("strip root Location = %q, want http://app.example.com/stripped/", recStripRoot.Header().Get("Location"))
	}

	// 4. `strip:/v1api/=http://.../v1` rewrites both absolute and `/v1/...` origin-relative Location headers.
	recV1Abs := serveOnce(t, rt.Handler, "app.example.com", "/v1api/abs", nil)
	if recV1Abs.Header().Get("Location") != "http://app.example.com/v1api/items?page=2" {
		t.Fatalf("v1 absolute Location = %q", recV1Abs.Header().Get("Location"))
	}
	recV1Rel := serveOnce(t, rt.Handler, "app.example.com", "/v1api/rel", nil)
	if recV1Rel.Header().Get("Location") != "/v1api/items?page=2" {
		t.Fatalf("v1 relative Location = %q, want /v1api/items?page=2", recV1Rel.Header().Get("Location"))
	}

	// 5. SPA OAuth callback (`Location: /dashboard?welcome=1`) and external Google OAuth redirect stay untouched!
	recSPAOAuth := serveOnce(t, rt.Handler, "app.example.com", "/stripped/oauth/callback", nil)
	if recSPAOAuth.Header().Get("Location") != "/dashboard?welcome=1" {
		t.Fatalf("OAuth SPA root redirect was corrupted: %q", recSPAOAuth.Header().Get("Location"))
	}
	recGoogle := serveOnce(t, rt.Handler, "app.example.com", "/stripped/oauth/google", nil)
	if recGoogle.Header().Get("Location") != "https://accounts.google.com/o/oauth2/v2/auth?client_id=xyz" {
		t.Fatalf("external OAuth redirect was corrupted: %q", recGoogle.Header().Get("Location"))
	}
}

func TestTier1Custom404HTMLConfinementCompressionAndAuthSafety(t *testing.T) {
	root := t.TempDir()
	custom404 := "<!doctype html><html><head><title>Lost</title></head><body><h1>Custom Astro 404</h1>" + strings.Repeat("!", 1100) + "</body></html>"
	writeTestFile(t, root, "index.html", "<h1>Static Docs</h1>")
	writeTestFile(t, root, "404.html", custom404)
	writeTestFile(t, root, "404.html.br", "CUSTOM_404_BROTLI_SIDECAR")

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		SPAMode:           false,
		EnableCompression: true,
		Quiet:             true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Missing route in non-SPA static mode returns HTTP 404 with custom 404.html (and negotiates .br / live-gzip!).
	recRaw404 := serveOnce(t, rt.Handler, "", "/unknown/article", nil)
	if recRaw404.Code != http.StatusNotFound || recRaw404.Body.String() != custom404 {
		t.Fatalf("custom 404 raw = %d bodyLen=%d", recRaw404.Code, recRaw404.Body.Len())
	}
	if recRaw404.Header().Get("ETag") != "" {
		t.Fatalf("404 error document must not emit ETag validator: %q", recRaw404.Header().Get("ETag"))
	}

	recBr404 := serveOnce(t, rt.Handler, "", "/unknown/article", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "br")
		r.Header.Set("If-None-Match", "*")
	})
	if recBr404.Code != http.StatusNotFound || recBr404.Header().Get("Content-Encoding") != "br" || recBr404.Body.String() != "CUSTOM_404_BROTLI_SIDECAR" {
		t.Fatalf("custom 404 br/If-None-Match = %d enc=%q body=%q (must stay 404, never 304!)",
			recBr404.Code, recBr404.Header().Get("Content-Encoding"), recBr404.Body.String())
	}

	recGz404 := serveOnce(t, rt.Handler, "", "/unknown/article", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "gzip")
	})
	if recGz404.Code != http.StatusNotFound || recGz404.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("custom 404 live-gzip = %d enc=%q", recGz404.Code, recGz404.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(recGz404.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	unz, _ := io.ReadAll(gr)
	_ = gr.Close()
	if string(unz) != custom404 {
		t.Fatal("custom 404 live-gzip payload mismatch")
	}

	// HEAD on missing route returns 404 with zero body bytes.
	reqHead := httptest.NewRequest(http.MethodHead, "/unknown/article", nil)
	recHead := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusNotFound || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /unknown/article = %d len=%d, want 404 len=0", recHead.Code, recHead.Body.Len())
	}

	// 2. Security invariant A: symlinked 404.html escaping root MUST be rejected by *os.Root and fall back to plain-text 404!
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("OUTSIDE_ROOT_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	symRoot := t.TempDir()
	writeTestFile(t, symRoot, "index.html", "ok")
	if err := os.Symlink(outsideSecret, filepath.Join(symRoot, "404.html")); err != nil {
		t.Skipf("symlink unsupported on platform: %v", err)
	}
	rtSym, err := NewServerRuntime(config.Config{RootDir: symRoot, Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rtSym.Close()

	recSym := serveOnce(t, rtSym.Handler, "", "/missing", nil)
	if recSym.Code != http.StatusNotFound || strings.Contains(recSym.Body.String(), "OUTSIDE_ROOT_SECRET") {
		t.Fatalf("symlinked 404.html leaked secret! code=%d body=%q", recSym.Code, recSym.Body.String())
	}

	// 3. Security invariant B: Basic Auth rule protecting `/404.html` must prevent unauthenticated `/missing` from reading `404.html`.
	cred, err := ingress.HashBasicAuthPassword("ops", "guard-404-pw")
	if err != nil {
		t.Fatal(err)
	}
	rtGuarded, err := NewServerRuntime(config.Config{
		RootDir:        root,
		Quiet:          true,
		BasicAuthSpecs: []string{"/404.html=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtGuarded.Close()

	recUnauthMissing := serveOnce(t, rtGuarded.Handler, "", "/missing", nil)
	if recUnauthMissing.Code != http.StatusNotFound || strings.Contains(recUnauthMissing.Body.String(), "Custom Astro 404") {
		t.Fatalf("protected /404.html leaked on unauthenticated 404! code=%d body=%q", recUnauthMissing.Code, recUnauthMissing.Body.String())
	}
}

func TestTier1DeclareOnceHeaderPolicyAuthenticatedCORSPreflightAndNginxTranslation(t *testing.T) {
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("X-Frame-Options", "ALLOW-FROM-UPSTREAM")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>App</h1>")
	writeTestFile(t, root, "embed/widget.html", "<h1>Embeddable Widget</h1>")
	writeTestFile(t, root, "wasm/engine.wasm", "\x00asm\x01\x00\x00\x00")

	cred, err := ingress.HashBasicAuthPassword("apiuser", "cors-preflight-pw")
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		RootDir:    root,
		SPAMode:    true,
		EnableCORS: true,
		Quiet:      true,
		HeaderSpecs: []string{
			"Content-Security-Policy: default-src 'self'",
			"Permissions-Policy: camera=(self), microphone=(self)",
			"/embed/=X-Frame-Options:",
			"/wasm/=Cross-Origin-Opener-Policy: same-origin",
			"/wasm/=Cross-Origin-Embedder-Policy: require-corp",
		},
		BasicAuthSpecs: []string{"/api/=" + cred},
		ProxyRules:     []string{"/api/=" + upstream.URL},
	}

	if _, err := config.InspectConfig(cfg); err != nil {
		t.Fatalf("InspectConfig valid header policy failed: %v", err)
	}
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	// 1. Site-wide CSP & overridden Permissions-Policy apply, while `/embed/` suppresses X-Frame-Options and `/wasm/` adds COOP/COEP.
	recHome := serveOnce(t, rt.Handler, "", "/", nil)
	if recHome.Header().Get("Content-Security-Policy") != "default-src 'self'" ||
		recHome.Header().Get("Permissions-Policy") != "camera=(self), microphone=(self)" ||
		recHome.Header().Get("X-Frame-Options") != "SAMEORIGIN" ||
		!strings.Contains(recHome.Header().Get("Access-Control-Expose-Headers"), "ETag") {
		t.Fatalf("unexpected root headers: %+v", recHome.Header())
	}

	recEmbed := serveOnce(t, rt.Handler, "", "/embed/widget.html", nil)
	if recEmbed.Header().Get("X-Frame-Options") != "" {
		t.Fatalf("expected X-Frame-Options suppressed on /embed/widget.html, got %q", recEmbed.Header().Get("X-Frame-Options"))
	}

	recWasm := serveOnce(t, rt.Handler, "", "/wasm/engine.wasm", nil)
	if recWasm.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" ||
		recWasm.Header().Get("Cross-Origin-Embedder-Policy") != "require-corp" {
		t.Fatalf("missing COOP/COEP on /wasm/: %+v", recWasm.Header())
	}

	// 2. Browser CORS preflight OPTIONS (without Authorization!) on Basic-Auth-protected `/api/items` returns 204
	// with Access-Control-Allow-Headers + proxy methods and 0 upstream hits, while unauthenticated GET still returns 401!
	reqPre := httptest.NewRequest(http.MethodOptions, "http://app.example.com/api/items", nil)
	reqPre.Header.Set("Origin", "https://spa.example.com")
	reqPre.Header.Set("Access-Control-Request-Method", "POST")
	reqPre.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
	recPre := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recPre, reqPre)
	if recPre.Code != http.StatusNoContent || recPre.Body.Len() != 0 || upstreamHits.Load() != 0 {
		t.Fatalf("CORS preflight failed: code=%d len=%d upstreamHits=%d", recPre.Code, recPre.Body.Len(), upstreamHits.Load())
	}
	if !strings.Contains(recPre.Header().Get("Access-Control-Allow-Headers"), "Authorization") ||
		!strings.Contains(recPre.Header().Get("Access-Control-Allow-Methods"), "POST") ||
		recPre.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("incomplete CORS preflight headers: %+v", recPre.Header())
	}

	recUnauthAPI := serveOnce(t, rt.Handler, "app.example.com", "/api/items", nil)
	if recUnauthAPI.Code != http.StatusUnauthorized || upstreamHits.Load() != 0 {
		t.Fatalf("unauthenticated GET /api/items bypassed Basic Auth! code=%d hits=%d", recUnauthAPI.Code, upstreamHits.Load())
	}

	// Authenticated GET /api/items preserves upstream's custom X-Frame-Options while applying site-wide CSP!
	recAuthAPI := serveOnce(t, rt.Handler, "app.example.com", "/api/items", func(r *http.Request) {
		r.SetBasicAuth("apiuser", "cors-preflight-pw")
	})
	if recAuthAPI.Code != http.StatusOK ||
		recAuthAPI.Header().Get("X-Frame-Options") != "ALLOW-FROM-UPSTREAM" ||
		recAuthAPI.Header().Get("Content-Security-Policy") != "default-src 'self'" {
		t.Fatalf("proxied header merge mismatch: code=%d headers=%+v", recAuthAPI.Code, recAuthAPI.Header())
	}

	// 3. Invalid `-header` rules fail `InspectConfig` (`zerven validate`) and `NewServerRuntime` identically.
	for _, badRule := range []string{
		"Transfer-Encoding: chunked",
		"X-Evil: a\r\nb: c",
		"/../escape/=X-Test: 1",
		"/missing-equals",
	} {
		badCfg := config.Config{RootDir: root, HeaderSpecs: []string{badRule}}
		if _, err := config.InspectConfig(badCfg); err == nil {
			t.Fatalf("InspectConfig accepted bad header rule %q", badRule)
		}
		if badRT, err := NewServerRuntime(badCfg); err == nil {
			badRT.Close()
			t.Fatalf("NewServerRuntime accepted bad header rule %q", badRule)
		}
	}

	// 4. `zerven from-nginx` translates `add_header`, `proxy_redirect default;`, and `error_page 404 /404.html;` with 0 manual-review items!
	nginxConf := `
server {
    listen 80;
    server_name docs.example.com;
    root /var/www/docs;
    error_page 404 /404.html;
    add_header Content-Security-Policy "default-src 'self'" always;
    location /wasm/ {
        add_header Cross-Origin-Opener-Policy "same-origin" always;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:9000/;
        proxy_redirect default;
    }
}
`
	imp, err := nginx.ConvertNginxString(nginxConf, "")
	if err != nil {
		t.Fatalf("ConvertNginxString: %v", err)
	}
	if imp.ManualReviewCount != 0 {
		var sb strings.Builder
		imp.WriteReport(&sb)
		t.Fatalf("expected 0 manual-review items on Tier-1 nginx config, got %d:\n%s", imp.ManualReviewCount, sb.String())
	}
	tmpJSON := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(tmpJSON, imp.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var loaded config.Config
	if err := config.ApplyConfigFile(tmpJSON, flag.NewFlagSet("tier1", flag.ContinueOnError), &loaded); err != nil {
		t.Fatalf("ApplyConfigFile on converted JSON failed: %v", err)
	}
	if len(loaded.HeaderSpecs) != 2 {
		t.Fatalf("expected 2 translated HeaderSpecs, got %+v", loaded.HeaderSpecs)
	}
}
