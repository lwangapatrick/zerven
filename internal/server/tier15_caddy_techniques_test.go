package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
)

func TestTier15CleanHTMLURLsSiblingDirLayoutMultiPageEnvAndAuthSafety(t *testing.T) {
	out := t.TempDir()
	writeTestFile(t, out, "index.html", "<!doctype html><html><head><title>Home</title></head><body>HOME_SSR</body></html>")
	writeTestFile(t, out, "pricing.html", "<!doctype html><html><head><title>Pricing</title></head><body>PRICING_SSR</body></html>")
	// Next.js / Astro / VitePress sibling layout: `blog.html` + `blog/post-1.html` (no `blog/index.html`)
	writeTestFile(t, out, "blog.html", "<!doctype html><html><head><title>Blog</title></head><body>BLOG_INDEX_SSR</body></html>")
	writeTestFile(t, out, "blog/post-1.html", "<!doctype html><html><head><title>Post 1</title></head><body>POST_1_SSR</body></html>")
	// Traditional directory with its own index.html
	writeTestFile(t, out, "docs/index.html", "<!doctype html><html><head><title>Docs</title></head><body>DOCS_DIR_INDEX</body></html>")
	// Protected page guarded by `/secret.html=...`
	writeTestFile(t, out, "secret.html", "<!doctype html><html><head></head><body>CROWN_SECRET_HTML</body></html>")
	writeTestFile(t, out, "404.html", "<!doctype html><html><head><title>404</title></head><body>CUSTOM_STATIC_404</body></html>")

	cred, err := ingress.HashBasicAuthPassword("ops", "clean-url-auth-pw")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Next.js Static Export mode (`SPAMode: true`, `EnvPrefix: "NEXT_PUBLIC_"`):
	rtSPA, err := NewServerRuntime(config.Config{
		RootDir:           out,
		SPAMode:           true,
		EnableCompression: true,
		Quiet:             true,
		EnvPrefix:         "NEXT_PUBLIC_",
		Environ:           []string{"NEXT_PUBLIC_API_ORIGIN=https://api.prod.example.com"},
		BasicAuthSpecs:    []string{"/secret.html=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtSPA.Close()

	for _, tc := range []struct {
		target   string
		wantBody string
	}{
		{"/", "HOME_SSR"},
		{"/pricing", "PRICING_SSR"},
		{"/blog", "BLOG_INDEX_SSR"},
		{"/blog/post-1", "POST_1_SSR"},
		{"/docs/", "DOCS_DIR_INDEX"},
		{"/orders/dynamic-42", "HOME_SSR"}, // dynamic client route still falls back to root index.html
	} {
		rec := serveOnce(t, rtSPA.Handler, "", tc.target, nil)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, tc.wantBody) {
			t.Fatalf("GET %s = %d body=%q (want %q)", tc.target, rec.Code, body, tc.wantBody)
		}
		if !strings.Contains(body, `"NEXT_PUBLIC_API_ORIGIN":"https://api.prod.example.com"`) {
			t.Fatalf("GET %s missing runtime NEXT_PUBLIC_* injection in subpage HTML: %q", tc.target, body)
		}
	}

	// Traditional directory `/docs` (with `docs/index.html`) still redirects `301 -> /docs/`.
	recDocsDir := serveOnce(t, rtSPA.Handler, "", "/docs", nil)
	if recDocsDir.Code != http.StatusMovedPermanently || recDocsDir.Header().Get("Location") != "/docs/" {
		t.Fatalf("GET /docs = %d loc=%q, want 301 /docs/", recDocsDir.Code, recDocsDir.Header().Get("Location"))
	}

	// Updating `pricing.html` on disk invalidates the RAM env-injected cache entry automatically.
	time.Sleep(5 * time.Millisecond)
	writeTestFile(t, out, "pricing.html", "<!doctype html><html><head><title>Pricing v2</title></head><body>PRICING_V2_UPDATED</body></html>")
	recPricingV2 := serveOnce(t, rtSPA.Handler, "", "/pricing", nil)
	if !strings.Contains(recPricingV2.Body.String(), "PRICING_V2_UPDATED") ||
		!strings.Contains(recPricingV2.Body.String(), `"NEXT_PUBLIC_API_ORIGIN"`) {
		t.Fatalf("modified pricing.html served stale cached HTML: %q", recPricingV2.Body.String())
	}

	// Adversarial Basic Auth invariant: `GET /secret` resolving to `/secret.html` MUST challenge with 401 (never bypass or SPA-fallback!).
	recSecretUnauth := serveOnce(t, rtSPA.Handler, "", "/secret", nil)
	if recSecretUnauth.Code != http.StatusUnauthorized || strings.Contains(recSecretUnauth.Body.String(), "CROWN_SECRET_HTML") {
		t.Fatalf("unauthenticated clean URL /secret bypassed /secret.html Basic Auth! code=%d body=%q",
			recSecretUnauth.Code, recSecretUnauth.Body.String())
	}
	recSecretAuth := serveOnce(t, rtSPA.Handler, "", "/secret", func(r *http.Request) {
		r.SetBasicAuth("ops", "clean-url-auth-pw")
	})
	if recSecretAuth.Code != http.StatusOK || !strings.Contains(recSecretAuth.Body.String(), "CROWN_SECRET_HTML") {
		t.Fatalf("authenticated clean URL /secret failed: code=%d body=%q", recSecretAuth.Code, recSecretAuth.Body.String())
	}

	// 2. Non-SPA static site (`Astro` / `VitePress`, `SPAMode: false`) injects `PUBLIC_*` into both clean subpages and `/404.html`.
	rtStatic, err := NewServerRuntime(config.Config{
		RootDir:           out,
		SPAMode:           false,
		EnableCompression: true,
		Quiet:             true,
		EnvPrefix:         "PUBLIC_",
		Environ:           []string{"PUBLIC_STAGE=eu"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtStatic.Close()

	rec404 := serveOnce(t, rtStatic.Handler, "", "/nonexistent-page", nil)
	if rec404.Code != http.StatusNotFound ||
		!strings.Contains(rec404.Body.String(), "CUSTOM_STATIC_404") ||
		!strings.Contains(rec404.Body.String(), `"PUBLIC_STAGE":"eu"`) {
		t.Fatalf("non-SPA /404.html missing status 404 or runtime env injection: code=%d body=%q",
			rec404.Code, rec404.Body.String())
	}
}

func TestTier15ProxyStreamingGzipAndExclusions(t *testing.T) {
	largeJSON := `{"items":[` + strings.Repeat(`{"id":1,"name":"zerven-proxy-gzip"},`, 80) + `{"id":2}]}`
	ssePayload := strings.Repeat("data: live-tick-event-payload\n\n", 100)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/large":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("ETag", `"orders-v1"`)
			_, _ = io.WriteString(w, largeJSON)
		case "/api/chunked-large":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, largeJSON)
		case "/api/small":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"small-v1"`)
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/api/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, ssePayload)
		case "/api/no-transform":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "private, no-transform")
			_, _ = io.WriteString(w, largeJSON)
		case "/api/pre-encoded":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, strings.Repeat("PRE_BROTLI_", 200))
		}
	}))
	defer upstream.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "ok")

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		EnableCompression: true,
		Quiet:             true,
		ProxyRules:        []string{"/api/=" + upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Large JSON (`>= 1 KiB`, both Content-Length and chunked) compresses with gzip and weakens strong ETag.
	for _, target := range []string{"/api/large", "/api/chunked-large"} {
		rec := serveOnce(t, rt.Handler, "", target, func(r *http.Request) {
			r.Header.Set("Accept-Encoding", "br, gzip")
		})
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s Content-Encoding = %q, want gzip (code=%d)", target, rec.Header().Get("Content-Encoding"), rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
			t.Fatalf("%s missing Vary: Accept-Encoding: %+v", target, rec.Header())
		}
		if target == "/api/large" && rec.Header().Get("ETag") != `W/"orders-v1"` {
			t.Fatalf("expected strong upstream ETag weakened to W/\"orders-v1\", got %q", rec.Header().Get("ETag"))
		}
		gr, gErr := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if gErr != nil {
			t.Fatalf("%s gzip.NewReader: %v", target, gErr)
		}
		decoded, _ := io.ReadAll(gr)
		_ = gr.Close()
		if string(decoded) != largeJSON {
			t.Fatalf("%s gunzipped payload mismatch", target)
		}
	}

	// 2. Small JSON (`< 1 KiB`) stays uncompressed and keeps strong ETag while advertising Vary: Accept-Encoding.
	recSmall := serveOnce(t, rt.Handler, "", "/api/small", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "gzip")
	})
	if recSmall.Header().Get("Content-Encoding") != "" || recSmall.Header().Get("ETag") != `"small-v1"` || recSmall.Body.String() != `{"ok":true}` {
		t.Fatalf("small JSON should not be gzipped: enc=%q etag=%q body=%q",
			recSmall.Header().Get("Content-Encoding"), recSmall.Header().Get("ETag"), recSmall.Body.String())
	}

	// 3. SSE (`text/event-stream`), `Cache-Control: no-transform`, pre-encoded `br`, and `HEAD` MUST NOT be gzipped!
	recSSE := serveOnce(t, rt.Handler, "", "/api/sse", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "gzip")
	})
	if recSSE.Header().Get("Content-Encoding") != "" || recSSE.Body.String() != ssePayload {
		t.Fatalf("SSE stream was unexpectedly compressed: enc=%q", recSSE.Header().Get("Content-Encoding"))
	}

	recNoTransform := serveOnce(t, rt.Handler, "", "/api/no-transform", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "gzip")
	})
	if recNoTransform.Header().Get("Content-Encoding") != "" || recNoTransform.Body.String() != largeJSON {
		t.Fatalf("Cache-Control: no-transform was violated: enc=%q", recNoTransform.Header().Get("Content-Encoding"))
	}

	recPreBr := serveOnce(t, rt.Handler, "", "/api/pre-encoded", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "br, gzip")
	})
	if recPreBr.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("pre-encoded upstream br response was altered: enc=%q", recPreBr.Header().Get("Content-Encoding"))
	}

	reqHead := httptest.NewRequest(http.MethodHead, "/api/large", nil)
	reqHead.Header.Set("Accept-Encoding", "gzip")
	recHead := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Header().Get("Content-Encoding") != "" || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /api/large emitted unexpected gzip headers/body: enc=%q len=%d",
			recHead.Header().Get("Content-Encoding"), recHead.Body.Len())
	}
}

func TestTier15OnDemandDevHTTPSForSitesSIGHUPAndSamePortHTTPToHTTPS308(t *testing.T) {
	t.Setenv("ZERVEN_CA_DIR", t.TempDir())

	appRoot := t.TempDir()
	wildRoot := t.TempDir()
	adminRoot := t.TempDir()
	writeTestFile(t, appRoot, "index.html", "APP_SITE_OK")
	writeTestFile(t, wildRoot, "index.html", "WILD_SITE_OK")
	writeTestFile(t, adminRoot, "index.html", "ADMIN_ADDED_VIA_RELOAD")

	initialCfg := config.Config{
		HTTPS: true,
		Quiet: true,
		Sites: map[string]config.Config{
			"app.dev.test":  {RootDir: appRoot, Quiet: true},
			"*.tenant.test": {RootDir: wildRoot, Quiet: true},
		},
	}

	rr, _, err := NewReloadableRuntime(initialCfg, time.Hour)
	if err != nil {
		t.Fatalf("NewReloadableRuntime: %v", err)
	}
	defer rr.Close()

	issuer, tlsCfg, _, err := tlsutil.NewEphemeralCAIssuer("app.dev.test", "*.tenant.test")
	if err != nil {
		t.Fatalf("NewEphemeralCAIssuer: %v", err)
	}
	rr.SetEphemeralIssuer(issuer)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(rawLn.Addr().String())

	srv := &http.Server{
		Handler:   rr,
		TLSConfig: tlsCfg,
	}
	go func() {
		_ = srv.ServeTLS(tlsutil.WrapPlainHTTPRedirectListener(rawLn, rr.AllowsTLSRedirectHost), "", "")
	}()
	defer func() { _ = srv.Close() }()

	// Trust ONLY the local Root CA (`Certificates[0].Certificate[1]`).
	caCert, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	httpsClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, rawLn.Addr().String())
			},
		},
	}

	// 1. HTTPS requests to configured `"sites"` (`app.dev.test`, `alpha.tenant.test`) verify against local Root CA AND suppress HSTS!
	for _, tc := range []struct {
		host string
		want string
	}{
		{"app.dev.test", "APP_SITE_OK"},
		{"alpha.tenant.test", "WILD_SITE_OK"},
	} {
		resp, gErr := httpsClient.Get("https://" + net.JoinHostPort(tc.host, port) + "/")
		if gErr != nil {
			t.Fatalf("HTTPS GET %s failed CA/SAN verification: %v", tc.host, gErr)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != tc.want {
			t.Fatalf("HTTPS GET %s = %d %q, want 200 %q", tc.host, resp.StatusCode, string(b), tc.want)
		}
		if hsts := resp.Header.Get("Strict-Transport-Security"); hsts != "" {
			t.Fatalf("child site %s emitted HSTS in local -https dev mode: %q", tc.host, hsts)
		}
	}

	// 2. Reload (`SIGHUP`) adding a brand-new site `"admin.new.test"` dynamically mints a valid local-CA leaf cert on demand!
	reloadedCfg := config.Config{
		HTTPS: true,
		Quiet: true,
		Sites: map[string]config.Config{
			"app.dev.test":   {RootDir: appRoot, Quiet: true},
			"*.tenant.test":  {RootDir: wildRoot, Quiet: true},
			"admin.new.test": {RootDir: adminRoot, Quiet: true},
		},
	}
	if err := rr.Reload(reloadedCfg); err != nil {
		t.Fatalf("rr.Reload: %v", err)
	}
	respNew, err := httpsClient.Get("https://" + net.JoinHostPort("admin.new.test", port) + "/")
	if err != nil {
		t.Fatalf("on-demand SNI leaf for newly reloaded site failed CA/SAN verification: %v", err)
	}
	bNew, _ := io.ReadAll(respNew.Body)
	_ = respNew.Body.Close()
	if respNew.StatusCode != http.StatusOK || string(bNew) != "ADMIN_ADDED_VIA_RELOAD" {
		t.Fatalf("reloaded site response = %d %q", respNew.StatusCode, string(bNew))
	}

	// Unconfigured SNI probe must NOT receive a valid certificate for `unconfigured.evil.test`.
	if badResp, badErr := httpsClient.Get("https://" + net.JoinHostPort("unconfigured.evil.test", port) + "/"); badErr == nil {
		_ = badResp.Body.Close()
		t.Fatal("expected TLS hostname verification failure for unconfigured SNI host")
	}

	// 3. Plaintext HTTP spoken accidentally to the HTTPS port receives a hardened 308 Permanent Redirect!
	sendRawPlainHTTP := func(rawReq string) *http.Response {
		t.Helper()
		conn, dErr := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
		if dErr != nil {
			t.Fatal(dErr)
		}
		defer func() { _ = conn.Close() }()
		if _, wErr := io.WriteString(conn, rawReq); wErr != nil {
			t.Fatal(wErr)
		}
		resp, rErr := http.ReadResponse(bufio.NewReader(conn), nil)
		if rErr != nil {
			t.Fatalf("ReadResponse on plain HTTP to TLS port: %v", rErr)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	resp308 := sendRawPlainHTTP("POST /api/webhook?event=paid HTTP/1.1\r\nHost: app.dev.test:9999\r\nContent-Length: 0\r\n\r\n")
	wantLoc := "https://" + net.JoinHostPort("app.dev.test", port) + "/api/webhook?event=paid"
	if resp308.StatusCode != http.StatusPermanentRedirect || resp308.Header.Get("Location") != wantLoc {
		t.Fatalf("plain HTTP on TLS port = %d Location=%q, want 308 %q",
			resp308.StatusCode, resp308.Header.Get("Location"), wantLoc)
	}

	// 4. Adversarial Host-header open-redirect probe (`Host: evil-phishing.com`) MUST be rejected with 421 and NO Location header!
	resp421 := sendRawPlainHTTP("GET /login HTTP/1.1\r\nHost: evil-phishing.com\r\n\r\n")
	if resp421.StatusCode != http.StatusMisdirectedRequest || resp421.Header.Get("Location") != "" {
		t.Fatalf("unconfigured Host on TLS-port plain HTTP = %d Location=%q, want 421 with empty Location",
			resp421.StatusCode, resp421.Header.Get("Location"))
	}

	// Malformed / encoded-slash / protocol-relative targets return 400 Bad Request!
	for _, badTarget := range []string{"//evil.com/x", "/%2fadmin", "/../secret"} {
		resp400 := sendRawPlainHTTP("GET " + badTarget + " HTTP/1.1\r\nHost: app.dev.test\r\n\r\n")
		if resp400.StatusCode != http.StatusBadRequest || resp400.Header.Get("Location") != "" {
			t.Fatalf("bad target %q = %d Location=%q, want 400", badTarget, resp400.StatusCode, resp400.Header.Get("Location"))
		}
	}
}
