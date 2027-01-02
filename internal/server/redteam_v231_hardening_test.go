package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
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
	"github.com/lwangapatrick/zerven/v2/internal/static"
)

func TestProxy1xxInterimResponsesPreserveErrorAndRedirectStatusCodes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Emit an explicit 103 Early Hints interim header before reading body (and net/http
		// automatically emits 100 Continue when Expect: 100-continue is read).
		w.Header().Add("Link", "</app.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		_, _ = io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/notfound":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		case "/api/unauth":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		case "/api/redirect":
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
		case "/api/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, strings.Repeat(`{"error":"boom"}`, 128))
		}
	}))
	defer upstream.Close()

	rt, err := NewServerRuntime(config.Config{
		Quiet:             true,
		EnableCompression: true,
		ProxyRules:        []string{"/api=" + upstream.URL},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	front := httptest.NewServer(rt.Handler)
	defer front.Close()

	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, tc := range []struct {
		path       string
		wantStatus int
		wantLoc    string
	}{
		{"/api/notfound", http.StatusNotFound, ""},
		{"/api/unauth", http.StatusUnauthorized, ""},
		{"/api/redirect", http.StatusFound, "/login"},
		{"/api/fail", http.StatusInternalServerError, ""},
	} {
		req, err := http.NewRequest(http.MethodPost, front.URL+tc.path, strings.NewReader("a=b"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Expect", "100-continue")
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", tc.path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("POST %s (Expect: 100-continue + gzip) status = %d, want %d", tc.path, resp.StatusCode, tc.wantStatus)
		}
		if resp.Header.Get("X-Request-Id") == "" {
			t.Fatalf("POST %s missing X-Request-Id header after 1xx interim response", tc.path)
		}
		if tc.wantLoc != "" && resp.Header.Get("Location") != tc.wantLoc {
			t.Fatalf("POST %s Location = %q, want %q", tc.path, resp.Header.Get("Location"), tc.wantLoc)
		}
	}
}

func TestResolvedFileAuthorizationAcrossCleanURLDirectoryIndexAndSPAFallback(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<!doctype html><head></head><body>spa-shell</body>")
	writeTestFile(t, root, "private.html", "<h1>private-clean</h1>")
	writeTestFile(t, filepath.Join(root, "priv"), "index.html", "<h1>priv-dir-index</h1>")

	var backendReached atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backendReached.Add(1)
		_, _ = io.WriteString(w, "backend-ok")
	}))
	defer backend.Close()

	// 1. File-scoped IP ACLs (/private.html=, /priv/index.html=), mixed-case prefix (/api/Admin/=),
	// and zoned link-local IPv6 peers (fe80::1%eth0).
	rtACL, err := NewServerRuntime(config.Config{
		RootDir:    root,
		Quiet:      true,
		ProxyRules: []string{"/api=" + backend.URL},
		HeaderSpecs: []string{
			"/private.html=X-File-Scope: locked",
		},
		IPACLSpecs: []string{
			"/private.html=deny all",
			"/priv/index.html=deny all",
			"/api/Admin/=deny all",
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime ACL: %v", err)
	}
	defer rtACL.Close()

	for _, deniedPath := range []string{
		"/private.html",
		"/private",
		"/priv/index.html",
		"/priv/",
		"/api/Admin/x",
		"/api/admin/x",
		"/api/Admin;v=1/x",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://example.com"+deniedPath, nil)
		req.RemoteAddr = "198.51.100.25:50000"
		rec := httptest.NewRecorder()
		rtACL.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s = %d, want 403 Forbidden", deniedPath, rec.Code)
		}
	}
	if backendReached.Load() != 0 {
		t.Fatalf("case-folded /api/Admin/ bypass reached upstream %d times", backendReached.Load())
	}

	// Zoned link-local IPv6 peer must not bypass a global deny-all list.
	rtZone, err := NewServerRuntime(config.Config{
		RootDir:    root,
		Quiet:      true,
		IPACLSpecs: []string{"allow 10.0.0.0/8", "deny all"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtZone.Close()
	reqZone := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqZone.RemoteAddr = "[fe80::1%eth0]:51234"
	recZone := httptest.NewRecorder()
	rtZone.Handler.ServeHTTP(recZone, reqZone)
	if recZone.Code != http.StatusForbidden {
		t.Fatalf("zoned link-local IPv6 peer status = %d, want 403", recZone.Code)
	}

	// 2. SPA + Basic Auth scoped to /priv/index.html= and /index.html= (with PUBLIC_ runtime env active).
	cred, err := ingress.HashBasicAuthPassword("alice", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	spaCfg := config.Config{
		RootDir:   root,
		SPAMode:   true,
		Quiet:     true,
		EnvPrefix: "PUBLIC_",
		Environ:   []string{"PUBLIC_APP_MODE=staging"},
		BasicAuthSpecs: []string{
			"/priv/index.html=" + cred,
			"/index.html=" + cred,
		},
	}
	warnings, err := config.InspectConfig(spaCfg)
	if err != nil {
		t.Fatalf("InspectConfig SPA: %v", err)
	}
	sawHint := false
	for _, w := range warnings {
		if strings.Contains(w, "/index.html=") {
			sawHint = true
		}
	}
	if !sawHint {
		t.Fatalf("expected InspectConfig warning for '/index.html=' under -spa, got %v", warnings)
	}

	rtSPA, err := NewServerRuntime(spaCfg)
	if err != nil {
		t.Fatalf("NewServerRuntime SPA: %v", err)
	}
	defer rtSPA.Close()

	for _, p := range []string{"/priv/index.html", "/priv/", "/index.html", "/", "/some/spa/route"} {
		// Unauthenticated -> 401
		recUnauth := httptest.NewRecorder()
		rtSPA.Handler.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "http://example.com"+p, nil))
		if recUnauth.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d, want 401", p, recUnauth.Code)
		}

		// Authenticated -> 200
		reqAuth := httptest.NewRequest(http.MethodGet, "http://example.com"+p, nil)
		reqAuth.SetBasicAuth("alice", "correct-horse-battery")
		recAuth := httptest.NewRecorder()
		rtSPA.Handler.ServeHTTP(recAuth, reqAuth)
		if recAuth.Code != http.StatusOK {
			t.Fatalf("authenticated GET %s = %d, want 200", p, recAuth.Code)
		}
	}
}

func TestFromNginxStrictRejectsSubLocationRootNonSlashDenyAndHSTSMisclassification(t *testing.T) {
	// H3: sub-location `root` must NOT become site-wide root or report 0 manual-review items.
	h3Res, err := nginx.ConvertNginxString(`
server {
    listen 80;
    server_name subroot.example.com;
    location /static/ {
        root /srv/app;
    }
}`, "")
	if err != nil {
		t.Fatalf("H3 ConvertNginxString: %v", err)
	}
	if h3Res.ManualReviewCount == 0 {
		t.Fatalf("expected ManualReviewCount > 0 on sub-location root, got 0:\n%s", string(h3Res.JSONBytes))
	}

	// H4b: non-slash `location /admin { deny all; }` must require manual review rather than silently narrowing /admin.bak.
	h4DenyRes, err := nginx.ConvertNginxString(`
server {
    listen 80;
    server_name admin.example.com;
    root /srv/www;
    location /admin {
        deny all;
    }
}`, "")
	if err != nil {
		t.Fatalf("H4 deny ConvertNginxString: %v", err)
	}
	if h4DenyRes.ManualReviewCount == 0 {
		t.Fatalf("expected ManualReviewCount > 0 on non-slash 'location /admin { deny all; }', got 0")
	}

	// H4a + M12 + M13 + M14 end-to-end equivalence check:
	// - http-level `allow 10.0.0.0/8;` is replaced (not prepended!) by server-level `deny all;`
	// - `location /private { return 302 /login; }` redirects `/private`, `/private/data.txt`, and `/private.bak`
	// - `location = /exact { return 302 /login; }` redirects ONLY `/exact` (not `/exact/sub`)
	// - HSTS `max-age=31536000` inside `location /app/` does NOT create an `"immutable"` prefix
	// - sub-location `client_max_body_size 500m;` increments ConvertedDiffCount
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "public-home")
	writeTestFile(t, filepath.Join(root, "private"), "data.txt", "TOP-SECRET-PRIVATE")
	writeTestFile(t, filepath.Join(root, "exact"), "sub.txt", "exact-child-ok")

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "app-backend")
	}))
	defer backend.Close()

	equivConf := fmt.Sprintf(`
http {
    allow 10.0.0.0/8;

    server {
        listen 80;
        server_name equiv.example.com;
        root %s;

        allow 10.99.0.0/16;
        deny all;

        client_max_body_size 1m;

        location /private {
            return 302 /login;
        }

        location = /exact {
            return 302 /login;
        }

        location /app/ {
            client_max_body_size 500m;
            add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
            proxy_pass %s/;
        }
    }
}
`, root, backend.URL)

	res, err := nginx.ConvertNginxString(equivConf, "")
	if err != nil {
		t.Fatalf("equiv ConvertNginxString: %v", err)
	}
	if res.ManualReviewCount != 0 {
		t.Fatalf("expected 0 manual-review items on equivConf, got %d:\n%s", res.ManualReviewCount, string(res.JSONBytes))
	}
	if res.ConvertedDiffCount < 2 {
		t.Fatalf("expected ConvertedDiffCount >= 2 (non-slash return + location client_max_body_size), got %d", res.ConvertedDiffCount)
	}

	jsonPath := filepath.Join(t.TempDir(), "equiv.json")
	if err := os.WriteFile(jsonPath, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	if err := config.ApplyConfigFile(jsonPath, flag.NewFlagSet("equiv", flag.ContinueOnError), &cfg); err != nil {
		t.Fatalf("ApplyConfigFile: %v", err)
	}
	if len(cfg.ImmutablePrefixes) != 0 {
		t.Fatalf("M12 regression: HSTS max-age=31536000 turned into ImmutablePrefixes %v", cfg.ImmutablePrefixes)
	}

	rt, err := NewServerRuntime(cfg)
	if err != nil {
		t.Fatalf("NewServerRuntime equiv: %v", err)
	}
	defer rt.Close()

	// M14: 10.1.2.3 (matched http-level allow, NOT server-level 10.99.0.0/16) MUST be denied (403)!
	req10 := httptest.NewRequest(http.MethodGet, "http://equiv.example.com/index.html", nil)
	req10.Host = "equiv.example.com"
	req10.RemoteAddr = "10.1.2.3:50000"
	rec10 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec10, req10)
	if rec10.Code != http.StatusForbidden {
		t.Fatalf("M14 regression: http-level allow shadowed server-level deny (status=%d, want 403)", rec10.Code)
	}

	// H4a: 10.99.1.5 hits /private, /private/data.txt, and /exact -> 302 /login; /exact/sub.txt -> 200!
	for _, redirPath := range []string{"/private", "/private/data.txt", "/exact"} {
		req := httptest.NewRequest(http.MethodGet, "http://equiv.example.com"+redirPath, nil)
		req.Host = "equiv.example.com"
		req.RemoteAddr = "10.99.1.5:50000"
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
			t.Fatalf("H4 regression on %s: status=%d Location=%q body=%q, want 302 /login",
				redirPath, rec.Code, rec.Header().Get("Location"), rec.Body.String())
		}
	}
	reqExactChild := httptest.NewRequest(http.MethodGet, "http://equiv.example.com/exact/sub.txt", nil)
	reqExactChild.Host = "equiv.example.com"
	reqExactChild.RemoteAddr = "10.99.1.5:50000"
	recExactChild := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recExactChild, reqExactChild)
	if recExactChild.Code != http.StatusOK || recExactChild.Body.String() != "exact-child-ok" {
		t.Fatalf("GET /exact/sub.txt = %d (%q), want 200 exact-child-ok", recExactChild.Code, recExactChild.Body.String())
	}

	// Deeply nested hostile config (> 64 levels) fails cleanly without stack overflow.
	deepConf := strings.Repeat("a { ", 200) + strings.Repeat("} ", 200)
	if _, err := nginx.ConvertNginxString(deepConf, ""); err == nil {
		t.Fatal("expected parse depth error on 200-level nested nginx blocks")
	}
}

func TestBasicAuthIPv6Slash64ThrottleAndPositiveCacheNATContinuity(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "protected-ok")

	cred, err := ingress.HashBasicAuthPassword("ops", "s3cr3t-pass-2027")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewServerRuntime(config.Config{
		RootDir:        root,
		Quiet:          true,
		BasicAuthSpecs: []string{cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Legitimate teammate behind corporate NAT authenticates once (populating positive cache).
	reqValid := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqValid.RemoteAddr = "198.51.100.77:40001"
	reqValid.SetBasicAuth("ops", "s3cr3t-pass-2027")
	recValid := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("initial valid login = %d, want 200", recValid.Code)
	}

	// Another user on the SAME NAT IP fails 8 bad password guesses, triggering 429 for new cold guesses.
	for i := 0; i < 9; i++ {
		badReq := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		badReq.RemoteAddr = "198.51.100.77:40002"
		badReq.SetBasicAuth("ops", fmt.Sprintf("wrong-%d", i))
		badRec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(badRec, badReq)
		if i == 8 && badRec.Code != http.StatusTooManyRequests {
			t.Fatalf("9th bad guess status = %d, want 429", badRec.Code)
		}
	}

	// Already-authenticated teammate on the SAME NAT IP stays uninterrupted via positive credential cache!
	reqValid2 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqValid2.RemoteAddr = "198.51.100.77:40001"
	reqValid2.SetBasicAuth("ops", "s3cr3t-pass-2027")
	recValid2 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recValid2, reqValid2)
	if recValid2.Code != http.StatusOK {
		t.Fatalf("authenticated NAT user disrupted during bad-password flood: status=%d, want 200", recValid2.Code)
	}

	// 2. M6: IPv6 attacker rotating distinct host addresses inside one /64 subnet shares one failure bucket.
	for i := 1; i <= 9; i++ {
		v6Req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		v6Req.RemoteAddr = fmt.Sprintf("[2001:db8:cafe:42::%x]:50000", i)
		v6Req.SetBasicAuth("ops", fmt.Sprintf("v6-wrong-%d", i))
		v6Rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(v6Rec, v6Req)
		if i == 9 && v6Rec.Code != http.StatusTooManyRequests {
			t.Fatalf("IPv6 /64 rotation on 9th host address returned %d, want 429 Too Many Requests", v6Rec.Code)
		}
	}
}

func TestProxyClaimedWebSocketTimeoutClientAbortInflightAndUntrustedHeaderStrip(t *testing.T) {
	// 1. M10: Untrusted proxy/auth and underscore headers are stripped before reaching upstream.
	var leakedHeader atomic.Value
	leakedHeader.Store("")
	headerCheckSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, bad := range []string{
			"Remote-User",
			"X-Forwarded-User",
			"X-Authenticated-User",
			"X-Forwarded-Prefix",
			"X-Forwarded-Port",
			"X_Forwarded_For",
			"Remote_User",
		} {
			if v := r.Header.Get(bad); v != "" {
				leakedHeader.Store(bad + "=" + v)
			}
			if _, rawExists := r.Header[bad]; rawExists {
				leakedHeader.Store(bad)
			}
		}
		for k := range r.Header {
			if strings.ContainsRune(k, '_') {
				leakedHeader.Store(k)
			}
		}
		_, _ = io.WriteString(w, "clean")
	}))
	defer headerCheckSrv.Close()

	// 2. M9: Streaming backend where clients abort mid-body (triggering http.ErrAbortHandler in ReverseProxy).
	streamReady := make(chan struct{}, 16)
	streamSrv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, strings.Repeat("chunk-data-", 64))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			streamReady <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "s1")
	}))
	defer streamSrv1.Close()

	streamSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, strings.Repeat("chunk-data-", 64))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			streamReady <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "s2")
	}))
	defer streamSrv2.Close()

	// 3. M7: Backend that reads request body (no 101) vs real 101 WebSocket echo.
	wsAndUploadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws-real" {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijacker", 500)
				return
			}
			conn, brw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			line, err := brw.ReadString('\n')
			if err == nil {
				_, _ = brw.WriteString("echo:" + line)
				_ = brw.Flush()
			}
			return
		}
		_, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "upload read timed out", http.StatusRequestTimeout)
			return
		}
		_, _ = io.WriteString(w, "upload-done")
	}))
	defer wsAndUploadSrv.Close()

	rt, err := NewServerRuntime(config.Config{
		Quiet:                  true,
		LBStrategy:             "least-conn",
		StreamReadIdleTimeout:  150 * time.Millisecond,
		StreamWriteIdleTimeout: 500 * time.Millisecond,
		ProxyRules: []string{
			"/hdr=" + headerCheckSrv.URL,
			"strip:/lb=" + streamSrv1.URL + "," + streamSrv2.URL,
			"strip:/up=" + wsAndUploadSrv.URL,
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	front := httptest.NewServer(rt.Handler)
	defer front.Close()

	// Verify M10 header stripping.
	reqHdr, _ := http.NewRequest(http.MethodGet, front.URL+"/hdr/check", nil)
	reqHdr.Header.Set("Remote-User", "admin")
	reqHdr.Header.Set("X-Forwarded-User", "admin")
	reqHdr.Header.Set("X-Forwarded-Prefix", "/evil")
	reqHdr.Header.Set("X-Forwarded-Port", "9999")
	reqHdr.Header["X_Forwarded_For"] = []string{"127.0.0.1"}
	reqHdr.Header["Remote_User"] = []string{"root"}
	respHdr, err := http.DefaultClient.Do(reqHdr)
	if err != nil {
		t.Fatal(err)
	}
	_ = respHdr.Body.Close()
	if leaked, _ := leakedHeader.Load().(string); leaked != "" {
		t.Fatalf("M10 regression: untrusted header reached upstream: %q", leaked)
	}

	// Verify M9: abort 6 streaming downloads mid-flight -> InFlight must return to 0 on all backends!
	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		reqStream, _ := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/lb/stream", nil)
		respStream, err := http.DefaultClient.Do(reqStream)
		if err != nil {
			cancel()
			t.Fatalf("stream %d: %v", i, err)
		}
		buf := make([]byte, 32)
		_, _ = respStream.Body.Read(buf)
		<-streamReady
		cancel()
		_ = respStream.Body.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := rt.CollectMetricsSnapshot()
		var totalInFlight int64
		for _, u := range snap.Upstreams {
			totalInFlight += u.InFlight
		}
		if totalInFlight == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("M9 regression: upstream InFlight leaked (%+v) after client aborts", snap.Upstreams)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Verify M7a: fake WebSocket claim with a stalled body times out promptly (~150ms), NOT hanging open!
	frontAddr := strings.TrimPrefix(front.URL, "http://")
	rawConn, err := net.DialTimeout("tcp", frontAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(rawConn, "POST /up/fake-ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 64\r\n\r\npartial")
	startFake := time.Now()
	_, _ = io.ReadAll(rawConn)
	if elapsed := time.Since(startFake); elapsed > 1200*time.Millisecond {
		t.Fatalf("M7 regression: fake WebSocket stalled upload stayed open for %v", elapsed)
	}

	// Verify M7b: real 101 WebSocket upgrade clears deadlines on Hijack() and stays alive past StreamReadIdleTimeout (150ms -> 260ms).
	wsConn, err := net.DialTimeout("tcp", frontAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wsConn.Close() }()
	_ = wsConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(wsConn, "GET /up/ws-real HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(wsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("real WS status = %q, err = %v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	time.Sleep(260 * time.Millisecond) // > 150ms StreamReadIdleTimeout
	_, _ = io.WriteString(wsConn, "ping-after-idle\n")
	echoLine, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(echoLine) != "echo:ping-after-idle" {
		t.Fatalf("real WS echo after 260ms idle = %q (err=%v), want echo:ping-after-idle", echoLine, err)
	}
}

func TestStaleSidecarMtimeBypassAndPrecompressOExclSymlinkDefense(t *testing.T) {
	root := t.TempDir()
	jsPath := filepath.Join(root, "app.js")
	v1Body := strings.Repeat("console.log('version-one');\n", 80)
	if err := os.WriteFile(jsPath, []byte(v1Body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := static.PrecompressTree(root); err != nil {
		t.Fatalf("PrecompressTree: %v", err)
	}

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		Quiet:             true,
		EnableCompression: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	fetchJS := func(acceptEnc string) (enc, body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/app.js", nil)
		req.Header.Set("Accept-Encoding", acceptEnc)
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /app.js = %d", rec.Code)
		}
		enc = rec.Header().Get("Content-Encoding")
		if enc == "gzip" {
			gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(gr)
			_ = gr.Close()
			if err != nil {
				t.Fatal(err)
			}
			return enc, string(b)
		}
		return enc, rec.Body.String()
	}

	if _, got := fetchJS("gzip"); !strings.Contains(got, "version-one") {
		t.Fatalf("initial gzip /app.js missing version-one: %q", got)
	}

	// M11: Rewrite app.js with newer timestamp WITHOUT re-running PrecompressTree -> stale .br/.zst/.gz sidecars must ALL be ignored!
	v2Body := strings.Repeat("console.log('version-two-updated');\n", 80)
	future := time.Now().Add(3 * time.Second)
	if err := os.WriteFile(jsPath, []byte(v2Body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(jsPath, future, future); err != nil {
		t.Fatal(err)
	}
	static.BumpStaticAssetCacheEpoch()

	encAfter, gotAfter := fetchJS("br, zstd, gzip")
	if encAfter != "gzip" || !strings.Contains(gotAfter, "version-two-updated") {
		t.Fatalf("M11 regression: stale sidecar served after source rewrite (enc=%q, body=%q)", encAfter, gotAfter)
	}

	// M15: Plant a symlink at bundle.js.gz pointing outside root -> PrecompressTree must refuse to clobber outside victim file!
	outsideVictim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(outsideVictim, []byte("DO-NOT-CLOBBER"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree2 := t.TempDir()
	bundlePath := filepath.Join(tree2, "bundle.js")
	if err := os.WriteFile(bundlePath, []byte(strings.Repeat("export const k = 1;\n", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideVictim, bundlePath+".gz"); err == nil {
		_, pErr := static.PrecompressTree(tree2)
		if pErr == nil {
			t.Fatal("M15 regression: expected PrecompressTree to fail on planted .gz symlink")
		}
		victimBytes, _ := os.ReadFile(outsideVictim)
		if string(victimBytes) != "DO-NOT-CLOBBER" {
			t.Fatalf("M15 regression: outside victim file clobbered (%q)!", string(victimBytes))
		}
	}
}
