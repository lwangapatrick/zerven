package server

import (
	"bufio"
	"crypto/tls"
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
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
	"github.com/lwangapatrick/zerven/v2/internal/scaffold"
)

func TestTier2CompanionHTTPRedirectAndACMEWebrootConfinement(t *testing.T) {
	siteRoot := t.TempDir()
	writeTestFile(t, siteRoot, "index.html", "<!doctype html><html><body>APP_OK</body></html>")

	acmeRoot := t.TempDir()
	validToken := "Xk9_aBc-1234567890_RFC8555Token"
	validKeyAuth := validToken + ".JWK_Thumbprint_Base64url_XYZ"
	writeTestFile(t, acmeRoot, ".well-known/acme-challenge/"+validToken, validKeyAuth)
	writeTestFile(t, acmeRoot, ".well-known/acme-challenge/dot.token", "MUST_NOT_SERVE_DOT")
	writeTestFile(t, acmeRoot, ".well-known/acme-challenge/oversize_tok", strings.Repeat("A", MaxACMEChallengeBytes+64))

	outsideSecret := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideSecret, filepath.Join(acmeRoot, ".well-known", "acme-challenge", "symlink_token"))

	certDir := t.TempDir()
	certFile := filepath.Join(certDir, "fullchain.pem")
	keyFile := filepath.Join(certDir, "privkey.pem")
	// Active PEM currently covers app.example.com; expanding.example.com is routed in Sites
	// and undergoing Certbot HTTP-01 validation before its SAN is added to fullchain.pem.
	writeTestCertPair(t, certFile, keyFile, "app.example.com", "tier2", []string{"app.example.com"})

	// 1. Verify CompileServerPlan parity: http-redirect-addr without TLS & acme-webroot without http-redirect-addr fail identically.
	for _, badCfg := range []config.Config{
		{RootDir: siteRoot, HTTPRedirectAddr: ":80"},
		{RootDir: siteRoot, HTTPS: true, ACMEWebroot: acmeRoot},
	} {
		_, vErr := config.InspectConfig(badCfg)
		rtBad, rErr := NewServerRuntime(badCfg)
		if rtBad != nil {
			rtBad.Close()
		}
		if vErr == nil || rErr == nil {
			t.Fatalf("expected invalid companion HTTP config to fail both InspectConfig (%v) and NewServerRuntime (%v)", vErr, rErr)
		}
	}

	cfg := config.Config{
		Quiet:            true,
		HTTPRedirectAddr: ":80",
		ACMEWebroot:      acmeRoot,
		Sites: map[string]config.Config{
			"app.example.com": {
				RootDir: siteRoot,
				TLSCert: certFile,
				TLSKey:  keyFile,
			},
			"expanding.example.com": {
				RootDir: siteRoot,
			},
		},
	}

	rr, _, err := NewReloadableRuntime(cfg, time.Hour)
	if err != nil {
		t.Fatalf("NewReloadableRuntime: %v", err)
	}
	defer rr.Close()

	handler8443 := rr.NewHTTPRedirectHandler("127.0.0.1:8443")
	handler443 := rr.NewHTTPRedirectHandler(":443")

	// 2. Valid RFC 8555 ACME HTTP-01 token served on both existing SAN host and newly added routed host.
	for _, host := range []string{"app.example.com", "expanding.example.com"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/.well-known/acme-challenge/"+validToken, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		handler8443.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != validKeyAuth {
			t.Fatalf("ACME GET (%s): status=%d body=%q, want 200 %q", host, rec.Code, rec.Body.String(), validKeyAuth)
		}
		if gotCT := rec.Header().Get("Content-Type"); gotCT != "text/plain; charset=utf-8" {
			t.Fatalf("ACME Content-Type = %q", gotCT)
		}
		if gotCC := rec.Header().Get("Cache-Control"); gotCC != "no-store" {
			t.Fatalf("ACME Cache-Control = %q, want no-store", gotCC)
		}
		if rec.Header().Get("Strict-Transport-Security") != "" {
			t.Fatalf("plain-HTTP ACME listener must never emit Strict-Transport-Security")
		}
	}

	// HEAD on ACME token returns matching Content-Length and 0 body bytes.
	headReq := httptest.NewRequest(http.MethodHead, "http://app.example.com/.well-known/acme-challenge/"+validToken, nil)
	headReq.Host = "app.example.com"
	headRec := httptest.NewRecorder()
	handler8443.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 || headRec.Header().Get("Content-Length") != fmt.Sprintf("%d", len(validKeyAuth)) {
		t.Fatalf("ACME HEAD mismatch: status=%d len=%d cl=%q", headRec.Code, headRec.Body.Len(), headRec.Header().Get("Content-Length"))
	}

	// POST to ACME challenge -> 405 Method Not Allowed.
	postACME := httptest.NewRequest(http.MethodPost, "http://app.example.com/.well-known/acme-challenge/"+validToken, strings.NewReader("x"))
	postACME.Host = "app.example.com"
	postRec := httptest.NewRecorder()
	handler8443.ServeHTTP(postRec, postACME)
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("ACME POST: status=%d allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}

	// Adversarial ACME paths: symlink escape, dot in token, missing token, oversize token, bare directory, encoded traversal.
	for _, badPath := range []string{
		"/.well-known/acme-challenge/symlink_token",
		"/.well-known/acme-challenge/dot.token",
		"/.well-known/acme-challenge/nonexistent_token",
		"/.well-known/acme-challenge/oversize_tok",
		"/.well-known/acme-challenge/",
		"/.well-known/acme-challenge",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.com"+badPath, nil)
		req.Host = "app.example.com"
		rec := httptest.NewRecorder()
		handler8443.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
			t.Fatalf("adversarial ACME path %q: status=%d location=%q, want 404 with empty Location", badPath, rec.Code, rec.Header().Get("Location"))
		}
	}

	travReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/.well-known/acme-challenge/..%2f..%2fetc%2fpasswd", nil)
	travReq.Host = "app.example.com"
	travRec := httptest.NewRecorder()
	handler8443.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusBadRequest {
		t.Fatalf("encoded slash traversal on redirect listener: status=%d, want 400", travRec.Code)
	}

	// /healthz responds 200 OK directly on companion listener.
	hzReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil)
	hzRec := httptest.NewRecorder()
	handler8443.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK || strings.TrimSpace(hzRec.Body.String()) != "ok" {
		t.Fatalf("companion /healthz: status=%d body=%q", hzRec.Code, hzRec.Body.String())
	}

	// 3. 308 Permanent Redirect for GET and POST on SAN-covered host (custom port vs standard :443).
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		reqCustom := httptest.NewRequest(method, "http://app.example.com:8080/orders/create?draft=1", nil)
		reqCustom.Host = "app.example.com:8080"
		recCustom := httptest.NewRecorder()
		handler8443.ServeHTTP(recCustom, reqCustom)
		if recCustom.Code != http.StatusPermanentRedirect {
			t.Fatalf("%s redirect status = %d, want 308", method, recCustom.Code)
		}
		if gotLoc := recCustom.Header().Get("Location"); gotLoc != "https://app.example.com:8443/orders/create?draft=1" {
			t.Fatalf("%s custom-port Location = %q", method, gotLoc)
		}

		req443 := httptest.NewRequest(method, "http://app.example.com/orders/create?draft=1", nil)
		req443.Host = "app.example.com"
		rec443 := httptest.NewRecorder()
		handler443.ServeHTTP(rec443, req443)
		if gotLoc := rec443.Header().Get("Location"); gotLoc != "https://app.example.com/orders/create?draft=1" {
			t.Fatalf("%s :443 Location = %q", method, gotLoc)
		}
	}

	// 4. Open-redirect protection: unconfigured Host (or host lacking TLS SAN coverage on non-ACME path) -> 421 with NO Location header.
	for _, blocked := range []struct {
		host string
		path string
	}{
		{"evil.attacker.example", "/phish"},
		{"evil.attacker.example", "/.well-known/acme-challenge/" + validToken},
		{"expanding.example.com", "/dashboard"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+blocked.host+blocked.path, nil)
		req.Host = blocked.host
		rec := httptest.NewRecorder()
		handler443.ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest || rec.Header().Get("Location") != "" {
			t.Fatalf("host=%q path=%q: status=%d Location=%q, want 421 with empty Location",
				blocked.host, blocked.path, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 5. SIGHUP Reload: changing http-redirect-addr is rejected; rotating acme-webroot hot-swaps *os.Root.
	badReload := cfg
	badReload.HTTPRedirectAddr = ":8081"
	if err := rr.Reload(badReload); err == nil {
		t.Fatalf("expected SIGHUP Reload changing HTTPRedirectAddr to be rejected")
	}

	acmeRoot2 := t.TempDir()
	token2 := "SecondRotatedACMEToken_99"
	writeTestFile(t, acmeRoot2, ".well-known/acme-challenge/"+token2, "ROTATED_KEY_AUTH")
	goodReload := cfg
	goodReload.ACMEWebroot = acmeRoot2
	if err := rr.Reload(goodReload); err != nil {
		t.Fatalf("Reload with updated ACMEWebroot failed: %v", err)
	}

	rotReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/.well-known/acme-challenge/"+token2, nil)
	rotReq.Host = "app.example.com"
	rotRec := httptest.NewRecorder()
	handler443.ServeHTTP(rotRec, rotReq)
	if rotRec.Code != http.StatusOK || rotRec.Body.String() != "ROTATED_KEY_AUTH" {
		t.Fatalf("rotated ACMEWebroot failed: status=%d body=%q", rotRec.Code, rotRec.Body.String())
	}
}

func startUnixHTTPBackend(t *testing.T, sockPath string, handler http.Handler) *http.Server {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix, %q): %v", sockPath, err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(sockPath)
	})
	return srv
}

func TestTier2UnixDomainSocketUpstreamsFailoverLocationRewriteAndWebSocket(t *testing.T) {
	// Use /tmp directly so socket paths stay well below macOS's 104-byte sockaddr_un.sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "zv-u-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	sock1 := filepath.Join(sockDir, "b1.sock")
	sock2 := filepath.Join(sockDir, "b2.sock")
	wsSock := filepath.Join(sockDir, "ws.sock")

	var b1Hits, b2Hits atomic.Int32
	makeAppHandler := func(name string, counter *atomic.Int32) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/healthz" || r.URL.Path == "/healthz" {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "ok")
				return
			}
			counter.Add(1)
			if r.URL.Path == "/v1/login" {
				w.Header().Set("Location", "http://"+r.Host+"/v1/dashboard?welcome=1")
				w.WriteHeader(http.StatusFound)
				return
			}
			if r.URL.Path == "/v1/rel-redirect" {
				w.Header().Set("Location", "/v1/done")
				w.WriteHeader(http.StatusSeeOther)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"backend":%q,"host":%q,"xfh":%q,"path":%q}`,
				name, r.Host, r.Header.Get("X-Forwarded-Host"), r.URL.Path)
		})
	}

	srv1 := startUnixHTTPBackend(t, sock1, makeAppHandler("u1", &b1Hits))
	_ = startUnixHTTPBackend(t, sock2, makeAppHandler("u2", &b2Hits))

	// WebSocket echo backend over Unix domain socket.
	_ = startUnixHTTPBackend(t, wsSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected websocket", http.StatusUpgradeRequired)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijacker", http.StatusInternalServerError)
			return
		}
		conn, brw, hErr := hj.Hijack()
		if hErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		line, rErr := brw.ReadString('\n')
		if rErr == nil {
			_, _ = brw.WriteString("UNIX_WS_ECHO:" + line)
			_ = brw.Flush()
		}
	}))

	siteRoot := t.TempDir()
	writeTestFile(t, siteRoot, "index.html", "<html>SPA</html>")

	rt, err := NewServerRuntime(config.Config{
		RootDir:          siteRoot,
		SPAMode:          true,
		Quiet:            true,
		DebugHeaders:     true,
		LBHealthPath:     "/v1/healthz",
		LBHealthInterval: 80 * time.Millisecond,
		ProxyRules: []string{
			fmt.Sprintf("strip:/api/=unix:%s:/v1,http://unix:%s:/v1", sock1, sock2),
			fmt.Sprintf("strip:/ws/=unix://%s", wsSock),
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime(unix upstreams): %v", err)
	}
	defer rt.Close()

	// 1. Verify Host header alignment (client Host preserved, never synthetic unix-0.zerven.internal) & debug label.
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/orders", nil)
		req.Host = "app.example.com"
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("unix proxy GET /api/orders status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"host":"app.example.com"`) || !strings.Contains(body, `"path":"/v1/orders"`) {
			t.Fatalf("unexpected unix upstream request metadata: %s", body)
		}
		if strings.Contains(body, "zerven.internal") || strings.Contains(rec.Header().Get("X-Upstream-Backend"), "zerven.internal") {
			t.Fatalf("leaked synthetic unix hostname in body (%s) or X-Upstream-Backend (%q)", body, rec.Header().Get("X-Upstream-Backend"))
		}
		if !strings.HasPrefix(rec.Header().Get("X-Upstream-Backend"), "unix:"+sockDir) {
			t.Fatalf("X-Upstream-Backend = %q, want unix:%s/...", rec.Header().Get("X-Upstream-Backend"), sockDir)
		}
	}
	if b1Hits.Load() == 0 || b2Hits.Load() == 0 {
		t.Fatalf("expected round-robin across both unix sockets, got u1=%d u2=%d", b1Hits.Load(), b2Hits.Load())
	}

	// 2. Verify symmetric Location header rewrite (both absolute http://<clientHost>/v1/... and relative /v1/...).
	loginReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/login", nil)
	loginReq.Host = "app.example.com"
	loginReq.TLS = &tls.ConnectionState{}
	loginRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound || loginRec.Header().Get("Location") != "https://app.example.com/api/dashboard?welcome=1" {
		t.Fatalf("unix absolute Location rewrite: status=%d Location=%q", loginRec.Code, loginRec.Header().Get("Location"))
	}

	relReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/rel-redirect", nil)
	relReq.Host = "app.example.com"
	relReq.TLS = &tls.ConnectionState{}
	relRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(relRec, relReq)
	if relRec.Code != http.StatusSeeOther || relRec.Header().Get("Location") != "/api/done" {
		t.Fatalf("unix relative Location rewrite: status=%d Location=%q", relRec.Code, relRec.Header().Get("Location"))
	}

	// 3. Shut down sock1 and verify passive dial failover to sock2 on bodyless GET.
	_ = srv1.Close()
	_ = os.Remove(sock1)
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/after-failover", nil)
		req.Host = "app.example.com"
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"backend":"u2"`) {
			t.Fatalf("unix failover iteration %d failed: status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}

	// 4. Verify real TCP -> Unix socket WebSocket 101 upgrade bridge.
	edge := httptest.NewServer(rt.Handler)
	defer edge.Close()

	tcpConn, err := net.DialTimeout("tcp", strings.TrimPrefix(edge.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcpConn.Close() }()
	_ = tcpConn.SetDeadline(time.Now().Add(3 * time.Second))

	_, err = fmt.Fprintf(tcpConn, "GET /ws/stream HTTP/1.1\r\nHost: app.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tcpConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse(101): %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		t.Fatalf("WebSocket over Unix socket status = %d, want 101", resp.StatusCode)
	}
	if _, err := fmt.Fprint(tcpConn, "ping-over-uds\n"); err != nil {
		t.Fatalf("write post-101 frame: %v", err)
	}
	echoLine, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(echoLine) != "UNIX_WS_ECHO:ping-over-uds" {
		t.Fatalf("WebSocket echo over Unix socket = %q (err=%v)", echoLine, err)
	}
}

func TestTier2ProxyTimeoutPreHeaderWaitAndClientWriteTimeoutCoordination(t *testing.T) {
	slowUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(320 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"report":"complete"}`)
	}))
	defer slowUpstream.Close()

	siteRoot := t.TempDir()
	writeTestFile(t, siteRoot, "index.html", "<html></html>")

	// Case A: Short ProxyTimeout (100ms) aborts slow upstream header wait with 502 Bad Gateway.
	rtShort, err := NewServerRuntime(config.Config{
		RootDir:      siteRoot,
		Quiet:        true,
		ProxyTimeout: 100 * time.Millisecond,
		ProxyRules:   []string{"/api/=" + slowUpstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtShort.Close()

	recShort := httptest.NewRecorder()
	rtShort.Handler.ServeHTTP(recShort, httptest.NewRequest(http.MethodGet, "http://app.local/api/report", nil))
	if recShort.Code != http.StatusBadGateway {
		t.Fatalf("short proxy-timeout status = %d, want 502", recShort.Code)
	}

	// Case B: Extended ProxyTimeout (900ms) succeeds even when http.Server.WriteTimeout is shorter (140ms),
	// proving NewSlidingWriteDeadlineWriterWithInitial extends the client socket deadline during header wait!
	rtLong, err := NewServerRuntime(config.Config{
		RootDir:                siteRoot,
		Quiet:                  true,
		ProxyTimeout:           900 * time.Millisecond,
		StreamWriteIdleTimeout: 140 * time.Millisecond,
		ProxyRules:             []string{"/api/=" + slowUpstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtLong.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := &http.Server{
		Handler:      rtLong.Handler,
		WriteTimeout: 140 * time.Millisecond,
	}
	go func() { _ = edgeSrv.Serve(ln) }()
	defer func() { _ = edgeSrv.Close() }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/api/report")
	if err != nil {
		t.Fatalf("long proxy-timeout request failed over real TCP server with short WriteTimeout: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != `{"report":"complete"}` {
		t.Fatalf("long proxy-timeout status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestTier2FromNginxStrictVMConfigWithCertbotACMEUnixUpstreamAndProxyTimeout(t *testing.T) {
	webRoot := t.TempDir()
	writeTestFile(t, webRoot, "index.html", "<!doctype html><html><body>VM</body></html>")
	acmeDir := t.TempDir()

	certDir := t.TempDir()
	certFile := filepath.Join(certDir, "fullchain.pem")
	keyFile := filepath.Join(certDir, "privkey.pem")
	writeTestCertPair(t, certFile, keyFile, "portal.example.com", "tier2-nginx", []string{"portal.example.com"})

	nginxConf := fmt.Sprintf(`
upstream gunicorn_pool {
    least_conn;
    server unix:/run/gunicorn-1.sock;
    server unix:/run/gunicorn-2.sock;
    server unix:/run/gunicorn-retired.sock down;
    keepalive 32;
}

server {
    listen 80;
    listen [::]:80;
    server_name portal.example.com;

    location ^~ /.well-known/acme-challenge/ {
        default_type "text/plain";
        root %s;
        try_files $uri =404;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    server_name portal.example.com;

    ssl_certificate     %s;
    ssl_certificate_key %s;

    root %s;
    index index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /api/ {
        proxy_pass http://gunicorn_pool/;
        proxy_read_timeout 180s;
        proxy_redirect default;
    }

    location /metrics/ {
        proxy_pass http://unix:/run/metrics.sock:/v1/metrics/;
    }
}
`, acmeDir, certFile, keyFile, webRoot)

	res, err := nginx.ConvertNginxString(nginxConf, "")
	if err != nil {
		t.Fatalf("ConvertNginxString: %v", err)
	}
	if res.ManualReviewCount != 0 {
		var sb strings.Builder
		res.WriteReport(&sb)
		t.Fatalf("expected 0 manual-review items on VM nginx.conf, got %d:\n%s", res.ManualReviewCount, sb.String())
	}

	outJSON := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(outJSON, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var parsed config.Config
	if err := config.ApplyConfigFile(outJSON, flag.NewFlagSet("tier2", flag.ContinueOnError), &parsed); err != nil {
		t.Fatalf("ApplyConfigFile: %v\nJSON:\n%s", err, string(res.JSONBytes))
	}
	parsed = config.AnchorConfigPaths(parsed, outJSON, nil)

	if parsed.HTTPRedirectAddr != ":80" || parsed.ACMEWebroot != acmeDir {
		t.Fatalf("expected http-redirect-addr=:80 and acme-webroot=%q, got redirect=%q acme=%q",
			acmeDir, parsed.HTTPRedirectAddr, parsed.ACMEWebroot)
	}
	if parsed.ProxyTimeout != 180*time.Second {
		t.Fatalf("expected ProxyTimeout=3m0s, got %s", parsed.ProxyTimeout)
	}
	wantRule1 := "strip:/api/=unix:/run/gunicorn-1.sock,unix:/run/gunicorn-2.sock"
	wantRule2 := "strip:/metrics/=unix:/run/metrics.sock:/v1/metrics"
	if len(parsed.ProxyRules) != 2 || parsed.ProxyRules[0] != wantRule1 || parsed.ProxyRules[1] != wantRule2 {
		t.Fatalf("unexpected converted Unix proxy rules: %+v", parsed.ProxyRules)
	}
	if warnings, vErr := config.ValidateConfigStrict(parsed); vErr != nil {
		t.Fatalf("ValidateConfigStrict failed (warnings=%v): %v", warnings, vErr)
	}
}

func TestTier2SystemdSocketActivatedUnitGeneration(t *testing.T) {
	opts := scaffold.ServiceOptions{
		BinaryPath:       "/usr/local/bin/zerven",
		ConfigPath:       "/etc/zerven/zerven.json",
		ListenAddr:       ":443",
		HTTPRedirectAddr: ":80",
		SocketActivated:  true,
		UnitName:         "zerven",
	}
	sockUnit := scaffold.GenerateSystemdSocketUnit(opts)
	svcUnit := scaffold.GenerateSystemdUnit(opts)

	for _, want := range []string{"ListenStream=443", "ListenStream=80", "NoDelay=true", "WantedBy=sockets.target"} {
		if !strings.Contains(sockUnit, want) {
			t.Fatalf("socket unit missing %q:\n%s", want, sockUnit)
		}
	}
	for _, want := range []string{"Requires=zerven.socket", "AmbientCapabilities=\n", "CapabilityBoundingSet=\n", "-http-redirect-addr :80"} {
		if !strings.Contains(svcUnit, want) {
			t.Fatalf("socket-activated service unit missing %q:\n%s", want, svcUnit)
		}
	}
	if strings.Contains(svcUnit, "CAP_NET_BIND_SERVICE") {
		t.Fatalf("socket-activated service unit must drop CAP_NET_BIND_SERVICE:\n%s", svcUnit)
	}
}
