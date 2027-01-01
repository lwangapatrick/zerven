package server

import (
	"crypto/tls"
	"flag"
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
	"github.com/lwangapatrick/zerven/v2/internal/scaffold"
	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFromNginxIndependentASTCompletenessAndListenerEquivalence(t *testing.T) {
	// Independently hand-counted fixture: every block header and every child directive is numbered [1..22].
	conf := `
events {                                                      # 1: events
    worker_connections 768;                                   # 2: worker_connections
}
http {                                                        # 3: http
    gzip off;                                                 # 4: gzip off
    client_max_body_size 10m;                                 # 5: client_max_body_size
    map $http_upgrade $connection_upgrade {                   # 6: map
        default upgrade;                                      # 7: default upgrade
    }
    geo $blocked_ip {                                         # 8: geo
        default 0;                                            # 9: default 0
    }
    server {                                                  # 10: server (port-80 redirect stub)
        if ($host = app.example.com) {                        # 11: if
            return 301 https://$host$request_uri;             # 12: return 301
        }
        listen 80;                                            # 13: listen 80
        server_name app.example.com;                          # 14: server_name
        return 404;                                           # 15: return 404
    }
    server {                                                  # 16: server (active)
        listen unix:/run/app.sock;                            # 17: listen unix:...
        server_name app.example.com;                          # 18: server_name
        root /var/www/app;                                    # 19: root
        location ~ \.php$ {                                   # 20: regex location
            fastcgi_pass 127.0.0.1:9000;                      # 21: fastcgi_pass
        }
        location @fallback {                                  # 22: named location
            return 502;                                       # 23: return 502
        }
    }
}
`
	const wantExactDirectives = 23

	res, err := nginx.ConvertNginxString(conf, "")
	if err != nil {
		t.Fatalf("nginx.ConvertNginxString: %v", err)
	}
	sum := res.ConvertedCount + res.ConvertedDiffCount + res.ManualReviewCount + res.NotApplicableCount
	if res.TotalDirectives != wantExactDirectives || len(res.Items) != wantExactDirectives || sum != wantExactDirectives {
		var sb strings.Builder
		res.WriteReport(&sb)
		t.Fatalf("AST completeness mismatch: total=%d items=%d sum=%d, want exact %d:\n%s",
			res.TotalDirectives, len(res.Items), sum, wantExactDirectives, sb.String())
	}

	// Verify gzip=false and max-body-bytes=10485760 were preserved in generated JSON.
	tmpJSON := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(tmpJSON, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var parsed config.Config
	parsed.EnableCompression = true
	if err := config.ApplyConfigFile(tmpJSON, flag.NewFlagSet("ast", flag.ContinueOnError), &parsed); err != nil {
		t.Fatalf("config.ApplyConfigFile: %v", err)
	}
	if parsed.EnableCompression {
		t.Fatal("expected 'gzip off;' to set EnableCompression=false")
	}
	if parsed.MaxBodyBytes != 10*1024*1024 {
		t.Fatalf("MaxBodyBytes = %d, want %d", parsed.MaxBodyBytes, 10*1024*1024)
	}

	// Multi-port active servers (:8080 + :9090) and duplicate active server_name must BOTH flag MANUAL REVIEW!
	multiPortAndDupHost := `
server {
    listen 8080;
    server_name dup.example.com;
    root /var/www/a;
}
server {
    listen 9090;
    server_name dup.example.com;
    root /var/www/b;
}
`
	mpRes, err := nginx.ConvertNginxString(multiPortAndDupHost, "")
	if err != nil {
		t.Fatalf("nginx.ConvertNginxString(multiPortAndDupHost): %v", err)
	}
	if mpRes.ManualReviewCount < 2 {
		var sb strings.Builder
		mpRes.WriteReport(&sb)
		t.Fatalf("expected >= 2 manual-review items (multi-port + duplicate server_name), got %d:\n%s",
			mpRes.ManualReviewCount, sb.String())
	}
	mpSum := mpRes.ConvertedCount + mpRes.ConvertedDiffCount + mpRes.ManualReviewCount + mpRes.NotApplicableCount
	if mpSum != mpRes.TotalDirectives {
		t.Fatalf("bucket sum (%d) != TotalDirectives (%d)", mpSum, mpRes.TotalDirectives)
	}

	// Cyclic includes + .dpkg-old backups + subdirectories inside wildcard globs must not hang or abort!
	incDir := t.TempDir()
	sitesDir := filepath.Join(incDir, "sites-enabled")
	if err := os.MkdirAll(filepath.Join(sitesDir, "nested-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitesDir, "old.dpkg-old"), []byte("corrupt {{{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	cycleA := filepath.Join(sitesDir, "a.conf")
	cycleB := filepath.Join(sitesDir, "b.conf")
	if err := os.WriteFile(cycleA, []byte("include b.conf;\nserver { listen 80; server_name a.example.com; root /var/www/a; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cycleB, []byte("include a.conf;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(incDir, "nginx.conf")
	if err := os.WriteFile(mainConf, []byte("http { include sites-enabled/*; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cycRes, err := nginx.ConvertNginxFiles([]string{mainConf})
	if err != nil {
		t.Fatalf("nginx.ConvertNginxFiles(cycle+backups): %v", err)
	}
	if cycRes.ManualReviewCount == 0 {
		t.Fatal("expected cyclic include to flag MANUAL REVIEW")
	}
	cycSum := cycRes.ConvertedCount + cycRes.ConvertedDiffCount + cycRes.ManualReviewCount + cycRes.NotApplicableCount
	if cycSum != cycRes.TotalDirectives {
		t.Fatalf("cycle audit sum (%d) != TotalDirectives (%d)", cycSum, cycRes.TotalDirectives)
	}
}

func TestSystemdLoadCredentialForUnreadableCertbotKeyAndPathQuoting(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	writeTestCertPair(t, certFile, keyFile, "secure.example.com", "unit", []string{"secure.example.com"})

	// Copy cert & key into a simulated systemd CREDENTIALS_DIRECTORY under their deterministic credential IDs.
	credDir := filepath.Join(dir, "run-credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certBytes, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, tlsutil.SystemdCredentialID(certFile)), certBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, tlsutil.SystemdCredentialID(keyFile)), keyBytes, 0o400); err != nil {
		t.Fatal(err)
	}

	// Simulate an unprivileged DynamicUser unable to access /etc/letsencrypt/live (remove original files to simulate ErrNotExist/ErrPermission fallback).
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	rootDir := t.TempDir()
	writeTestFile(t, rootDir, "index.html", "<h1>TLS via LoadCredential</h1>")
	cfg := config.Config{
		RootDir: rootDir,
		TLSCert: certFile,
		TLSKey:  keyFile,
	}
	if err := config.ValidateConfig(cfg); err != nil {
		t.Fatalf("config.ValidateConfig via CREDENTIALS_DIRECTORY failed: %v", err)
	}

	sel, err := config.BuildCertSelector(cfg, time.Hour)
	if err != nil || sel == nil {
		t.Fatalf("config.BuildCertSelector via CREDENTIALS_DIRECTORY: sel=%v err=%v", sel, err)
	}
	gotCert, err := sel.GetCertificate(&tls.ClientHelloInfo{ServerName: "secure.example.com"})
	if err != nil || gotCert == nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}

	// Verify systemd unit generation quotes spaces, escapes %, emits LoadCredential=, and sets ProtectHome=read-only for /home roots.
	tlsFiles, _ := config.CollectConfigTLSAndRootPaths(cfg, "")
	unit := scaffold.GenerateSystemdUnit(scaffold.ServiceOptions{
		BinaryPath: "/opt/my apps/zerven",
		ConfigPath: "/etc/zerven/my%config.json",
		ListenAddr: ":443",
		TLSFiles:   tlsFiles,
		RootDirs:   []string{"/home/deploy/public"},
	})
	if !strings.Contains(unit, "LoadCredential="+tlsutil.SystemdCredentialID(keyFile)+":") {
		t.Fatalf("unit missing LoadCredential for keyFile:\n%s", unit)
	}
	if !strings.Contains(unit, `"/opt/my apps/zerven"`) || !strings.Contains(unit, "/etc/zerven/my%%config.json") {
		t.Fatalf("unit did not quote space-containing paths or escape %% specifier:\n%s", unit)
	}
	if !strings.Contains(unit, "ProtectHome=read-only") || !strings.Contains(unit, "systemd >= 247") {
		t.Fatalf("expected ProtectHome=read-only and systemd >= 247 header:\n%s", unit)
	}
	if scaffold.IsHomeDirectoryPath("/homeopathy/www") {
		t.Fatal("/homeopathy/www should not match /home directory prefix")
	}
}

func TestPBKDF2WorkFactor600kTrustedProxyCIDRsMaxBodyAndStaticAPIConvention(t *testing.T) {
	// 1. 600,000-iteration PBKDF2 default + backwards-compatible verification.
	h, err := ingress.HashBasicAuthPassword("ops", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("ingress.HashBasicAuthPassword: %v", err)
	}
	if !strings.HasPrefix(h, "ops:$pbkdf2-sha256$600000$") {
		t.Fatalf("expected 600000 PBKDF2 iterations, got %q", h)
	}

	// 2. Trusted-proxies CIDR enforcement + MaxBodyBytes 413 enforcement.
	var seenRealIP, seenXFF string
	upstreamSafe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRealIP = r.Header.Get("X-Real-IP")
		seenXFF = r.Header.Get("X-Forwarded-For")
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstreamSafe.Close()

	staticRoot := t.TempDir()
	writeTestFile(t, staticRoot, "index.html", "<h1>Home</h1>")
	writeTestFile(t, staticRoot, "api/openapi.json", `{"openapi":"3.1.0"}`)

	// Non-SPA static site serves `/api/openapi.json` normally!
	rtStatic, err := NewServerRuntime(config.Config{
		RootDir: staticRoot,
		SPAMode: false,
		Quiet:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtStatic.Close()

	recStaticAPI := httptest.NewRecorder()
	rtStatic.Handler.ServeHTTP(recStaticAPI, httptest.NewRequest(http.MethodGet, "http://example.com/api/openapi.json", nil))
	if recStaticAPI.Code != http.StatusOK || !strings.Contains(recStaticAPI.Body.String(), "3.1.0") {
		t.Fatalf("expected non-SPA static /api/openapi.json -> 200, got %d (%q)", recStaticAPI.Code, recStaticAPI.Body.String())
	}

	// SPA site with TrustedProxies=["10.0.0.0/8"] and MaxBodyBytes=32
	rtProxy, err := NewServerRuntime(config.Config{
		RootDir:        staticRoot,
		SPAMode:        true,
		Quiet:          true,
		TrustedProxies: []string{"10.0.0.0/8"},
		MaxBodyBytes:   32,
		ProxyRules:     []string{"/upload=" + upstreamSafe.URL},
		RatePerSec:     1,
		RateBurst:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtProxy.Close()

	// Untrusted direct client (203.0.113.9) attempting to spoof X-Forwarded-For / X-Real-IP is stripped!
	reqSpoof := httptest.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader("hello"))
	reqSpoof.RemoteAddr = "203.0.113.9:54321"
	reqSpoof.Header.Set("X-Forwarded-For", "1.2.3.4")
	reqSpoof.Header.Set("X-Real-IP", "1.2.3.4")
	recSpoof := httptest.NewRecorder()
	rtProxy.Handler.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recSpoof.Code)
	}
	if seenRealIP != "203.0.113.9" || strings.Contains(seenXFF, "1.2.3.4") {
		t.Fatalf("untrusted XFF/X-Real-IP leaked upstream: real=%q xff=%q", seenRealIP, seenXFF)
	}

	// Trusted L7 proxy (10.1.2.3) forwarding real client 198.51.100.77 is preserved!
	reqTrusted := httptest.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader("ok"))
	reqTrusted.RemoteAddr = "10.1.2.3:44321"
	reqTrusted.Header.Set("X-Forwarded-For", "198.51.100.77")
	reqTrusted.Header.Set("X-Real-IP", "198.51.100.77")
	recTrusted := httptest.NewRecorder()
	rtProxy.Handler.ServeHTTP(recTrusted, reqTrusted)
	if recTrusted.Code != http.StatusOK || seenRealIP != "198.51.100.77" {
		t.Fatalf("trusted proxy header not preserved: code=%d real=%q", recTrusted.Code, seenRealIP)
	}

	// Oversized request body (> 32 bytes) from fresh IP returns 413 Request Entity Too Large!
	reqTooBig := httptest.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader(strings.Repeat("x", 128)))
	reqTooBig.RemoteAddr = "198.51.100.88:12345"
	recTooBig := httptest.NewRecorder()
	rtProxy.Handler.ServeHTTP(recTooBig, reqTooBig)
	if recTooBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large, got %d", recTooBig.Code)
	}
}

func TestRewriteAndHealthzCannotBypassBasicAuth(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Public</h1>")
	writeTestFile(t, root, "admin/secret.txt", "TOP-SECRET-DATA")

	cred, err := ingress.HashBasicAuthPassword("admin", "strong-secret-pw")
	if err != nil {
		t.Fatal(err)
	}

	rt, err := NewServerRuntime(config.Config{
		RootDir:        root,
		Quiet:          true,
		BasicAuthSpecs: []string{"/admin/=" + cred},
		RewriteSpecs: []string{
			"^/public-alias$=/admin/secret.txt",
			"^/healthz$=/admin/secret.txt",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Unauthenticated request to /public-alias (rewriting to /admin/secret.txt) MUST get 401!
	recUnauth := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "http://example.com/public-alias", nil))
	if recUnauth.Code != http.StatusUnauthorized || strings.Contains(recUnauth.Body.String(), "TOP-SECRET-DATA") {
		t.Fatalf("rewrite bypassed Basic Auth! code=%d body=%q", recUnauth.Code, recUnauth.Body.String())
	}

	// 2. Authenticated request to /public-alias succeeds after re-check!
	reqAuth := httptest.NewRequest(http.MethodGet, "http://example.com/public-alias", nil)
	reqAuth.SetBasicAuth("admin", "strong-secret-pw")
	recAuth := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK || strings.TrimSpace(recAuth.Body.String()) != "TOP-SECRET-DATA" {
		t.Fatalf("authenticated rewrite failed: code=%d body=%q", recAuth.Code, recAuth.Body.String())
	}

	// 3. /healthz MUST return built-in "ok\n" and NEVER rewrite into /admin/secret.txt!
	recHealth := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil))
	if recHealth.Code != http.StatusOK || recHealth.Body.String() != "ok\n" {
		t.Fatalf("/healthz was intercepted by rewrite! code=%d body=%q", recHealth.Code, recHealth.Body.String())
	}
}

func TestReloadRejectsTLSModeSwitchLoudly(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Mode Check</h1>")
	certDir := t.TempDir()
	certFile := filepath.Join(certDir, "cert.pem")
	keyFile := filepath.Join(certDir, "key.pem")
	writeTestCertPair(t, certFile, keyFile, "mode.example.com", "unit", []string{"mode.example.com"})

	// 1. Plain HTTP -> HTTPS reload must fail loudly.
	rrPlain, _, err := NewReloadableRuntime(config.Config{RootDir: root, Quiet: true}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer rrPlain.Close()

	if err := rrPlain.Reload(config.Config{RootDir: root, Quiet: true, TLSCert: certFile, TLSKey: keyFile}); err == nil {
		t.Fatal("expected HTTP -> HTTPS SIGHUP reload to be rejected with error")
	}

	// 2. HTTPS -> Plain HTTP reload must fail loudly and preserve existing certificate.
	rrTLS, _, err := NewReloadableRuntime(config.Config{RootDir: root, Quiet: true, TLSCert: certFile, TLSKey: keyFile}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer rrTLS.Close()

	if err := rrTLS.Reload(config.Config{RootDir: root, Quiet: true}); err == nil {
		t.Fatal("expected HTTPS -> HTTP SIGHUP reload to be rejected with error")
	}
	if c, err := rrTLS.GetCertificate(&tls.ClientHelloInfo{ServerName: "mode.example.com"}); err != nil || c == nil {
		t.Fatalf("active TLS certificate lost after rejected reload: %v", err)
	}
}

func TestAuditorHTTPLevelInheritanceListenerTuplesAndMaxAge60(t *testing.T) {
	// 1. HTTP-level root & ssl_certificate ARE inherited by server blocks, and max-age=60 is NOT misread as immutable!
	conf := `
http {
    root /var/www/inherited;
    ssl_certificate /etc/ssl/shared.crt;
    ssl_certificate_key /etc/ssl/shared.key;
    server {
        listen 443 ssl;
        server_name inherited.example.com;
        location /short/ {
            add_header Cache-Control "public, max-age=60";
        }
    }
}
`
	res, err := nginx.ConvertNginxString(conf, "")
	if err != nil {
		t.Fatalf("nginx.ConvertNginxString: %v", err)
	}
	tmp := filepath.Join(t.TempDir(), "inherited.json")
	if err := os.WriteFile(tmp, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var parsed config.Config
	if err := config.ApplyConfigFile(tmp, flag.NewFlagSet("inh", flag.ContinueOnError), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.RootDir != "/var/www/inherited" || parsed.TLSCert != "/etc/ssl/shared.crt" || parsed.TLSKey != "/etc/ssl/shared.key" {
		t.Fatalf("HTTP-level root/TLS not inherited: %+v", parsed)
	}
	for _, imm := range parsed.ImmutablePrefixes {
		if imm == "/short/" {
			t.Fatal("max-age=60 was falsely interpreted as 1-year immutable!")
		}
	}

	// 2. HTTP-level route directive (`try_files` outside server) + distinct bind-IP listeners on same port 8080 must BOTH flag MANUAL REVIEW!
	badHTTPAndListeners := `
http {
    try_files $uri /index.html;
    server {
        listen 127.0.0.1:8080;
        server_name a.example.com;
        root /var/www/a;
    }
    server {
        listen 10.0.0.5:8080;
        server_name b.example.com;
        root /var/www/b;
    }
}
`
	res2, err := nginx.ConvertNginxString(badHTTPAndListeners, "")
	if err != nil {
		t.Fatal(err)
	}
	if res2.ManualReviewCount < 2 {
		var sb strings.Builder
		res2.WriteReport(&sb)
		t.Fatalf("expected >= 2 manual-review items (HTTP-level try_files + different bind-IP listeners), got %d:\n%s",
			res2.ManualReviewCount, sb.String())
	}
}

func TestFailoverClonesUnmutatedRequestStripsIdentityHeadersAndRedactsSecrets(t *testing.T) {
	var gotPath, gotFwdHost, gotCFIP, gotOrigURL string
	liveBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotFwdHost = r.Header.Get("X-Forwarded-Host")
		gotCFIP = r.Header.Get("CF-Connecting-IP")
		gotOrigURL = r.Header.Get("X-Original-URL")
		_, _ = w.Write([]byte("ok"))
	}))
	defer liveBackend.Close()

	withUserinfo := strings.Replace(liveBackend.URL, "http://", "http://svcuser:TOPSECRET_PASS@", 1)
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>App</h1>")

	rt, err := NewServerRuntime(config.Config{
		RootDir:      root,
		Quiet:        true,
		DebugHeaders: true,
		ProxyRules:   []string{"strip:/api/=http://127.0.0.1:1," + withUserinfo},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	req := httptest.NewRequest(http.MethodGet, "http://portal.example.com/api/api/items?oauth_code=SUPER_SECRET_QUERY", nil)
	req.RemoteAddr = "203.0.113.42:51111"
	req.Header.Set("CF-Connecting-IP", "1.1.1.1")
	req.Header.Set("X-Original-URL", "/admin/bypass")
	rec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected failover 200 OK, got %d", rec.Code)
	}
	// If request hadn't been cloned before attempt 1, `/api/api/items` would have been double-stripped to `/items` and X-Forwarded-Host overwritten!
	if gotPath != "/api/items" {
		t.Fatalf("failover replayed mutated URL path: got %q, want %q", gotPath, "/api/items")
	}
	if gotFwdHost != "portal.example.com" {
		t.Fatalf("failover corrupted X-Forwarded-Host: got %q, want portal.example.com", gotFwdHost)
	}
	if gotCFIP != "" || gotOrigURL != "" {
		t.Fatalf("untrusted CF-Connecting-IP / X-Original-URL leaked upstream: cf=%q orig=%q", gotCFIP, gotOrigURL)
	}
	if strings.Contains(rec.Header().Get("X-Upstream-Backend"), "TOPSECRET_PASS") {
		t.Fatalf("upstream userinfo password leaked in X-Upstream-Backend: %q", rec.Header().Get("X-Upstream-Backend"))
	}
}
