package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/static"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func serveOnce(t *testing.T, h http.Handler, host, target string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if host != "" {
		req.Host = host
	}
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A virtual host without "root" must never serve the process working directory.
func TestRootlessSiteNeverServesWorkingDirectory(t *testing.T) {
	cwd := t.TempDir()
	writeTestFile(t, cwd, "zerven.json", `{"basic-auth":["LEAKED-HASH"]}`)
	writeTestFile(t, cwd, "index.html", "cwd-index")
	t.Chdir(cwd)

	cfg := config.Config{
		Quiet: true,
		Sites: map[string]config.Config{
			"redirect.example.com": {
				Quiet:        true,
				RewriteSpecs: []string{"^/old$=https://example.com/new:301"},
			},
		},
	}
	if _, err := config.InspectConfig(cfg); err != nil {
		t.Fatalf("redirect-only site must stay valid: %v", err)
	}
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	for _, target := range []string{"/zerven.json", "/", "/index.html"} {
		rec := serveOnce(t, h, "redirect.example.com", target, nil)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "LEAKED-HASH") || strings.Contains(rec.Body.String(), "cwd-index") {
			t.Fatalf("GET %s on a rootless site: want 404 with no working-directory content, got %d %q", target, rec.Code, rec.Body.String())
		}
	}
	if rec := serveOnce(t, h, "redirect.example.com", "/old", nil); rec.Code != http.StatusMovedPermanently {
		t.Fatalf("redirect rule on a rootless site: want 301, got %d", rec.Code)
	}
	if rec := serveOnce(t, h, "redirect.example.com", "/healthz", nil); rec.Code != http.StatusOK {
		t.Fatalf("/healthz on a rootless site: want 200, got %d", rec.Code)
	}
}

// A site with no root, proxy or rewrite is a mistake: the runtime and
// `zerven validate` must both reject it, from the JSON file as well.
func TestSiteWithoutRootProxyOrRewriteIsRejected(t *testing.T) {
	cwd := t.TempDir()
	writeTestFile(t, cwd, "secret.txt", "cwd-secret")
	t.Chdir(cwd)

	cfg := config.Config{Quiet: true, Sites: map[string]config.Config{"empty.example.com": {Quiet: true}}}
	if _, err := NewHandler(cfg); err == nil || !strings.Contains(err.Error(), "empty.example.com") {
		t.Fatalf("NewHandler: want an error naming the site, got %v", err)
	}
	if _, err := config.InspectConfig(cfg); err == nil || !strings.Contains(err.Error(), "empty.example.com") {
		t.Fatalf("config.InspectConfig: want an error naming the site, got %v", err)
	}

	cfgPath := filepath.Join(cwd, "zerven.json")
	if err := os.WriteFile(cfgPath, []byte(`{"sites":{"empty.example.com":{"spa":true}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var fileCfg config.Config
	if err := config.ApplyConfigFile(cfgPath, nil, &fileCfg); err != nil {
		t.Fatalf("config.ApplyConfigFile: %v", err)
	}
	fileCfg = config.AnchorConfigPaths(fileCfg, cfgPath)
	if _, err := config.InspectConfig(fileCfg); err == nil {
		t.Fatal("validate accepted a JSON site with no root, proxy or rewrite")
	}
	if _, err := NewHandler(fileCfg); err == nil {
		t.Fatal("runtime accepted a JSON site with no root, proxy or rewrite")
	}
}

func TestHasExactOnDiskNames(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "admin/secret.txt", "s")
	writeTestFile(t, root, "index.html", "i")

	for rel, want := range map[string]bool{
		"":                                    true,
		"index.html":                          true,
		filepath.Join("admin", "secret.txt"):  true,
		"INDEX.html":                          false,
		filepath.Join("ADMIN", "secret.txt"):  false,
		filepath.Join("admin", "Secret.TXT"):  false,
		filepath.Join("admin.", "secret.txt"): false,
		filepath.Join("missing", "x"):         false,
	} {
		if got := static.HasExactOnDiskNames(root, rel); got != want {
			t.Errorf("static.HasExactOnDiskNames(%q) = %v, want %v", rel, got, want)
		}
	}

	// A file added later must be visible: the listing is never served stale.
	writeTestFile(t, root, "admin/later.txt", "l")
	if !static.HasExactOnDiskNames(root, filepath.Join("admin", "later.txt")) {
		t.Error("file created after the first listing was not found")
	}
}

func TestProbeCaseInsensitiveDirMatchesFilesystem(t *testing.T) {
	root := t.TempDir()
	if _, conclusive := static.ProbeCaseInsensitiveDir(root); conclusive {
		t.Fatal("empty directory must be inconclusive")
	}
	writeTestFile(t, root, "probe.txt", "p")
	_, statErr := os.Lstat(filepath.Join(root, "PROBE.TXT"))
	insensitive, conclusive := static.ProbeCaseInsensitiveDir(root)
	if !conclusive || insensitive != (statErr == nil) {
		t.Fatalf("probe = (%v, %v), filesystem folds case = %v", insensitive, conclusive, statErr == nil)
	}
}

// A path-scoped Basic Auth rule must not be skipped by respelling the path on a
// filesystem that folds case. On case-sensitive filesystems these are plain 404s.
func TestBasicAuthScopeNotBypassedByPathCase(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "home")
	writeTestFile(t, root, "admin/secret.txt", "CROWN-JEWEL-SECRET")
	writeTestFile(t, root, "admin/index.html", "ADMIN-INDEX")
	writeTestFile(t, root, "assets/app.js", "console.log(1)")

	cred, err := ingress.HashBasicAuthPassword("ops", "case-fold-pw")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(config.Config{RootDir: root, Quiet: true, DirListing: true, BasicAuthSpecs: []string{"/admin/=" + cred}})
	if err != nil {
		t.Fatal(err)
	}

	if rec := serveOnce(t, h, "", "/admin/secret.txt", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("protected path without credentials: want 401, got %d", rec.Code)
	}
	for _, target := range []string{"/ADMIN/secret.txt", "/Admin/Secret.TXT", "/admin/SECRET.txt", "/ADMIN/", "/ADMIN/index.html", "/aDmIn"} {
		rec := serveOnce(t, h, "", target, nil)
		body := rec.Body.String()
		if rec.Code == http.StatusOK || strings.Contains(body, "CROWN-JEWEL-SECRET") || strings.Contains(body, "ADMIN-INDEX") || strings.Contains(body, "secret.txt") {
			t.Fatalf("GET %s bypassed the /admin/ scope: %d %q", target, rec.Code, body)
		}
	}

	withAuth := func(r *http.Request) { r.SetBasicAuth("ops", "case-fold-pw") }
	if rec := serveOnce(t, h, "", "/admin/secret.txt", withAuth); rec.Code != http.StatusOK || rec.Body.String() != "CROWN-JEWEL-SECRET" {
		t.Fatalf("exact path with credentials: want 200, got %d %q", rec.Code, rec.Body.String())
	}
	if rec := serveOnce(t, h, "", "/assets/app.js", nil); rec.Code != http.StatusOK {
		t.Fatalf("public asset: want 200, got %d", rec.Code)
	}
	if rec := serveOnce(t, h, "", "/", nil); rec.Code != http.StatusOK || rec.Body.String() != "home" {
		t.Fatalf("index: want 200 home, got %d %q", rec.Code, rec.Body.String())
	}
}

func TestFoldPathForScopeMatch(t *testing.T) {
	for in, want := range map[string]string{
		"/":                           "/",
		"/api/admin/users":            "/api/admin/users",
		"/api/admin;x/users":          "/api/admin/users",
		"/api/admin;jsessionid=1;b":   "/api/admin",
		"/api/public/..;/admin/users": "/api/admin/users",
		"/api/public/..;x=1/admin":    "/api/admin",
		"/api/;/admin":                "/api/admin",
		"/..;/..;/api/admin":          "/api/admin",
		"/API/Admin/Users":            "/api/admin/users",
		"/api/\u212Aey/\u017Fecret":   "/api/key/secret",
		"/api/administrator":          "/api/administrator",
		// Non-ASCII letters fold to the smallest rune of their case family; both spellings agree.
		"/caf\u00C9/menu":     "/caf\u00C9/menu",
		"/caf\u00E9/menu":     "/caf\u00C9/menu",
		"/report-50%-off.pdf": "/report-50%-off.pdf",
	} {
		if got := ingress.FoldPathForScopeMatch(in); got != want {
			t.Errorf("ingress.FoldPathForScopeMatch(%q) = %q, want %q", in, got, want)
		}
	}
}

// A path-scoped Basic Auth rule in front of a proxied backend must also cover the
// spellings that backend may treat as the protected route.
func TestBasicAuthScopeCoversBackendPathDifferentials(t *testing.T) {
	var hits int
	var lastPath, lastAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		lastPath, lastAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write([]byte("upstream:" + r.URL.Path))
	}))
	defer upstream.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "home")
	cred, err := ingress.HashBasicAuthPassword("ops", "differential-pw")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(config.Config{
		RootDir:        root,
		Quiet:          true,
		ProxyRules:     []string{"/api/=" + upstream.URL},
		BasicAuthSpecs: []string{"/api/admin/=" + cred, "/Reports/=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{
		"/api/admin/users",
		"/api/admin;x/users",
		"/api/admin;jsessionid=abc",
		"/api/public/..;/admin/users",
		"/api/public/..;x=1/admin/users",
		"/api/;/admin/users",
		"/api/ADMIN/users",
		"/api/Admin;x/Users",
		"/api/%61dmin/users",
		"/reports/q4.pdf",
		"/REPORTS;v=1/q4.pdf",
	} {
		rec := serveOnce(t, h, "", target, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without credentials: want 401, got %d %q", target, rec.Code, rec.Body.String())
		}
	}
	if hits != 0 {
		t.Fatalf("upstream received %d unauthenticated request(s); last path %q", hits, lastPath)
	}

	// Paths outside the scope stay public, on a segment boundary.
	for _, target := range []string{"/api/public/users", "/api/administrator", "/api/admins;x/list", "/api/public;admin/users"} {
		if rec := serveOnce(t, h, "", target, nil); rec.Code != http.StatusOK {
			t.Errorf("GET %s outside the scope: want 200, got %d", target, rec.Code)
		}
	}
	if rec := serveOnce(t, h, "", "/", nil); rec.Code != http.StatusOK || rec.Body.String() != "home" {
		t.Errorf("public index: want 200 home, got %d %q", rec.Code, rec.Body.String())
	}

	// With credentials the request is forwarded unchanged and the edge password is stripped.
	withAuth := func(r *http.Request) { r.SetBasicAuth("ops", "differential-pw") }
	rec := serveOnce(t, h, "", "/api/admin;x/users", withAuth)
	if rec.Code != http.StatusOK || lastPath != "/api/admin;x/users" || lastAuth != "" {
		t.Fatalf("authorised differential path: code=%d upstream path=%q upstream Authorization=%q", rec.Code, lastPath, lastAuth)
	}
	if rec := serveOnce(t, h, "", "/api/admin/users", func(r *http.Request) { r.SetBasicAuth("ops", "wrong") }); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: want 401, got %d", rec.Code)
	}
}

// A public path must not be rewritten into a protected backend route through a
// spelling the scope would otherwise miss.
func TestRewriteIntoDifferentialSpellingStillRequiresAuth(t *testing.T) {
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer upstream.Close()

	cred, err := ingress.HashBasicAuthPassword("ops", "rewrite-pw")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(config.Config{
		RootDir:        t.TempDir(),
		Quiet:          true,
		ProxyRules:     []string{"/api/=" + upstream.URL},
		RewriteSpecs:   []string{"^/go/(.*)$=/api/ADMIN;v=1/$1"},
		BasicAuthSpecs: []string{"/api/admin/=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := serveOnce(t, h, "", "/go/users", nil); rec.Code != http.StatusUnauthorized || hits != 0 {
		t.Fatalf("rewrite into a respelled protected route: want 401 and 0 upstream hits, got %d and %d", rec.Code, hits)
	}
}

func TestAccessLogRejectsNewlineForgeryAndIncludesClientHostAndUser(t *testing.T) {
	var out bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&out)

	root := t.TempDir()
	writeTestFile(t, root, "admin/secret.txt", "secret")
	cred, err := ingress.HashBasicAuthPassword("ops", "log-pw")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Text access log: %0a in URL path must NEVER inject a forged second log line!
	rtText, err := NewServerRuntime(config.Config{
		RootDir:        root,
		LogFormat:      "text",
		TrustedProxies: []string{"10.0.0.0/8"},
		BasicAuthSpecs: []string{"/admin/=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtText.Close()

	out.Reset()
	forgedReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/x%0aFORGED-LINE%20GET%20200%20/admin/secret.txt?token=SECRET_Q", nil)
	forgedReq.RemoteAddr = "10.0.0.5:4321"
	forgedReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	recForged := httptest.NewRecorder()
	rtText.Handler.ServeHTTP(recForged, forgedReq)
	if recForged.Code != http.StatusBadRequest {
		t.Fatalf("forged control-char path = %d, want 400", recForged.Code)
	}
	if lines := bytes.Count(out.Bytes(), []byte("\n")); lines != 1 {
		t.Fatalf("text access log emitted %d lines on %%0a injection, want 1:\n%s", lines, out.String())
	}
	if !strings.Contains(out.String(), `\nFORGED-LINE`) || !strings.Contains(out.String(), "client=198.51.100.77") || !strings.Contains(out.String(), "host=app.example.com") {
		t.Fatalf("unexpected escaped text access log: %q", out.String())
	}
	if strings.Contains(out.String(), "SECRET_Q") {
		t.Fatalf("query string leaked into text access log: %q", out.String())
	}

	// 2. JSON access log: includes client_ip, host, and authenticated user while omitting query string.
	rtJSON, err := NewServerRuntime(config.Config{
		RootDir:        root,
		LogFormat:      "json",
		TrustedProxies: []string{"10.0.0.0/8"},
		BasicAuthSpecs: []string{"/admin/=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtJSON.Close()

	out.Reset()
	authReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/admin/secret.txt?api_key=NEVER_LOG", nil)
	authReq.RemoteAddr = "10.0.0.5:4321"
	authReq.Header.Set("X-Forwarded-For", "203.0.113.55")
	authReq.SetBasicAuth("ops", "log-pw")
	recAuth := httptest.NewRecorder()
	rtJSON.Handler.ServeHTTP(recAuth, authReq)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("authenticated GET = %d, want 200", recAuth.Code)
	}
	if bytes.Count(out.Bytes(), []byte("\n")) != 1 || strings.Contains(out.String(), "NEVER_LOG") {
		t.Fatalf("unexpected JSON log lines or query leak: %q", out.String())
	}
	var entry httpx.AccessLogEntry
	if err := json.Unmarshal(out.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal JSON access log: %v (%q)", err, out.String())
	}
	if entry.ClientIP != "203.0.113.55" || entry.Host != "app.example.com" || entry.User != "ops" || entry.Status != http.StatusOK {
		t.Fatalf("unexpected JSON httpx.AccessLogEntry: %+v", entry)
	}
}

func TestBasicAuthFloodFromOneIPDoesNotLockOutLegitimateUser(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "admin/secret.txt", "LEGIT-OK")

	cred, err := ingress.HashBasicAuthPassword("ops", "legit-password-2027")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewServerRuntime(config.Config{
		RootDir:        root,
		Quiet:          true,
		BasicAuthSpecs: []string{"/admin/=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// Flood 200 concurrent wrong-password connections from attacker IP 198.51.100.66.
	var attackerWG sync.WaitGroup
	var saw429 atomic.Bool
	floodStarted := make(chan struct{})
	for i := 0; i < 200; i++ {
		attackerWG.Add(1)
		go func(id int) {
			defer attackerWG.Done()
			if id == 16 {
				close(floodStarted)
			}
			req := httptest.NewRequest(http.MethodGet, "http://example.com/admin/secret.txt", nil)
			req.RemoteAddr = "198.51.100.66:40000"
			req.SetBasicAuth("ops", fmt.Sprintf("wrong-guess-%d", id))
			rec := httptest.NewRecorder()
			rt.Handler.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests && rec.Header().Get("Retry-After") != "" && rec.Header().Get("WWW-Authenticate") == "" {
				saw429.Store(true)
			}
		}(i)
	}

	<-floodStarted
	// While the flood is running, a legitimate user from a second IP logs in with the right password.
	legitStart := time.Now()
	legitReq := httptest.NewRequest(http.MethodGet, "http://example.com/admin/secret.txt", nil)
	legitReq.RemoteAddr = "203.0.113.10:50000"
	legitReq.SetBasicAuth("ops", "legit-password-2027")
	legitRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(legitRec, legitReq)
	legitElapsed := time.Since(legitStart)

	attackerWG.Wait()

	if legitRec.Code != http.StatusOK || legitRec.Body.String() != "LEGIT-OK" {
		t.Fatalf("legitimate login failed during flood: code=%d body=%q", legitRec.Code, legitRec.Body.String())
	}
	if legitElapsed > 3*time.Second {
		t.Fatalf("legitimate login took too long under flood: %v", legitElapsed)
	}
	if !saw429.Load() {
		t.Fatal("expected flooding IP to receive 429 Too Many Requests with Retry-After (and no WWW-Authenticate)")
	}

	// Verify repeated identical wrong credentials hit the negative cache immediately without PBKDF2 work.
	negReq := httptest.NewRequest(http.MethodGet, "http://example.com/admin/secret.txt", nil)
	negReq.RemoteAddr = "198.51.100.99:51111"
	negReq.SetBasicAuth("ops", "repeated-wrong-pass")
	rt.Handler.ServeHTTP(httptest.NewRecorder(), negReq) // 1st miss -> populates negCache

	negStart := time.Now()
	negRec2 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(negRec2, negReq) // 2nd miss -> instant negCache hit
	if negRec2.Code != http.StatusUnauthorized || time.Since(negStart) > 20*time.Millisecond {
		t.Fatalf("negative cache miss or slow evaluation: code=%d elapsed=%v", negRec2.Code, time.Since(negStart))
	}
}

func TestHSTSDisabledOnLocalHTTPSAndLoopbackButPresentOnTLSCertDomain(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "home")

	// 1. `-https` (ephemeral local dev mode) NEVER emits HSTS, regardless of Host header.
	hDev, err := NewHandler(config.Config{RootDir: root, Quiet: true, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"localhost:3000", "127.0.0.1:3000", "dev.example.com"} {
		rec := serveOnce(t, hDev, host, "/", func(r *http.Request) {
			r.TLS = &tls.ConnectionState{}
		})
		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Fatalf("-https mode emitted HSTS for Host %q: %q", host, got)
		}
	}

	// 2. Production `-tls-cert`/`-tls-key` omits HSTS on loopback/IP hosts, and emits HSTS on real domains.
	certDir := t.TempDir()
	certFile := filepath.Join(certDir, "cert.pem")
	keyFile := filepath.Join(certDir, "key.pem")
	writeTestCertPair(t, certFile, keyFile, "app.example.com", "unit", []string{"app.example.com"})

	hProd, err := NewHandler(config.Config{RootDir: root, Quiet: true, TLSCert: certFile, TLSKey: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	for _, loopHost := range []string{"localhost", "localhost:8443", "sub.localhost", "127.0.0.1:8443", "[::1]:8443"} {
		rec := serveOnce(t, hProd, loopHost, "/", func(r *http.Request) {
			r.TLS = &tls.ConnectionState{}
		})
		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Fatalf("loopback/IP Host %q emitted HSTS: %q", loopHost, got)
		}
	}

	recDomain := serveOnce(t, hProd, "app.example.com:443", "/", func(r *http.Request) {
		r.TLS = &tls.ConnectionState{}
	})
	if got := recDomain.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=63072000") {
		t.Fatalf("configured TLS domain missing HSTS header: got %q", got)
	}
}

func TestDotfilesDeniedByDefaultExceptWellKnownAndOptInRestoresAccess(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".env", "DB_PASSWORD=top-secret")
	writeTestFile(t, root, ".git/config", "[core]\nrepositoryformatversion = 0")
	writeTestFile(t, root, "sub/.hidden/x.txt", "hidden-sub")
	writeTestFile(t, root, "sub/visible.txt", "visible-sub")
	writeTestFile(t, root, ".well-known/security.txt", "Contact: mailto:security@example.com")
	writeTestFile(t, root, ".well-known/.secret", "nested-dot-in-well-known")
	writeTestFile(t, root, "admin/.env", "ADMIN_DOT_SECRET")

	cred, err := ingress.HashBasicAuthPassword("ops", "dot-pw")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Default (`AllowDotfiles: false`), even with `-spa` and `-list` enabled:
	hDefault, err := NewHandler(config.Config{
		RootDir:        root,
		SPAMode:        true,
		DirListing:     true,
		Quiet:          true,
		BasicAuthSpecs: []string{"/admin/=" + cred},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, blocked := range []string{"/.env", "/.git/config", "/sub/.hidden/x.txt", "/.well-known/.secret"} {
		rec := serveOnce(t, hDefault, "", blocked, nil)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "repositoryformatversion") {
			t.Fatalf("GET %s by default: want 404, got %d %q", blocked, rec.Code, rec.Body.String())
		}
	}

	// RFC 8615 `/.well-known/security.txt` stays accessible (200).
	recWK := serveOnce(t, hDefault, "", "/.well-known/security.txt", nil)
	if recWK.Code != http.StatusOK || !strings.Contains(recWK.Body.String(), "security@example.com") {
		t.Fatalf("GET /.well-known/security.txt: want 200, got %d %q", recWK.Code, recWK.Body.String())
	}

	// Directory listings omit dot entries (`.env`, `.git`, `.hidden`), while keeping `.well-known/` at `/`.
	recRootList := serveOnce(t, hDefault, "", "/", nil)
	if recRootList.Code != http.StatusOK || strings.Contains(recRootList.Body.String(), ".env") || strings.Contains(recRootList.Body.String(), ".git") {
		t.Fatalf("root directory listing leaked dot entries: %d %q", recRootList.Code, recRootList.Body.String())
	}
	if !strings.Contains(recRootList.Body.String(), ".well-known/") {
		t.Fatalf("root directory listing omitted .well-known/: %q", recRootList.Body.String())
	}
	recSubList := serveOnce(t, hDefault, "", "/sub/", nil)
	if recSubList.Code != http.StatusOK || strings.Contains(recSubList.Body.String(), ".hidden") || !strings.Contains(recSubList.Body.String(), "visible.txt") {
		t.Fatalf("/sub/ directory listing unexpected: %d %q", recSubList.Code, recSubList.Body.String())
	}

	// Basic Auth still answers 401 (NOT 404) for a protected dot path so auth ordering never leaks existence!
	if recUnauthDot := serveOnce(t, hDefault, "", "/admin/.env", nil); recUnauthDot.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated protected dotfile /admin/.env: want 401, got %d", recUnauthDot.Code)
	}
	withAuth := func(r *http.Request) { r.SetBasicAuth("ops", "dot-pw") }
	if recAuthDot := serveOnce(t, hDefault, "", "/admin/.env", withAuth); recAuthDot.Code != http.StatusNotFound {
		t.Fatalf("authenticated /admin/.env with AllowDotfiles=false: want 404, got %d", recAuthDot.Code)
	}

	// 2. Opt-in `"dotfiles": true` in zerven.json (inherited into sites[*]) restores dotfile serving and listing.
	cfgPath := filepath.Join(t.TempDir(), "dotfiles.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"dotfiles": true,
		"quiet": true,
		"sites": {
			"legacy.example.com": {
				"root": "`+filepath.ToSlash(root)+`",
				"list": true
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var optInCfg config.Config
	if err := config.ApplyConfigFile(cfgPath, flag.NewFlagSet("df", flag.ContinueOnError), &optInCfg); err != nil {
		t.Fatalf("config.ApplyConfigFile(dotfiles): %v", err)
	}
	hOptIn, err := NewHandler(optInCfg)
	if err != nil {
		t.Fatal(err)
	}
	recEnv := serveOnce(t, hOptIn, "legacy.example.com", "/.env", nil)
	if recEnv.Code != http.StatusOK || !strings.Contains(recEnv.Body.String(), "DB_PASSWORD=top-secret") {
		t.Fatalf("opt-in dotfiles=true GET /.env: want 200, got %d %q", recEnv.Code, recEnv.Body.String())
	}
	recOptList := serveOnce(t, hOptIn, "legacy.example.com", "/", nil)
	if !strings.Contains(recOptList.Body.String(), ".env") {
		t.Fatalf("opt-in dotfiles=true directory listing omitted .env: %q", recOptList.Body.String())
	}
}
