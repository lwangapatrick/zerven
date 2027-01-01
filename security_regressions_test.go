package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

	cfg := Config{
		Quiet: true,
		Sites: map[string]Config{
			"redirect.example.com": {
				Quiet:        true,
				RewriteSpecs: []string{"^/old$=https://example.com/new:301"},
			},
		},
	}
	if _, err := InspectConfig(cfg); err != nil {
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

	cfg := Config{Quiet: true, Sites: map[string]Config{"empty.example.com": {Quiet: true}}}
	if _, err := NewHandler(cfg); err == nil || !strings.Contains(err.Error(), "empty.example.com") {
		t.Fatalf("NewHandler: want an error naming the site, got %v", err)
	}
	if _, err := InspectConfig(cfg); err == nil || !strings.Contains(err.Error(), "empty.example.com") {
		t.Fatalf("InspectConfig: want an error naming the site, got %v", err)
	}

	cfgPath := filepath.Join(cwd, "zerven.json")
	if err := os.WriteFile(cfgPath, []byte(`{"sites":{"empty.example.com":{"spa":true}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var fileCfg Config
	if err := applyConfigFile(cfgPath, nil, &fileCfg); err != nil {
		t.Fatalf("applyConfigFile: %v", err)
	}
	fileCfg = AnchorConfigPaths(fileCfg, cfgPath)
	if _, err := InspectConfig(fileCfg); err == nil {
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
		if got := hasExactOnDiskNames(root, rel); got != want {
			t.Errorf("hasExactOnDiskNames(%q) = %v, want %v", rel, got, want)
		}
	}

	// A file added later must be visible: the listing is never served stale.
	writeTestFile(t, root, "admin/later.txt", "l")
	if !hasExactOnDiskNames(root, filepath.Join("admin", "later.txt")) {
		t.Error("file created after the first listing was not found")
	}
}

func TestProbeCaseInsensitiveDirMatchesFilesystem(t *testing.T) {
	root := t.TempDir()
	if _, conclusive := probeCaseInsensitiveDir(root); conclusive {
		t.Fatal("empty directory must be inconclusive")
	}
	writeTestFile(t, root, "probe.txt", "p")
	_, statErr := os.Lstat(filepath.Join(root, "PROBE.TXT"))
	insensitive, conclusive := probeCaseInsensitiveDir(root)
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

	cred, err := HashBasicAuthPassword("ops", "case-fold-pw")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Config{RootDir: root, Quiet: true, DirListing: true, BasicAuthSpecs: []string{"/admin/=" + cred}})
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
		if got := foldPathForScopeMatch(in); got != want {
			t.Errorf("foldPathForScopeMatch(%q) = %q, want %q", in, got, want)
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
	cred, err := HashBasicAuthPassword("ops", "differential-pw")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Config{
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

	cred, err := HashBasicAuthPassword("ops", "rewrite-pw")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Config{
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
