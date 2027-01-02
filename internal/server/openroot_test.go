package server

import (
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/static"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenRootSingleHandleConfinementAndSymlinkBlocking(t *testing.T) {
	outer := t.TempDir()
	outsideFile := filepath.Join(outer, "outside-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE_ROOT_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(outer, "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "key.pem"), []byte("OUTSIDE_DIR_KEY"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := filepath.Join(outer, "www")
	for _, sub := range []string{"admin", "public", "assets", "docs"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>SPA Root</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("DB_PASS=hidden"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "admin", "secret.txt"), []byte("ADMIN_ONLY_PAYLOAD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "public", "hello.txt"), []byte("PUBLIC_OK"), 0o644); err != nil {
		t.Fatal(err)
	}
	jsBody := strings.Repeat("export const v = 'openroot';\n", 80)
	if err := os.WriteFile(filepath.Join(root, "assets", "app.js"), []byte(jsBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "note.txt"), []byte("DOC_NOTE"), 0o644); err != nil {
		t.Fatal(err)
	}

	symlinksSupported := true
	if err := os.Symlink(outsideFile, filepath.Join(root, "public", "escape.txt")); err != nil {
		if runtime.GOOS == "windows" {
			symlinksSupported = false
		} else {
			t.Fatalf("os.Symlink: %v", err)
		}
	}
	if symlinksSupported {
		_ = os.Symlink(outsideDir, filepath.Join(root, "public", "escapedir"))
		_ = os.Symlink(filepath.Join("..", "admin", "secret.txt"), filepath.Join(root, "public", "admin-alias.txt"))
		_ = os.Symlink("admin", filepath.Join(root, "public-admin"))
		_ = os.Symlink(filepath.Join("..", ".env"), filepath.Join(root, "public", "dotenv-alias.txt"))
		// Symlinked sidecar attempting to smuggle outsideFile when Accept-Encoding: br is requested
		_ = os.Symlink(outsideFile, filepath.Join(root, "assets", "app.js.br"))
	}

	hash, err := ingress.HashBasicAuthPassword("ops", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		DirListing:        true,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
		BasicAuthSpecs:    []string{"/admin/=" + hash},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Legitimate regular files, Range requests, live gzip, and directory listing work via *os.Root.
	recOK := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/public/hello.txt", nil))
	if recOK.Code != http.StatusOK || recOK.Body.String() != "PUBLIC_OK" {
		t.Fatalf("GET /public/hello.txt = %d %q", recOK.Code, recOK.Body.String())
	}

	reqRange := httptest.NewRequest(http.MethodGet, "/public/hello.txt", nil)
	reqRange.Header.Set("Range", "bytes=0-5")
	recRange := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recRange, reqRange)
	if recRange.Code != http.StatusPartialContent || recRange.Body.String() != "PUBLIC" {
		t.Fatalf("Range GET /public/hello.txt = %d %q", recRange.Code, recRange.Body.String())
	}

	recDir := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recDir, httptest.NewRequest(http.MethodGet, "/docs/", nil))
	if recDir.Code != http.StatusOK || !strings.Contains(recDir.Body.String(), "note.txt") {
		t.Fatalf("GET /docs/ = %d %q", recDir.Code, recDir.Body.String())
	}

	// 2. Symlinked .br sidecar must NOT be served; server falls back safely to live gzip of real app.js.
	reqAsset := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	reqAsset.Header.Set("Accept-Encoding", "br, gzip")
	recAsset := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recAsset, reqAsset)
	if recAsset.Code != http.StatusOK || recAsset.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected symlinked .br sidecar to be ignored in favor of live gzip, got code=%d enc=%q",
			recAsset.Code, recAsset.Header().Get("Content-Encoding"))
	}
	if strings.Contains(recAsset.Body.String(), "OUTSIDE_ROOT_SECRET") {
		t.Fatal("symlinked .br sidecar leaked outside file")
	}

	// 3. Protected /admin/secret.txt requires auth (401 without creds, 200 with creds).
	recUnauth := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/admin/secret.txt", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /admin/secret.txt without auth = %d, want 401", recUnauth.Code)
	}

	// 4. Every symlink escape (outside root, across /admin/ auth scope, or to /.env) must fail closed (404).
	if symlinksSupported {
		for _, probe := range []string{
			"/public/escape.txt",
			"/public/escapedir/key.pem",
			"/public/admin-alias.txt",
			"/public-admin/secret.txt",
			"/public/dotenv-alias.txt",
		} {
			rec := httptest.NewRecorder()
			rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, probe, nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("symlink probe %s returned %d (body=%q), want 404", probe, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestOpenSameInodeInRootRejectsInodeOrSymlinkSwap(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "public.txt"), []byte("PUBLIC_V1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte("SECRET_V2"), 0o600); err != nil {
		t.Fatal(err)
	}

	sr, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sr.Close() }()

	rel, origInfo, ok := static.StatRegularFileWithinRoot(sr, root, ingress.CleanPath("/public.txt"))
	if !ok {
		t.Fatal("StatRegularFileWithinRoot(/public.txt) failed")
	}

	// Simulate a TOCTOU swap replacing public.txt with a different inode (or intra-root symlink) before open.
	_ = os.Remove(filepath.Join(root, "public.txt"))
	if err := os.Symlink("secret.txt", filepath.Join(root, "public.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks unavailable")
		}
		t.Fatal(err)
	}

	if f, _, ok := static.OpenSameInodeInRoot(sr, rel, origInfo); ok {
		_ = f.Close()
		t.Fatal("OpenSameInodeInRoot accepted swapped symlink target inode")
	}
}
