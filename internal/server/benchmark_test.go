package server

import (
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func BenchmarkHealthz(b *testing.B) {
	root := b.TempDir()
	h, err := NewHandler(config.Config{RootDir: root, Quiet: true})
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func BenchmarkETag304NotModified(b *testing.B) {
	root := b.TempDir()
	assetsDir := filepath.Join(root, "assets")
	_ = os.MkdirAll(assetsDir, 0o755)
	_ = os.WriteFile(filepath.Join(assetsDir, "bundle.js"), []byte(strings.Repeat("const x=1;\n", 200)), 0o644)

	h, err := NewHandler(config.Config{
		RootDir:           root,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
	})
	if err != nil {
		b.Fatal(err)
	}

	warmRec := httptest.NewRecorder()
	h.ServeHTTP(warmRec, httptest.NewRequest(http.MethodGet, "/assets/bundle.js", nil))
	etag := warmRec.Header().Get("ETag")

	req := httptest.NewRequest(http.MethodGet, "/assets/bundle.js", nil)
	req.Header.Set("If-None-Match", etag)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func BenchmarkPrecompressedBrotliSidecar(b *testing.B) {
	root := b.TempDir()
	assetsDir := filepath.Join(root, "assets")
	_ = os.MkdirAll(assetsDir, 0o755)
	rawPayload := []byte(strings.Repeat("export function render(){return 42;}\n", 400))
	brPayload := []byte(strings.Repeat("BR", 900))
	_ = os.WriteFile(filepath.Join(assetsDir, "chunk.js"), rawPayload, 0o644)
	_ = os.WriteFile(filepath.Join(assetsDir, "chunk.js.br"), brPayload, 0o644)

	h, err := NewHandler(config.Config{
		RootDir:           root,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
	})
	if err != nil {
		b.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/assets/chunk.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")

	b.SetBytes(int64(len(brPayload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func BenchmarkInMemoryRuntimeEnvHTML(b *testing.B) {
	root := b.TempDir()
	_ = os.WriteFile(filepath.Join(root, "index.html"), []byte("<!doctype html><html><head><title>SPA</title></head><body><div id='app'></div></body></html>"), 0o644)

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		SPAMode:           true,
		EnableCompression: true,
		Quiet:             true,
		EnvPrefix:         "PUBLIC_",
		Environ:           []string{"PUBLIC_API_URL=https://api.example.com", "PUBLIC_REGION=eu-west-1"},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()

	req := httptest.NewRequest(http.MethodGet, "/dashboard/overview", nil)
	req.Header.Set("Accept-Encoding", "gzip")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
	}
}

func BenchmarkRateLimiterParallel(b *testing.B) {
	rl := ingress.NewRateLimiter(1_000_000, 1_000_000, false)
	defer rl.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.42:54321"

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rl.Allow(req)
		}
	})
}
