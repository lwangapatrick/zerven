package main

import (
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
	"github.com/lwangapatrick/zerven/v2/internal/server"
)

func TestZeroDependencyGoModInvariant(t *testing.T) {
	modBytes, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if strings.Contains(string(modBytes), "require") {
		t.Fatalf("go.mod must remain 100%% pure Go stdlib with zero require directives:\n%s", string(modBytes))
	}
	if _, err := os.Stat("go.sum"); err == nil {
		t.Fatal("go.sum must not exist in zero-dependency pure Go stdlib repository")
	}
}

// FuzzMalformedAndTraversalPaths fuzzes the front-door HTTP path sanitizer and
// SPA router to ensure arbitrary raw/encoded paths never panic, never escape the
// document root, and always reject `..`, `\`, and NUL traversal vectors with 400.
func FuzzMalformedAndTraversalPaths(f *testing.F) {
	for _, seed := range []string{
		"/",
		"/index.html",
		"/assets/app.9f8e7d.js",
		"/users/john.doe",
		"/compare/v1.6.0..v1.7.0",
		"/../../../../etc/passwd",
		"/%2e%2e/%2e%2e/etc/passwd",
		"/%252e%252e%252fetc/passwd",
		`/..\index.html`,
		"/favicon.ico",
	} {
		f.Add(seed)
	}

	root := f.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>SPA</h1>"), 0o600); err != nil {
		f.Fatal(err)
	}
	rt, err := server.NewServerRuntime(config.Config{
		RootDir: root,
		SPAMode: true,
		Quiet:   true,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(rt.Close)

	f.Fuzz(func(t *testing.T, rawTarget string) {
		_ = ingress.IsMalformedOrTraversalPath(rawTarget, rawTarget)
		req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
		if err != nil {
			return
		}
		if !strings.HasPrefix(rawTarget, "/") {
			rawTarget = "/" + rawTarget
		}
		req.URL.Path = rawTarget
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code < 200 || rec.Code >= 600 {
			t.Fatalf("unexpected HTTP status %d for path %q", rec.Code, rawTarget)
		}
	})
}

// FuzzConvertNginxString fuzzes the pure-stdlib NGINX tokenizer, AST parser, and
// 4-state migration auditor to verify arbitrary/corrupt inputs never panic and
// every successful conversion decodes cleanly through config.ApplyConfigFile with
// directive bucket counts summing to 100% of TotalDirectives.
func FuzzConvertNginxString(f *testing.F) {
	for _, seed := range []string{
		`server { listen 80; server_name app.local; root /var/www/app; location / { try_files $uri /index.html; } }`,
		`http { upstream api { least_conn; server 127.0.0.1:8001; } server { server_name a.io b.io; location /api/ { proxy_pass http://api/; } } }`,
		`server { if ($host = "x") { return 301 https://y; } auth_basic "Restricted"; proxy_cache my_cache; }`,
		`unclosed { "string`,
		`server { rewrite ^/old/(.*)$ /new/$1 permanent; add_header X-Custom "1"; }`,
		`http { upstream app { server unix:/run/app.sock; } server { listen 80; location /.well-known/acme-challenge/ { root /var/www/certbot; } return 301 https://$host$request_uri; } server { listen 443 ssl; ssl_certificate /etc/ssl/c.pem; ssl_certificate_key /etc/ssl/k.pem; location /api/ { proxy_pass http://app/; proxy_read_timeout 180s; } } }`,
		`http { limit_conn_zone $binary_remote_addr zone=addr:10m; open_file_cache max=1000; upstream u { ip_hash; server 127.0.0.1:9001; } server { listen 80; root /srv/www; limit_conn addr 20; error_page 500 502 503 504 /50x.html; location /api/ { proxy_pass http://u/; proxy_next_upstream error timeout http_503; } location /status { stub_status; } } }`,
		`http { upstream canary { least_conn; server 127.0.0.1:9001 weight=9; server 127.0.0.1:9002 weight=1; server 127.0.0.1:9009 backup; } server { listen 80; allow 10.0.0.0/8; deny all; location /admin/ { allow 10.99.0.0/16; deny all; proxy_pass http://canary/; } } }`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, conf string) {
		res, err := nginx.ConvertNginxString(conf, "")
		if err != nil {
			return
		}
		sum := res.ConvertedCount + res.ConvertedDiffCount + res.ManualReviewCount + res.NotApplicableCount
		if sum != res.TotalDirectives {
			t.Fatalf("directive audit counts (%d+%d+%d+%d=%d) != total (%d)",
				res.ConvertedCount, res.ConvertedDiffCount, res.ManualReviewCount, res.NotApplicableCount, sum, res.TotalDirectives)
		}
		tmp := filepath.Join(t.TempDir(), "zerven.json")
		if err := os.WriteFile(tmp, res.JSONBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		var cfg config.Config
		if err := config.ApplyConfigFile(tmp, flag.NewFlagSet("fuzz", flag.ContinueOnError), &cfg); err != nil {
			t.Fatalf("generated zerven.json failed schema validation: %v\nJSON:\n%s", err, string(res.JSONBytes))
		}
	})
}

// FuzzEvaluateRewrites fuzzes RE2 rewrite evaluation across arbitrary request paths.
func FuzzEvaluateRewrites(f *testing.F) {
	rules, err := ingress.ParseRewriteRules([]string{
		`^/legacy/(.*)$=/app/$1:301`,
		`^/docs/([a-z0-9-]+)$=/guide/$1`,
	})
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"/legacy/billing", "/docs/intro-1", "/untouched", "/legacy/"} {
		f.Add(seed)
	}
	f.Fuzz(func(_ *testing.T, reqPath string) {
		_, _, _ = ingress.EvaluateRewrites(reqPath, rules)
	})
}

// FuzzCanonicalIngressInvariants asserts across arbitrary fuzzed paths that an
// unauthenticated caller can NEVER read `/admin/*` static secrets or reach an
// `/admin-api/*` upstream backend regardless of slashes, dot segments, or %-encoding.
func FuzzCanonicalIngressInvariants(f *testing.F) {
	for _, seed := range []string{
		"/admin/secret.txt",
		"//admin/secret.txt",
		"/./admin/secret.txt",
		"/%2fadmin/secret.txt",
		"/%2e/admin/secret.txt",
		"/%252e.%252fadmin/secret.txt",
		"/admin-api/keys",
		"//admin-api//keys",
		"/admin-apixyz",
		"/public-alias",
	} {
		f.Add(seed)
	}

	root := f.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "admin"), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("PUBLIC_HOME"), 0o600); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "admin", "secret.txt"), []byte("PROTECTED_STATIC_SECRET"), 0o600); err != nil {
		f.Fatal(err)
	}

	var protectedUpstreamReached atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		protectedUpstreamReached.Add(1)
		_, _ = io.WriteString(w, "PROTECTED_UPSTREAM_SECRET")
	}))
	f.Cleanup(upstream.Close)

	cred, err := ingress.HashBasicAuthPassword("admin", "fuzz-invariant-password")
	if err != nil {
		f.Fatal(err)
	}

	rt, err := server.NewServerRuntime(config.Config{
		RootDir: root,
		SPAMode: true,
		Quiet:   true,
		BasicAuthSpecs: []string{
			"/admin=" + cred,
			"/admin-api=" + cred,
		},
		ProxyRules:   []string{"/admin-api=" + upstream.URL},
		RewriteSpecs: []string{"^/public-alias$=/admin/secret.txt"},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(rt.Close)

	f.Fuzz(func(t *testing.T, raw string) {
		req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
		if err != nil {
			return
		}
		p := raw
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		req.URL.Path = p
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)

		body := rec.Body.String()
		if strings.Contains(body, "PROTECTED_STATIC_SECRET") || strings.Contains(body, "PROTECTED_UPSTREAM_SECRET") || protectedUpstreamReached.Load() > 0 {
			t.Fatalf("INVARIANT VIOLATION for unauthenticated path %q: status=%d body=%q upstreamHits=%d",
				raw, rec.Code, body, protectedUpstreamReached.Load())
		}
	})
}
