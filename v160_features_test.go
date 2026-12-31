package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestBasicAuthPBKDF2PathScopingAndPlaintextRejection(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Public Home</h1>")
	writeTestFile(t, root, "admin/panel.html", "<h1>Secret Admin</h1>")

	// 1. Plaintext credentials in config MUST be rejected at startup!
	if _, err := ParseBasicAuthGuard([]string{"admin:plaintext-password"}); err == nil {
		t.Fatal("expected ParseBasicAuthGuard to reject unhashed plaintext password")
	}

	// 2. Salted PBKDF2-HMAC-SHA256 credential (via HashBasicAuthPassword) + plain sha256:<hex>
	pbkdf2Entry, err := HashBasicAuthPassword("ops", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashBasicAuthPassword: %v", err)
	}
	ciDigest := sha256.Sum256([]byte("ci-token-99"))
	shaEntry := "ci:sha256:" + hex.EncodeToString(ciDigest[:])

	rt, err := NewServerRuntime(Config{
		RootDir: root,
		Quiet:   true,
		BasicAuthSpecs: []string{
			"/admin/=" + pbkdf2Entry,
			"/admin/=" + shaEntry,
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	// Public route `/` and probe `/healthz` stay open without credentials
	for _, openPath := range []string{"/", "/healthz"} {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, openPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s without auth = %d, want 200", openPath, rec.Code)
		}
	}

	// Protected `/admin/panel.html` without credentials -> 401 + WWW-Authenticate
	recNoAuth := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodGet, "/admin/panel.html", nil))
	if recNoAuth.Code != http.StatusUnauthorized || !strings.Contains(recNoAuth.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("unauthenticated /admin/panel.html = %d hdr=%q", recNoAuth.Code, recNoAuth.Header().Get("WWW-Authenticate"))
	}

	// Wrong password -> 401
	reqBad := httptest.NewRequest(http.MethodGet, "/admin/panel.html", nil)
	reqBad.SetBasicAuth("ops", "wrong-password")
	recBad := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", recBad.Code)
	}

	// Concurrent valid requests (exercising PBKDF2 verification + token cache under -race)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/admin/panel.html", nil)
			if id%2 == 0 {
				req.SetBasicAuth("ops", "correct-horse-battery-staple")
			} else {
				req.SetBasicAuth("ci", "ci-token-99")
			}
			rec := httptest.NewRecorder()
			rt.Handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Secret Admin") {
				t.Errorf("valid basic-auth worker %d got %d", id, rec.Code)
			}
		}(i)
	}
	wg.Wait()
}

func TestFromNginxMultiVHostConversionRoundTrip(t *testing.T) {
	nginxConf := `
# Sample multi-domain VM nginx.conf
limit_req_zone $binary_remote_addr zone=api_limit:10m rate=30r/s;

upstream backend_pool {
    least_conn;
    server 127.0.0.1:8001;
    server 127.0.0.1:8002;
    server 127.0.0.1:8009 down;
}

# Port-80 HTTP->HTTPS redirect stub (should be skipped cleanly)
server {
    listen 80;
    server_name app.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name app.example.com;

    ssl_certificate     /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;

    root /var/www/app/dist;

    location /static/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
    }

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /api/ {
        limit_req zone=api_limit burst=60 nodelay;
        proxy_pass http://backend_pool/;
    }

    location /raw-hook {
        proxy_pass http://127.0.0.1:9000;
    }

    rewrite ^/old/(.*)$ /new/$1 permanent;
}

server {
    listen 443 ssl;
    server_name docs.example.com;
    root /var/www/docs;
    autoindex on;
}
`

	res, err := ConvertNginxString(nginxConf, "")
	if err != nil {
		t.Fatalf("ConvertNginxString: %v", err)
	}

	tmpJSON := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(tmpJSON, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var parsed Config
	if err := applyConfigFile(tmpJSON, flag.NewFlagSet("import", flag.ContinueOnError), &parsed); err != nil {
		t.Fatalf("converted zerven.json failed applyConfigFile: %v\nJSON:\n%s", err, string(res.JSONBytes))
	}

	if parsed.RatePerSec != 30 || parsed.RateBurst != 60 || parsed.LBStrategy != "least-conn" {
		t.Fatalf("unexpected global settings: rate=%v burst=%d lb=%q", parsed.RatePerSec, parsed.RateBurst, parsed.LBStrategy)
	}
	if len(parsed.Sites) != 2 {
		t.Fatalf("expected 2 converted virtual hosts, got %d: %+v", len(parsed.Sites), parsed.Sites)
	}

	appSite, ok := parsed.Sites["app.example.com"]
	if !ok || !appSite.SPAMode || appSite.RootDir != "/var/www/app/dist" {
		t.Fatalf("unexpected app.example.com site: %+v", appSite)
	}
	wantStrip := "strip:/api/=http://127.0.0.1:8001,http://127.0.0.1:8002"
	wantRaw := "/raw-hook=http://127.0.0.1:9000"
	if len(appSite.ProxyRules) != 2 || appSite.ProxyRules[0] != wantStrip || appSite.ProxyRules[1] != wantRaw {
		t.Fatalf("unexpected converted proxy rules: %+v", appSite.ProxyRules)
	}
	if len(appSite.RewriteSpecs) != 1 || appSite.RewriteSpecs[0] != "^/old/(.*)$=/new/$1:301" {
		t.Fatalf("unexpected converted rewrites: %+v", appSite.RewriteSpecs)
	}

	docsSite, ok := parsed.Sites["docs.example.com"]
	if !ok || !docsSite.DirListing || docsSite.RootDir != "/var/www/docs" {
		t.Fatalf("unexpected docs.example.com site: %+v", docsSite)
	}
}

func TestLinuxPackagingDefaultConfigValidates(t *testing.T) {
	if _, err := os.Stat("packaging/linux/zerven.json"); os.IsNotExist(err) {
		t.Skip("packaging/ directory not copied in minimal Dockerfile build stage")
	}
	var cfg Config
	if err := applyConfigFile("packaging/linux/zerven.json", flag.NewFlagSet("pkg", flag.ContinueOnError), &cfg); err != nil {
		t.Fatalf("packaging/linux/zerven.json failed schema decode: %v", err)
	}
	if cfg.RootDir != "/var/www/html" || cfg.LogFormat != "json" {
		t.Fatalf("unexpected packaging/linux/zerven.json values: %+v", cfg)
	}
}
