package server

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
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
	if _, err := ingress.ParseBasicAuthGuard([]string{"admin:plaintext-password"}); err == nil {
		t.Fatal("expected ingress.ParseBasicAuthGuard to reject unhashed plaintext password")
	}

	// 2. Salted PBKDF2-HMAC-SHA256 credential (via ingress.HashBasicAuthPassword) + plain sha256:<hex>
	pbkdf2Entry, err := ingress.HashBasicAuthPassword("ops", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("ingress.HashBasicAuthPassword: %v", err)
	}
	ciDigest := sha256.Sum256([]byte("ci-token-99"))
	shaEntry := "ci:sha256:" + hex.EncodeToString(ciDigest[:])

	rt, err := NewServerRuntime(config.Config{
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

	res, err := nginx.ConvertNginxString(nginxConf, "")
	if err != nil {
		t.Fatalf("nginx.ConvertNginxString: %v", err)
	}

	tmpJSON := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(tmpJSON, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var parsed config.Config
	if err := config.ApplyConfigFile(tmpJSON, flag.NewFlagSet("import", flag.ContinueOnError), &parsed); err != nil {
		t.Fatalf("converted zerven.json failed config.ApplyConfigFile: %v\nJSON:\n%s", err, string(res.JSONBytes))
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

	// Verify 100% directive accounting invariant: 4 buckets sum to TotalDirectives, and clean SPA+API has 0 manual-review items!
	sum := res.ConvertedCount + res.ConvertedDiffCount + res.ManualReviewCount + res.NotApplicableCount
	if res.TotalDirectives == 0 || sum != res.TotalDirectives {
		t.Fatalf("audit counts (%d+%d+%d+%d=%d) != TotalDirectives (%d)",
			res.ConvertedCount, res.ConvertedDiffCount, res.ManualReviewCount, res.NotApplicableCount, sum, res.TotalDirectives)
	}
	if res.ManualReviewCount != 0 {
		var sb strings.Builder
		res.WriteReport(&sb)
		t.Fatalf("clean SPA+API nginx.conf had %d unexpected manual-review item(s):\n%s", res.ManualReviewCount, sb.String())
	}

	// Exclusion-list directives MUST be flagged as MANUAL REVIEW (never silently dropped)!
	exclusionConf := `
load_module modules/ngx_http_js_module.so;
http {
    map $http_upgrade $connection_upgrade { default upgrade; }
    upstream sticky_pool { ip_hash; server 127.0.0.1:8001; }
    server {
        server_name secure.example.com;
        root /var/www/secure;
        auth_basic "Restricted";
        allow 10.0.0.0/8;
        deny all;
        proxy_cache my_cache;
        if ($request_method = POST) { return 405; }
        location /lua { content_by_lua_block { ngx.say("hi") } }
        location /php { fastcgi_pass 127.0.0.1:9000; }
        custom_unknown_directive foo;
    }
}
`
	exRes, err := nginx.ConvertNginxString(exclusionConf, "")
	if err != nil {
		t.Fatalf("nginx.ConvertNginxString(exclusionConf): %v", err)
	}
	exSum := exRes.ConvertedCount + exRes.ConvertedDiffCount + exRes.ManualReviewCount + exRes.NotApplicableCount
	if exSum != exRes.TotalDirectives || exRes.ManualReviewCount < 10 {
		var sb strings.Builder
		exRes.WriteReport(&sb)
		t.Fatalf("expected >= 10 MANUAL REVIEW items & exact sum (%d == %d), got manual=%d:\n%s",
			exSum, exRes.TotalDirectives, exRes.ManualReviewCount, sb.String())
	}
}

func TestLinuxPackagingDefaultConfigValidates(t *testing.T) {
	if _, err := os.Stat("../../packaging/linux/zerven.json"); os.IsNotExist(err) {
		t.Skip("packaging/ directory not copied in minimal Dockerfile build stage")
	}
	for _, relPath := range []string{
		"../../packaging/linux/zerven.json",
		"../../examples/vm-systemd-vhosts/zerven.json",
		"../../examples/local-dev/zerven.json",
	} {
		var cfg config.Config
		if err := config.ApplyConfigFile(relPath, flag.NewFlagSet("pkg", flag.ContinueOnError), &cfg); err != nil {
			t.Fatalf("%s failed schema decode: %v", relPath, err)
		}
	}
}

func TestUbuntuAndCertbotNginxLayoutZeroFalsePositives(t *testing.T) {
	etcNginx := t.TempDir()
	for _, sub := range []string{"modules-enabled", "conf.d", "sites-enabled", "letsencrypt"} {
		if err := os.MkdirAll(filepath.Join(etcNginx, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etcNginx, "proxy_params"), []byte(`
proxy_set_header Host $http_host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
`), 0o600); err != nil {
		t.Fatal(err)
	}
	optsSSL := filepath.Join(etcNginx, "letsencrypt", "options-ssl-nginx.conf")
	if err := os.WriteFile(optsSSL, []byte(`
ssl_session_cache shared:le_nginx_SSL:10m;
ssl_session_timeout 1440m;
ssl_session_tickets off;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
`), 0o600); err != nil {
		t.Fatal(err)
	}
	siteConf := fmt.Sprintf(`
server {
    server_name portal.example.com;
    root /var/www/portal/dist;
    location /api/ {
        proxy_pass http://127.0.0.1:8001/;
        include proxy_params;
    }
    location / {
        try_files $uri $uri/ /index.html;
    }
    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/portal.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/portal.example.com/privkey.pem;
    include %s;
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;
}
server {
    if ($host = portal.example.com) {
        return 301 https://$host$request_uri;
    }
    listen 80;
    listen [::]:80;
    server_name portal.example.com;
    return 404;
}
`, optsSSL)
	if err := os.WriteFile(filepath.Join(etcNginx, "sites-enabled", "portal"), []byte(siteConf), 0o600); err != nil {
		t.Fatal(err)
	}
	rootConf := filepath.Join(etcNginx, "nginx.conf")
	if err := os.WriteFile(rootConf, []byte(`
user www-data;
worker_processes auto;
include modules-enabled/*.conf;
events { worker_connections 768; }
http {
    include mime.types;
    include conf.d/*.conf;
    include sites-enabled/*;
}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := nginx.ConvertNginxFiles([]string{rootConf})
	if err != nil {
		t.Fatalf("nginx.ConvertNginxFiles(Ubuntu+Certbot): %v", err)
	}
	if res.ManualReviewCount != 0 {
		var sb strings.Builder
		res.WriteReport(&sb)
		t.Fatalf("expected 0 manual-review items on clean Ubuntu+Certbot layout, got %d:\n%s", res.ManualReviewCount, sb.String())
	}
	sum := res.ConvertedCount + res.ConvertedDiffCount + res.ManualReviewCount + res.NotApplicableCount
	if sum != res.TotalDirectives {
		t.Fatalf("4-bucket sum (%d) != TotalDirectives (%d)", sum, res.TotalDirectives)
	}

	outJSON := filepath.Join(etcNginx, "zerven.json")
	if err := os.WriteFile(outJSON, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var parsed config.Config
	if err := config.ApplyConfigFile(outJSON, flag.NewFlagSet("ub", flag.ContinueOnError), &parsed); err != nil {
		t.Fatalf("config.ApplyConfigFile: %v", err)
	}
	if !parsed.SPAMode || parsed.RootDir != "/var/www/portal/dist" || len(parsed.ProxyRules) != 1 {
		t.Fatalf("Certbot port-80 redirect stub clobbered or corrupted active site: %+v", parsed)
	}
}

func TestResolveListenAddrBareHostWithPortFlag(t *testing.T) {
	cases := []struct {
		addr string
		port int
		want string
	}{
		{"", 8080, ":8080"},
		{"127.0.0.1", 18080, "127.0.0.1:18080"},
		{"::1", 18080, "[::1]:18080"},
		{"127.0.0.1:9090", 18080, "127.0.0.1:9090"},
		{":3000", 8080, ":3000"},
	}
	for _, tc := range cases {
		if got := httpx.ResolveListenAddr(tc.addr, tc.port); got != tc.want {
			t.Fatalf("httpx.ResolveListenAddr(%q, %d) = %q, want %q", tc.addr, tc.port, got, tc.want)
		}
	}
}
