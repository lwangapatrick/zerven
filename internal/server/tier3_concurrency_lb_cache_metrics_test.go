package server

import (
	"bytes"
	"compress/gzip"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
)

func TestTier3ShardedRateLimiterAndActiveStreamConcurrencyCaps(t *testing.T) {
	// 1. Parallel 32-goroutine stress across 64-shard RateLimiter (including rotating IPv6 /64 interface IDs).
	rl := ingress.NewRateLimiter(5, 3, false)
	defer rl.Close()

	// Rotating SLAAC addresses inside one /64 share the same burst=3 bucket.
	for i := 0; i < 3; i++ {
		ok, _, _ := rl.AllowIP("2001:db8:abcd:0012::" + string(rune('1'+i)))
		if !ok {
			t.Fatalf("expected IPv6 /64 call %d within burst=3 to pass", i+1)
		}
	}
	if ok, _, _ := rl.AllowIP("2001:db8:abcd:0012::cafe"); ok {
		t.Fatal("expected 4th IPv6 address in same /64 to be rate-limited")
	}

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				_, _, _ = rl.AllowIP("198.51.100." + string(rune('0'+(id+j)%10)))
			}
		}(g)
	}
	wg.Wait()
	if rl.RejectionsTotal() == 0 {
		t.Fatal("expected positive rate-limit rejection count after parallel burst")
	}

	// 2. Active in-flight stream caps (-max-conns-per-ip 2, -max-conns 3).
	streamEntered := make(chan struct{}, 8)
	releaseStreams := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/stream" {
			streamEntered <- struct{}{}
			select {
			case <-releaseStreams:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "stream-done")
			return
		}
		_, _ = io.WriteString(w, "fast-ok")
	}))
	defer upstream.Close()

	siteRoot := t.TempDir()
	writeTestFile(t, siteRoot, "index.html", "<html>ok</html>")

	rt, err := NewServerRuntime(config.Config{
		RootDir:       siteRoot,
		Quiet:         true,
		MaxConns:      3,
		MaxConnsPerIP: 2,
		ProxyRules:    []string{"/api/=" + upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	var streamWG sync.WaitGroup
	startHoldStream := func(remoteAddr string) {
		streamWG.Add(1)
		go func() {
			defer streamWG.Done()
			req := httptest.NewRequest(http.MethodGet, "http://app.local/api/stream", nil)
			req.RemoteAddr = remoteAddr
			rec := httptest.NewRecorder()
			rt.Handler.ServeHTTP(rec, req)
		}()
		<-streamEntered
	}

	// Client A holds 2 active streams (using two different interface IDs in the same IPv6 /64!).
	startHoldStream("[2001:db8:1111:2222::1]:50001")
	startHoldStream("[2001:db8:1111:2222::2]:50002")

	// 3rd concurrent request from Client A's /64 -> 429 Too Many Requests.
	reqA3 := httptest.NewRequest(http.MethodGet, "http://app.local/api/fast", nil)
	reqA3.RemoteAddr = "[2001:db8:1111:2222::9999]:50003"
	recA3 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recA3, reqA3)
	if recA3.Code != http.StatusTooManyRequests || recA3.Header().Get("Retry-After") != "1" {
		t.Fatalf("expected 429 on 3rd concurrent stream from same /64, got status=%d retry=%q",
			recA3.Code, recA3.Header().Get("Retry-After"))
	}

	// Client B holds 1 active stream, reaching site-wide -max-conns 3.
	startHoldStream("203.0.113.20:50004")

	// Client C is now rejected by site-wide -max-conns 3 -> 503 Service Unavailable.
	reqC := httptest.NewRequest(http.MethodGet, "http://app.local/index.html", nil)
	reqC.RemoteAddr = "203.0.113.30:50005"
	recC := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recC, reqC)
	if recC.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when site max-conns=3 is saturated, got %d", recC.Code)
	}

	// /healthz liveness probe still responds 200 OK even while max-conns is saturated!
	hzReq := httptest.NewRequest(http.MethodGet, "http://app.local/healthz", nil)
	hzReq.RemoteAddr = "203.0.113.30:50006"
	hzRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK {
		t.Fatalf("expected /healthz to bypass concurrency cap, got %d", hzRec.Code)
	}

	// Release all 3 held streams and verify slots return to 0 and Client A + C succeed immediately.
	close(releaseStreams)
	streamWG.Wait()

	for _, addr := range []string{"[2001:db8:1111:2222::9999]:50007", "203.0.113.30:50008"} {
		req := httptest.NewRequest(http.MethodGet, "http://app.local/api/fast", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "fast-ok" {
			t.Fatalf("post-release request (%s) failed: status=%d body=%q", addr, rec.Code, rec.Body.String())
		}
	}
}

func TestTier3IPHashAffinityPassive5xxFailoverHysteresisAndCustom50xErrorPages(t *testing.T) {
	// 1. Verify ip-hash sticky affinity (including IPv6 /64 stability) + ring failover.
	var b1Alive atomic.Bool
	b1Alive.Store(true)

	makeStickyBackend := func(label string, alive *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if alive != nil && !alive.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = io.WriteString(w, label)
		}))
	}
	s1 := makeStickyBackend("node-1", &b1Alive)
	defer s1.Close()
	s2 := makeStickyBackend("node-2", nil)
	defer s2.Close()
	s3 := makeStickyBackend("node-3", nil)
	defer s3.Close()

	siteRoot := t.TempDir()
	writeTestFile(t, siteRoot, "index.html", "<html>home</html>")
	writeTestFile(t, siteRoot, "50x.html", "<!doctype html><html><head></head><body>CUSTOM_50X_MAINTENANCE</body></html>")
	writeTestFile(t, siteRoot, "502.html", "<!doctype html><html><head></head><body>CUSTOM_502_BAD_GATEWAY</body></html>")

	rtHash, err := NewServerRuntime(config.Config{
		RootDir:      siteRoot,
		Quiet:        true,
		LBStrategy:   "ip-hash",
		LBHealthPath: "",
		ProxyRules:   []string{"/api/=" + s1.URL + "," + s2.URL + "," + s3.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtHash.Close()

	var ipv6FirstBackend string
	for i, addr := range []string{
		"[2001:db8:99:aa::1]:12001",
		"[2001:db8:99:aa::2]:12002",
		"[2001:db8:99:aa::beef]:12003",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://app.local/api/who", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		rtHash.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("ip-hash request %d status=%d", i, rec.Code)
		}
		if i == 0 {
			ipv6FirstBackend = rec.Body.String()
		} else if rec.Body.String() != ipv6FirstBackend {
			t.Fatalf("ip-hash broke /64 session affinity: got %q, want %q", rec.Body.String(), ipv6FirstBackend)
		}
	}

	// 2. HTTP 502/503/504 passive idempotent retry + max_fails=2 hysteresis before 10s quarantine.
	var p1Mode atomic.Int32 // 0 = 200 OK, 1 = 503
	var p1Posts atomic.Int32
	p1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			p1Posts.Add(1)
		}
		if p1Mode.Load() == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "p1-503")
			return
		}
		_, _ = io.WriteString(w, "p1-ok")
	}))
	defer p1.Close()

	var p2Posts atomic.Int32
	p2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			p2Posts.Add(1)
		}
		_, _ = io.WriteString(w, "p2-ok")
	}))
	defer p2.Close()

	rtFailover, err := NewServerRuntime(config.Config{
		RootDir:      siteRoot,
		Quiet:        true,
		LBStrategy:   "round-robin",
		LBHealthPath: "",
		EnvPrefix:    "PUBLIC_",
		Environ:      []string{"PUBLIC_STATUS_PAGE=https://status.example.com"},
		ProxyRules:   []string{"/api/=" + p1.URL + "," + p2.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtFailover.Close()

	// Single transient 503 on p1: GET transparently retries onto p2 (200 OK), AND p1 is NOT yet quarantined (max_fails=2)!
	p1Mode.Store(1)
	recRetry1 := httptest.NewRecorder()
	rtFailover.Handler.ServeHTTP(recRetry1, httptest.NewRequest(http.MethodGet, "http://app.local/api/items", nil))
	if recRetry1.Code != http.StatusOK || recRetry1.Body.String() != "p2-ok" {
		t.Fatalf("expected transparent 503 idempotent retry onto p2, got status=%d body=%q", recRetry1.Code, recRetry1.Body.String())
	}

	// Recover p1 immediately after 1st failure: verify p1 still receives traffic (hysteresis prevented premature 10s quarantine).
	p1Mode.Store(0)
	sawP1 := false
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		rtFailover.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.local/api/items", nil))
		if rec.Body.String() == "p1-ok" {
			sawP1 = true
		}
	}
	if !sawP1 {
		t.Fatal("single transient 503 prematurely quarantined p1 despite max_fails=2 hysteresis")
	}

	// Now trigger 2 consecutive 503s on p1 -> p1 enters passive cooldown, so subsequent POSTs route strictly to p2!
	p1Mode.Store(1)
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		rtFailover.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.local/api/items", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "p2-ok" {
			t.Fatalf("503 failover GET #%d failed: status=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}
	for i := 0; i < 4; i++ {
		postReq := httptest.NewRequest(http.MethodPost, "http://app.local/api/orders", strings.NewReader(`{"qty":1}`))
		postRec := httptest.NewRecorder()
		rtFailover.Handler.ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusOK || postRec.Body.String() != "p2-ok" {
			t.Fatalf("POST after p1 quarantine failed: status=%d body=%q", postRec.Code, postRec.Body.String())
		}
	}
	if p1Posts.Load() != 0 || p2Posts.Load() != 4 {
		t.Fatalf("quarantined p1 still received POST traffic: p1Posts=%d p2Posts=%d", p1Posts.Load(), p2Posts.Load())
	}

	// 3. Shut down BOTH p1 and p2 to test *os.Root-confined /502.html -> /50x.html fallback vs API JSON/text callers!
	p1.Close()
	p2.Close()

	// Status-specific /502.html exists -> browser (Accept: text/html) receives /502.html (with PUBLIC_* env injected!) and status 502!
	browser502SpecificReq := httptest.NewRequest(http.MethodGet, "http://app.local/api/dashboard", nil)
	browser502SpecificReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	browser502SpecificRec := httptest.NewRecorder()
	rtFailover.Handler.ServeHTTP(browser502SpecificRec, browser502SpecificReq)
	if browser502SpecificRec.Code != http.StatusBadGateway ||
		!strings.Contains(browser502SpecificRec.Body.String(), "CUSTOM_502_BAD_GATEWAY") ||
		!strings.Contains(browser502SpecificRec.Body.String(), "status.example.com") ||
		browser502SpecificRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("browser 502 /502.html mismatch: status=%d cc=%q body=%q",
			browser502SpecificRec.Code, browser502SpecificRec.Header().Get("Cache-Control"), browser502SpecificRec.Body.String())
	}

	// Remove /502.html so only generic /50x.html remains -> browser receives /50x.html with status 502 and Cache-Control: no-store!
	_ = os.Remove(filepath.Join(siteRoot, "502.html"))
	browser50xReq := httptest.NewRequest(http.MethodGet, "http://app.local/api/dashboard", nil)
	browser50xReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	browser50xRec := httptest.NewRecorder()
	rtFailover.Handler.ServeHTTP(browser50xRec, browser50xReq)
	if browser50xRec.Code != http.StatusBadGateway ||
		!strings.Contains(browser50xRec.Body.String(), "CUSTOM_50X_MAINTENANCE") ||
		!strings.Contains(browser50xRec.Body.String(), "status.example.com") ||
		browser50xRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("browser fallback /50x.html mismatch: status=%d cc=%q body=%q",
			browser50xRec.Code, browser50xRec.Header().Get("Cache-Control"), browser50xRec.Body.String())
	}

	// API caller (Accept: application/json) on the exact same failing endpoint gets crisp plain-text error (never HTML!).
	apiErrReq := httptest.NewRequest(http.MethodGet, "http://app.local/api/dashboard", nil)
	apiErrReq.Header.Set("Accept", "application/json")
	apiErrRec := httptest.NewRecorder()
	rtFailover.Handler.ServeHTTP(apiErrRec, apiErrReq)
	if apiErrRec.Code != http.StatusBadGateway || strings.Contains(apiErrRec.Body.String(), "<html") {
		t.Fatalf("API 502 must not receive HTML error page: status=%d body=%q", apiErrRec.Code, apiErrRec.Body.String())
	}
}

func TestTier3StaticAssetCacheZeroStaleInvalidationRangeAndSymlinkSafety(t *testing.T) {
	root := t.TempDir()
	jsV1 := strings.Repeat("export const version = 'v1-hot-cache';\n", 60)
	writeTestFile(t, root, "index.html", "<!doctype html><html><body>HOT_INDEX</body></html>")
	writeTestFile(t, root, "assets/chunk.js", jsV1)
	writeTestFile(t, root, "media/data.pdf", "0123456789ABCDEF")

	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt, err := NewServerRuntime(config.Config{
		RootDir:           root,
		SPAMode:           true,
		EnableCompression: true,
		Quiet:             true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. First miss + repeated hot-cache hits (live-gzip cached in RAM!).
	var etagV1 string
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "/assets/chunk.js", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("hit %d: code=%d enc=%q", i, rec.Code, rec.Header().Get("Content-Encoding"))
		}
		etagV1 = rec.Header().Get("ETag")
		gr, gErr := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if gErr != nil {
			t.Fatal(gErr)
		}
		body, _ := io.ReadAll(gr)
		_ = gr.Close()
		if string(body) != jsV1 {
			t.Fatalf("hit %d decoded mismatch", i)
		}
	}

	// Conditional 304 Not Modified served directly from StaticAssetCache!
	condReq := httptest.NewRequest(http.MethodGet, "/assets/chunk.js", nil)
	condReq.Header.Set("Accept-Encoding", "gzip")
	condReq.Header.Set("If-None-Match", etagV1)
	condRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(condRec, condReq)
	if condRec.Code != http.StatusNotModified {
		t.Fatalf("cached If-None-Match status = %d, want 304", condRec.Code)
	}

	// Byte-Range 206 Partial Content served directly from RAM bytes.Reader!
	for i := 0; i < 2; i++ {
		rReq := httptest.NewRequest(http.MethodGet, "/media/data.pdf", nil)
		rReq.Header.Set("Range", "bytes=4-9")
		rRec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rRec, rReq)
		if rRec.Code != http.StatusPartialContent || rRec.Body.String() != "456789" {
			t.Fatalf("cached Range hit %d: status=%d body=%q", i, rRec.Code, rRec.Body.String())
		}
	}

	snap := rt.CollectMetricsSnapshot()
	if snap.StaticCacheHits < 4 || snap.StaticCacheMisses < 2 {
		t.Fatalf("expected StaticAssetCache hits>=4 and misses>=2, got hits=%d misses=%d",
			snap.StaticCacheHits, snap.StaticCacheMisses)
	}

	// 2. Revalidation invalidation: force revalidation window expiry, add .br sidecar -> very next request sees new bytes!
	rt.assetCache.SetRevalidateTTL(0)
	writeTestFile(t, root, "assets/chunk.js.br", "FRESH_BROTLI_SIDECAR_V2")
	brReq := httptest.NewRequest(http.MethodGet, "/assets/chunk.js", nil)
	brReq.Header.Set("Accept-Encoding", "br, gzip")
	brRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(brRec, brReq)
	if brRec.Code != http.StatusOK || brRec.Header().Get("Content-Encoding") != "br" || brRec.Body.String() != "FRESH_BROTLI_SIDECAR_V2" {
		t.Fatalf("StaticAssetCache served stale entry after sidecar creation: status=%d enc=%q body=%q",
			brRec.Code, brRec.Header().Get("Content-Encoding"), brRec.Body.String())
	}

	// 3. Symlink replacement of a previously cached file MUST immediately fail closed (404)!
	if runtime.GOOS != "windows" {
		_ = os.Remove(filepath.Join(root, "media", "data.pdf"))
		if err := os.Symlink(outside, filepath.Join(root, "media", "data.pdf")); err != nil {
			t.Fatal(err)
		}
		symRec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(symRec, httptest.NewRequest(http.MethodGet, "/media/data.pdf", nil))
		if symRec.Code != http.StatusNotFound || strings.Contains(symRec.Body.String(), "OUTSIDE_SECRET") {
			t.Fatalf("cached file replaced with symlink did not fail closed: status=%d body=%q",
				symRec.Code, symRec.Body.String())
		}
	}
}

func TestTier3PrometheusMetricsLoopbackAndBasicAuthGatingAcrossReload(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	appRoot := t.TempDir()
	writeTestFile(t, appRoot, "index.html", "<html>VHost App</html>")

	metricsHash, err := ingress.HashBasicAuthPassword("prom", "scrape-secret-pw")
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		Quiet:          true,
		EnableMetrics:  true,
		TrustProxy:     true,
		TrustedProxies: []string{"127.0.0.1/32"},
		Sites: map[string]config.Config{
			"app.example.com": {
				RootDir:        appRoot,
				SPAMode:        true,
				BasicAuthSpecs: []string{"/metrics=" + metricsHash},
				ProxyRules:     []string{"/api/=" + upstream.URL},
			},
		},
	}

	rr, _, err := NewReloadableRuntime(cfg, tlsutil.DefaultTLSReloadCheckInterval)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()

	// Generate some traffic (static cache miss + hit + proxied 200).
	for i := 0; i < 2; i++ {
		r1 := httptest.NewRequest(http.MethodGet, "http://app.example.com/index.html", nil)
		r1.Host = "app.example.com"
		rr.ServeHTTP(httptest.NewRecorder(), r1)
	}
	rAPI := httptest.NewRequest(http.MethodGet, "http://app.example.com/api/ping", nil)
	rAPI.Host = "app.example.com"
	rr.ServeHTTP(httptest.NewRecorder(), rAPI)

	// 1. Unauthenticated external caller -> 401 on Basic-Auth-guarded vhost, and 403 on unmatched host!
	extUnmatched := httptest.NewRequest(http.MethodGet, "http://198.51.100.10/metrics", nil)
	extUnmatched.Host = "198.51.100.10"
	extUnmatched.RemoteAddr = "203.0.113.77:51000"
	recExt := httptest.NewRecorder()
	rr.ServeHTTP(recExt, extUnmatched)
	if recExt.Code != http.StatusForbidden {
		t.Fatalf("external /metrics on unmatched host status = %d, want 403", recExt.Code)
	}

	// 2. External caller forwarded via local reverse proxy (RemoteAddr=127.0.0.1, XFF=203.0.113.77) -> 403!
	xffProxied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/metrics", nil)
	xffProxied.Host = "127.0.0.1"
	xffProxied.RemoteAddr = "127.0.0.1:51001"
	xffProxied.Header.Set("X-Forwarded-For", "203.0.113.77")
	recXFF := httptest.NewRecorder()
	rr.ServeHTTP(recXFF, xffProxied)
	if recXFF.Code != http.StatusForbidden {
		t.Fatalf("XFF-forwarded external /metrics must be blocked with 403, got %d", recXFF.Code)
	}

	// 3. Direct loopback scrape on multi-vhost server (Host: 127.0.0.1) -> 200 OK Prometheus text!
	loopReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/metrics", nil)
	loopReq.Host = "127.0.0.1:8080"
	loopReq.RemoteAddr = "127.0.0.1:51002"
	loopRec := httptest.NewRecorder()
	rr.ServeHTTP(loopRec, loopReq)
	if loopRec.Code != http.StatusOK || !strings.HasPrefix(loopRec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("loopback /metrics failed: status=%d ct=%q", loopRec.Code, loopRec.Header().Get("Content-Type"))
	}
	metricsText := loopRec.Body.String()
	for _, want := range []string{
		"zerven_up 1",
		`zerven_http_requests_total{status_class="2xx"} 3`,
		"zerven_static_cache_hits_total 1",
		"zerven_static_cache_misses_total 1",
		`zerven_upstream_healthy{site="app.example.com",prefix="/api",backend="` + upstream.URL + `"} 1`,
		`zerven_upstream_requests_total{site="app.example.com",prefix="/api",backend="` + upstream.URL + `"} 1`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("Prometheus /metrics output missing %q:\n%s", want, metricsText)
		}
	}

	// 4. External remote scrape authenticated via -basic-auth '/metrics=...' -> 200 OK!
	authReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/metrics", nil)
	authReq.Host = "app.example.com"
	authReq.RemoteAddr = "203.0.113.88:51003"
	authReq.SetBasicAuth("prom", "scrape-secret-pw")
	authRec := httptest.NewRecorder()
	rr.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK || !strings.Contains(authRec.Body.String(), "zerven_up 1") {
		t.Fatalf("Basic-Auth /metrics scrape failed: status=%d", authRec.Code)
	}

	// 5. SIGHUP Reload preserves monotonic HTTP request counters & increments zerven_config_reloads_total!
	if err := rr.Reload(cfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	afterReloadReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/metrics", nil)
	afterReloadReq.Host = "127.0.0.1:8080"
	afterReloadReq.RemoteAddr = "127.0.0.1:51004"
	afterReloadRec := httptest.NewRecorder()
	rr.ServeHTTP(afterReloadRec, afterReloadReq)
	if !strings.Contains(afterReloadRec.Body.String(), "zerven_config_reloads_total 1") {
		t.Fatalf("expected zerven_config_reloads_total 1 after reload:\n%s", afterReloadRec.Body.String())
	}
}

func TestTier3FromNginxStrictTranslation(t *testing.T) {
	webRoot := t.TempDir()
	writeTestFile(t, webRoot, "index.html", "<html>ok</html>")
	writeTestFile(t, webRoot, "50x.html", "<html>maintenance</html>")

	nginxConf := `
http {
    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn_zone $server_name zone=perserver:10m;
    open_file_cache max=2000 inactive=20s;
    open_file_cache_valid 30s;
    open_file_cache_min_uses 2;
    open_file_cache_errors on;

    upstream stateful_api {
        ip_hash;
        server 127.0.0.1:8081;
        server 127.0.0.1:8082;
    }

    server {
        listen 80;
        server_name app.example.com;
        root ` + webRoot + `;

        limit_conn perip 25;
        limit_conn perserver 400;
        error_page 500 502 503 504 /50x.html;

        location / {
            try_files $uri $uri/ /index.html;
        }

        location /api/ {
            proxy_pass http://stateful_api/;
            proxy_next_upstream error timeout http_502 http_503 http_504;
            proxy_next_upstream_tries 2;
        }

        location /nginx_status {
            stub_status;
        }
    }
}
`
	res, err := nginx.ConvertNginxString(nginxConf, "")
	if err != nil {
		t.Fatalf("ConvertNginxString: %v", err)
	}
	if res.ManualReviewCount != 0 {
		var sb strings.Builder
		res.WriteReport(&sb)
		t.Fatalf("expected 0 manual-review items on Tier 3 nginx.conf, got %d:\n%s", res.ManualReviewCount, sb.String())
	}

	outJSON := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(outJSON, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var parsed config.Config
	if err := config.ApplyConfigFile(outJSON, flag.NewFlagSet("tier3", flag.ContinueOnError), &parsed); err != nil {
		t.Fatalf("ApplyConfigFile: %v\nJSON:\n%s", err, string(res.JSONBytes))
	}
	if parsed.LBStrategy != "ip-hash" || parsed.MaxConnsPerIP != 25 || parsed.MaxConns != 400 || !parsed.EnableMetrics {
		t.Fatalf("unexpected converted Tier 3 config: lb=%q maxConnsPerIP=%d maxConns=%d metrics=%v",
			parsed.LBStrategy, parsed.MaxConnsPerIP, parsed.MaxConns, parsed.EnableMetrics)
	}
	if _, vErr := config.ValidateConfigStrict(parsed); vErr != nil {
		t.Fatalf("ValidateConfigStrict: %v", vErr)
	}
}
