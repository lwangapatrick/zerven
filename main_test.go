package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (sb *syncBuffer) Write(p []byte) (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.Write(p)
}

func (sb *syncBuffer) String() string {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.String()
}

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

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

func TestLogFormatAfterDirectory(t *testing.T) {
	for _, flag := range []string{"-log-format", "--log-format"} {
		got := reorderArgsForStdlibFlag([]string{"dist", flag, "json", "-spa"})
		want := []string{flag, "json", "-spa", "dist"}
		if !slices.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestJSONAccessLog(t *testing.T) {
	var out bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&out)
	root := t.TempDir()
	writeTestFile(t, root, "assets/app.js", "original")
	writeTestFile(t, root, "assets/app.js.br", "sidecar")
	rt, err := NewServerRuntime(Config{
		RootDir:           root,
		EnableCompression: true,
		LogFormat:         "json",
		RewriteSpecs:      []string{"^/ready$=/healthz"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	for _, tc := range []struct{ method, target, path, note string }{
		{"GET", "/assets/app.js?v=2", "/assets/app.js", "br-sidecar"},
		{"HEAD", "/ready", "/ready", "rewrite:/healthz,healthz"},
		{"GET", "/missing", "/missing", ""},
	} {
		out.Reset()
		req := httptest.NewRequest(tc.method, tc.target, nil)
		req.Header.Set("Accept-Encoding", "br")
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		var entry struct {
			TS                 time.Time
			Method, Path, Note string
			Status, Bytes      int
			DurationUS         *int64 `json:"duration_us"`
		}
		if err := json.Unmarshal(out.Bytes(), &entry); err != nil || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
			t.Fatalf("want one JSON line, got %q (%v)", out.String(), err)
		}
		if entry.TS.IsZero() || entry.Method != tc.method || entry.Path != tc.path || entry.Note != tc.note ||
			entry.Status != rec.Code || entry.Bytes != rec.Body.Len() || entry.DurationUS == nil || *entry.DurationUS < 0 {
			t.Errorf("%s %s: unexpected log %s", tc.method, tc.target, out.String())
		}
	}
}

func TestAccessLogFormats(t *testing.T) {
	var out bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&out)
	root := t.TempDir()
	for _, tc := range []struct {
		format string
		quiet  bool
	}{{"", false}, {"text", false}, {"text", true}, {"json", true}} {
		out.Reset()
		rt, err := NewServerRuntime(Config{RootDir: root, LogFormat: tc.format, Quiet: tc.quiet})
		if err != nil {
			t.Fatal(err)
		}
		rt.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))
		rt.Close()
		if tc.quiet {
			if out.Len() != 0 {
				t.Errorf("quiet mode with %q logged %q", tc.format, out.String())
			}
		} else if !strings.Contains(out.String(), "GET 200 /healthz (3 B) [healthz]") {
			t.Errorf("log format %q: got %q", tc.format, out.String())
		}
	}
	if rt, err := NewServerRuntime(Config{RootDir: root, LogFormat: "xml"}); err == nil {
		rt.Close()
		t.Fatal("accepted an unknown log format")
	}
}

func TestStaticVsSPAModeAndDirListing(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Home</h1>")
	writeTestFile(t, root, "assets/bundle.js", strings.Repeat("console.log('hi');\n", 100))
	writeTestFile(t, root, "docs/guide.txt", "Hello guide")

	strictH, err := NewHandler(Config{
		RootDir:           root,
		SPAMode:           false,
		DirListing:        false,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
	})
	if err != nil {
		t.Fatal(err)
	}

	rec404 := httptest.NewRecorder()
	strictH.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/dashboard/settings", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("strict mode unknown route = %d, want 404", rec404.Code)
	}

	spaH, err := NewHandler(Config{
		RootDir:           root,
		SPAMode:           true,
		DirListing:        true,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
	})
	if err != nil {
		t.Fatal(err)
	}

	recSPA := httptest.NewRecorder()
	spaH.ServeHTTP(recSPA, httptest.NewRequest(http.MethodGet, "/dashboard/settings", nil))
	if recSPA.Code != http.StatusOK || !strings.Contains(recSPA.Body.String(), "<h1>Home</h1>") {
		t.Fatalf("SPA fallback failed: code=%d body=%q", recSPA.Code, recSPA.Body.String())
	}

	// Missing hashed chunk under /assets/* MUST return strict 404 even in SPA mode!
	recMissingChunk := httptest.NewRecorder()
	spaH.ServeHTTP(recMissingChunk, httptest.NewRequest(http.MethodGet, "/assets/rotated-old.js", nil))
	if recMissingChunk.Code != http.StatusNotFound {
		t.Fatalf("missing /assets/* chunk returned %d in SPA mode, want strict 404", recMissingChunk.Code)
	}

	// Missing root-level static assets (/favicon.ico, /sw.js, /manifest.json, /robots.txt) MUST also return 404!
	for _, missingAsset := range []string{"/favicon.ico", "/sw.js", "/manifest.json", "/robots.txt"} {
		recAsset := httptest.NewRecorder()
		spaH.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, missingAsset, nil))
		if recAsset.Code != http.StatusNotFound {
			t.Fatalf("missing static asset %s returned %d in SPA mode, want strict 404", missingAsset, recAsset.Code)
		}
	}

	// Dot-containing client routes (/users/john.doe) and diff-style routes (/compare/v1.3.0..v1.3.2) MUST still fall back to index.html!
	for _, clientRoute := range []string{"/users/john.doe", "/releases/v1.3.1", "/compare/v1.3.0..v1.3.2", "/legacy/about.html"} {
		recRoute := httptest.NewRecorder()
		spaH.ServeHTTP(recRoute, httptest.NewRequest(http.MethodGet, clientRoute, nil))
		if recRoute.Code != http.StatusOK || !strings.Contains(recRoute.Body.String(), "<h1>Home</h1>") {
			t.Fatalf("SPA client route %s returned %d, want 200 index.html", clientRoute, recRoute.Code)
		}
	}

	// Scanner & pen-test path-traversal probes MUST be rejected with strict 400 Bad Request even in -spa mode!
	for _, attackTarget := range []string{
		"/../../../../etc/passwd",
		"/assets/../../etc/passwd",
		"/..",
		"/%2e%2e/%2e%2e/etc/passwd",
		"/..%2F..%2Fetc/passwd",
		"/%252e%252e%252fetc/passwd",
		`/..\index.html`,
		"/..%5cindex.html",
	} {
		recAttack := httptest.NewRecorder()
		spaH.ServeHTTP(recAttack, httptest.NewRequest(http.MethodGet, attackTarget, nil))
		if recAttack.Code != http.StatusBadRequest {
			t.Fatalf("traversal probe %q returned %d in SPA mode, want strict 400 Bad Request", attackTarget, recAttack.Code)
		}
	}

	recList := httptest.NewRecorder()
	spaH.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/docs/", nil))
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "guide.txt") {
		t.Fatalf("dir listing failed: code=%d body=%q", recList.Code, recList.Body.String())
	}
}

func TestBrotliZstdAndGzipSidecarNegotiationAndLiveGzip(t *testing.T) {
	root := t.TempDir()
	payload := strings.Repeat("export const engine = 'zerven-zero-deps';\n", 100)
	writeTestFile(t, root, "assets/app.js", payload)

	rt, err := NewServerRuntime(Config{
		RootDir:           root,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Live stdlib gzip works before any sidecars exist
	reqLive := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	reqLive.Header.Set("Accept-Encoding", "br, gzip")
	recLive := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recLive, reqLive)
	if recLive.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("live fallback Content-Encoding=%q, want gzip", recLive.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(recLive.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	decoded, _ := io.ReadAll(gr)
	_ = gr.Close()
	if string(decoded) != payload {
		t.Fatal("live gzip decoded payload mismatch")
	}

	// 2. Write .gz, .br, and .zst sidecars and verify quality-weighted negotiation (`br > zstd > gzip`)
	if _, err := PrecompressTree(root); err != nil {
		t.Fatalf("PrecompressTree: %v", err)
	}
	writeTestFile(t, root, "assets/app.js.br", "BROTLI_SIDECAR")
	writeTestFile(t, root, "assets/app.js.zst", "ZSTD_SIDECAR")

	reqBr := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	reqBr.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	recBr := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recBr, reqBr)
	if recBr.Header().Get("Content-Encoding") != "br" || recBr.Body.String() != "BROTLI_SIDECAR" {
		t.Fatalf("expected br sidecar, got enc=%q body=%q", recBr.Header().Get("Content-Encoding"), recBr.Body.String())
	}

	reqZst := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	reqZst.Header.Set("Accept-Encoding", "zstd;q=1.0, br;q=0.8")
	recZst := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recZst, reqZst)
	if recZst.Header().Get("Content-Encoding") != "zstd" || recZst.Body.String() != "ZSTD_SIDECAR" {
		t.Fatalf("expected zstd sidecar, got enc=%q body=%q", recZst.Header().Get("Content-Encoding"), recZst.Body.String())
	}

	for _, ext := range []string{".gz", ".br", ".zst"} {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js"+ext, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("direct sidecar %s returned %d, want 404", ext, rec.Code)
		}
	}
}

func TestPerIPRateLimiter(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "ok")

	rt, err := NewServerRuntime(Config{
		RootDir:    root,
		RatePerSec: 2,
		RateBurst:  3,
		TrustProxy: true,
		Quiet:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("burst request %d returned %d, want 200", i, rec.Code)
		}
	}

	reqBlocked := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBlocked.Header.Set("X-Forwarded-For", "203.0.113.10")
	recBlocked := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusTooManyRequests || recBlocked.Header().Get("Retry-After") == "" {
		t.Fatalf("4th request = %d Retry-After=%q, want 429", recBlocked.Code, recBlocked.Header().Get("Retry-After"))
	}
}

func TestRegexRewritesAndRedirects(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/v2/intro.txt", "Welcome to zerven docs")

	rt, err := NewServerRuntime(Config{
		RootDir: root,
		Quiet:   true,
		RewriteSpecs: []string{
			`^/v1/guides/([a-z0-9-]+)$=/docs/v2/$1.txt`,
			`^/legacy/(.*)$=/modern/$1:301`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	recInt := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recInt, httptest.NewRequest(http.MethodGet, "/v1/guides/intro", nil))
	if recInt.Code != http.StatusOK || !strings.Contains(recInt.Body.String(), "Welcome to zerven docs") {
		t.Fatalf("internal regex rewrite = %d body=%q", recInt.Code, recInt.Body.String())
	}

	rec301 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec301, httptest.NewRequest(http.MethodGet, "/legacy/pricing?plan=pro", nil))
	if rec301.Code != http.StatusMovedPermanently || rec301.Header().Get("Location") != "/modern/pricing?plan=pro" {
		t.Fatalf("301 regex redirect = %d loc=%q", rec301.Code, rec301.Header().Get("Location"))
	}
}

func TestMultiBackendLoadBalancerFailoverAndHealthRecovery(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "shell")

	var b1Healthy atomic.Bool
	b1Healthy.Store(true)

	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			if b1Healthy.Load() {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "backend-1")
	}))
	defer b1.Close()

	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.WriteString(w, "backend-2")
	}))
	defer b2.Close()

	deadServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadServer.URL
	deadServer.Close()

	rt, err := NewServerRuntime(Config{
		RootDir:          root,
		Quiet:            true,
		ProxyRules:       []string{"/api/=" + b1.URL + "," + b2.URL, "/failover/=" + deadURL + "," + b2.URL},
		LBStrategy:       "round-robin",
		LBHealthPath:     "/healthz",
		LBHealthInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/items", nil))
		if rec.Header().Get("X-Upstream-Backend") != "" {
			t.Fatal("X-Upstream-Backend must NOT leak internal upstream URLs when DebugHeaders is false")
		}
		seen[rec.Body.String()]++
	}
	if seen["backend-1"] != 2 || seen["backend-2"] != 2 {
		t.Fatalf("expected 2/2 round-robin split, got %v", seen)
	}

	recFailover := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recFailover, httptest.NewRequest(http.MethodGet, "/failover/ping", nil))
	if recFailover.Code != http.StatusOK || recFailover.Body.String() != "backend-2" {
		t.Fatalf("passive dial failover = %d body=%q", recFailover.Code, recFailover.Body.String())
	}

	b1Healthy.Store(false)
	time.Sleep(120 * time.Millisecond)
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/items", nil))
		if rec.Body.String() != "backend-2" {
			t.Fatalf("expected traffic routed away from unhealthy b1, got %q", rec.Body.String())
		}
	}
}

func TestReverseProxyWebSocketUpgradeSSEStreamingAndForwardedProto(t *testing.T) {
	var logBuf syncBuffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logBuf)

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>App</h1>")

	releaseSecondSSEChunk := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/ws":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijacker", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			msg, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = rw.WriteString("pong:" + msg)
			_ = rw.Flush()

		case "/api/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: chunk-1\n\n")
			if fl != nil {
				fl.Flush()
			}
			<-releaseSecondSSEChunk
			_, _ = io.WriteString(w, "data: chunk-2\n\n")
			if fl != nil {
				fl.Flush()
			}

		case "/api/echo-headers":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"proto": r.Header.Get("X-Forwarded-Proto"),
				"host":  r.Header.Get("X-Forwarded-Host"),
			})
		}
	}))
	defer upstream.Close()

	// 1. Default TrustProxy=false: WebSockets + SSE work WITH JSON access logging active, and spoofed X-Forwarded-Proto is sanitized.
	rt, err := NewServerRuntime(Config{
		RootDir:    root,
		Quiet:      false,
		LogFormat:  "json",
		TrustProxy: false,
		ProxyRules: []string{"/api/=" + upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	proxySrv := httptest.NewServer(rt.Handler)
	defer proxySrv.Close()

	// 1a. Bidirectional 101 Switching Protocols WebSocket upgrade through statusRecorder
	rawConn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = io.WriteString(rawConn, "GET /api/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		_ = rawConn.Close()
		t.Fatalf("expected 101 Switching Protocols, got %q (err=%v)", statusLine, err)
	}
	for {
		hdrLine, err := br.ReadString('\n')
		if err != nil || hdrLine == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(rawConn, "hello-ws\n")
	wsReply, err := br.ReadString('\n')
	_ = rawConn.Close()
	if err != nil || strings.TrimSpace(wsReply) != "pong:hello-ws" {
		t.Fatalf("websocket roundtrip = %q (err=%v), want pong:hello-ws", wsReply, err)
	}

	// Wait briefly for server handler goroutine to write the 101 JSON access log entry.
	time.Sleep(30 * time.Millisecond)
	if !strings.Contains(logBuf.String(), `"status":101`) {
		t.Fatalf("expected JSON access log to record status 101 for upgraded connection, got %s", logBuf.String())
	}

	// 1b. SSE streaming flushes chunk-1 immediately before upstream finishes chunk-2
	sseResp, err := http.Get(proxySrv.URL + "/api/stream")
	if err != nil {
		t.Fatalf("GET /api/stream: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseReader := bufio.NewReader(sseResp.Body)
	firstChunk, err := sseReader.ReadString('\n')
	if err != nil || strings.TrimSpace(firstChunk) != "data: chunk-1" {
		close(releaseSecondSSEChunk)
		t.Fatalf("first SSE line = %q (err=%v), want 'data: chunk-1' before stream closes", firstChunk, err)
	}
	close(releaseSecondSSEChunk)
	restBytes, _ := io.ReadAll(sseReader)
	if !strings.Contains(string(restBytes), "data: chunk-2") {
		t.Fatalf("remaining SSE stream missing chunk-2: %q", string(restBytes))
	}

	// 1c. Untrusted spoofed X-Forwarded-Proto/Host overwritten when TrustProxy=false
	spoofReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/api/echo-headers", nil)
	spoofReq.Host = "app.example.com"
	spoofReq.Header.Set("X-Forwarded-Proto", "https")
	spoofReq.Header.Set("X-Forwarded-Host", "evil.example.org")
	spoofResp, err := http.DefaultClient.Do(spoofReq)
	if err != nil {
		t.Fatalf("GET /api/echo-headers: %v", err)
	}
	var echoed map[string]string
	_ = json.NewDecoder(spoofResp.Body).Decode(&echoed)
	_ = spoofResp.Body.Close()
	if echoed["proto"] != "http" || echoed["host"] != "app.example.com" {
		t.Fatalf("TrustProxy=false failed to sanitize spoofed forwarded headers: %v", echoed)
	}

	// 2. TrustProxy=true preserves outer L7 ingress X-Forwarded-Proto & X-Forwarded-Host
	rtTrusted, err := NewServerRuntime(Config{
		RootDir:    root,
		Quiet:      true,
		TrustProxy: true,
		ProxyRules: []string{"/api/=" + upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtTrusted.Close()

	recTrusted := httptest.NewRecorder()
	reqTrusted := httptest.NewRequest(http.MethodGet, "http://internal-pod:8080/api/echo-headers", nil)
	reqTrusted.Header.Set("X-Forwarded-Proto", "https")
	reqTrusted.Header.Set("X-Forwarded-Host", "app.example.com")
	rtTrusted.Handler.ServeHTTP(recTrusted, reqTrusted)
	var echoedTrusted map[string]string
	_ = json.Unmarshal(recTrusted.Body.Bytes(), &echoedTrusted)
	if echoedTrusted["proto"] != "https" || echoedTrusted["host"] != "app.example.com" {
		t.Fatalf("TrustProxy=true did not preserve outer forwarded headers: %v", echoedTrusted)
	}
}

func TestProxyHostAlignmentAndPrefixStripping(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>SPA</h1>")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host":     r.Host,
			"fwd_host": r.Header.Get("X-Forwarded-Host"),
			"path":     r.URL.Path,
			"query":    r.URL.RawQuery,
		})
	}))
	defer upstream.Close()

	rt, err := NewServerRuntime(Config{
		RootDir: root,
		Quiet:   true,
		ProxyRules: []string{
			"strip:/api/=" + upstream.URL + "/v2",
			"/keep/=" + upstream.URL,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	// 1. `strip:/api/=` strips `/api`, joins onto `/v2`, preserves query string, and aligns req.Host while keeping X-Forwarded-Host.
	reqStrip := httptest.NewRequest(http.MethodGet, "http://localhost:3000/api/users/42?active=true", nil)
	recStrip := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recStrip, reqStrip)
	if recStrip.Code != http.StatusOK {
		t.Fatalf("strip proxy status = %d, want 200", recStrip.Code)
	}
	var gotStrip map[string]string
	_ = json.Unmarshal(recStrip.Body.Bytes(), &gotStrip)
	if gotStrip["host"] != upstreamHost || gotStrip["fwd_host"] != "localhost:3000" || gotStrip["path"] != "/v2/users/42" || gotStrip["query"] != "active=true" {
		t.Fatalf("unexpected strip proxy result: %+v (want upstreamHost=%s)", gotStrip, upstreamHost)
	}

	// Bare `/api` without trailing slash also matches when stripping is enabled.
	recBare := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recBare, httptest.NewRequest(http.MethodGet, "http://localhost:3000/api?ping=1", nil))
	var gotBare map[string]string
	_ = json.Unmarshal(recBare.Body.Bytes(), &gotBare)
	if gotBare["path"] != "/v2" || gotBare["query"] != "ping=1" {
		t.Fatalf("unexpected bare /api strip result: %+v", gotBare)
	}

	// 2. Non-stripped `/keep/=` preserves `/keep/items` as default backward-compatible behavior.
	recKeep := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recKeep, httptest.NewRequest(http.MethodGet, "http://localhost:3000/keep/items", nil))
	var gotKeep map[string]string
	_ = json.Unmarshal(recKeep.Body.Bytes(), &gotKeep)
	if gotKeep["path"] != "/keep/items" || gotKeep["host"] != upstreamHost {
		t.Fatalf("unexpected non-stripped proxy result: %+v", gotKeep)
	}
}

func TestLiveWatchSSEReloadAndDynamicHTMLInjection(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<!doctype html><html><head><title>v1</title></head><body>Hello v1</body></html>")

	rt, err := NewServerRuntime(Config{
		RootDir:       root,
		SPAMode:       true,
		Quiet:         true,
		Watch:         true,
		WatchInterval: 25 * time.Millisecond,
		EnvPrefix:     "PUBLIC_",
		Environ:       []string{"PUBLIC_MODE=watch-dev"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	srv := httptest.NewServer(rt.Handler)
	defer srv.Close()

	// 1. Initial HTML has both PUBLIC_MODE and /__zerven_reload script injected in RAM, while disk file stays untouched.
	resp1, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	s1 := string(body1)
	if !strings.Contains(s1, "Hello v1") || !strings.Contains(s1, "PUBLIC_MODE") || !strings.Contains(s1, liveReloadEndpoint) {
		t.Fatalf("initial watch HTML missing expected content or injected scripts: %q", s1)
	}

	// 2. Connect SSE client to /__zerven_reload, edit index.html on disk, and verify live reload event arrives.
	sseResp, err := http.Get(srv.URL + liveReloadEndpoint)
	if err != nil {
		t.Fatalf("GET %s: %v", liveReloadEndpoint, err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	reader := bufio.NewReader(sseResp.Body)
	banner, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(banner, ": connected") {
		t.Fatalf("expected SSE ': connected' banner, got %q (err=%v)", banner, err)
	}

	// Modify index.html on disk (changing size & content guarantees snapshot change even on coarse filesystems).
	time.Sleep(40 * time.Millisecond)
	writeTestFile(t, root, "index.html", "<!doctype html><html><head><title>v2</title></head><body>Hello v2 updated live</body></html>")

	reloadCh := make(chan string, 1)
	go func() {
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			if strings.HasPrefix(line, "data: reload-") {
				reloadCh <- strings.TrimSpace(line)
				return
			}
		}
	}()

	select {
	case evt := <-reloadCh:
		if !strings.HasPrefix(evt, "data: reload-") {
			t.Fatalf("unexpected SSE event %q", evt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE reload event after editing index.html")
	}

	// 3. Subsequent GET / immediately reflects updated disk HTML ("Hello v2 updated live") with RAM scripts preserved.
	resp2, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	s2 := string(body2)
	if !strings.Contains(s2, "Hello v2 updated live") || !strings.Contains(s2, "PUBLIC_MODE") || !strings.Contains(s2, liveReloadEndpoint) {
		t.Fatalf("reloaded watch HTML did not reflect disk edit: %q", s2)
	}

	// 4. Regression: HTML without <head> must still define window.__ENV__ BEFORE any <script> inside <body>!
	writeTestFile(t, root, "index.html", "<!doctype html><html><body><script>window.api=window.__ENV__.PUBLIC_MODE;</script></body></html>")
	resp3, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	s3 := string(body3)
	envIdx := strings.Index(s3, "window.__ENV__=")
	bodyScriptIdx := strings.Index(s3, "window.api=")
	if envIdx < 0 || bodyScriptIdx < 0 || envIdx > bodyScriptIdx {
		t.Fatalf("headless HTML injected window.__ENV__ (%d) after body script (%d): %q", envIdx, bodyScriptIdx, s3)
	}
}

func TestEphemeralInMemoryTLSGeneration(t *testing.T) {
	t.Setenv("ZERVEN_CA_DIR", t.TempDir())

	tlsCfg, info, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatalf("GenerateEphemeralTLSConfig: %v", err)
	}
	if info.FingerprintSHA256 == "" || !info.CAPersisted || len(tlsCfg.Certificates) != 1 || len(tlsCfg.Certificates[0].Certificate) != 2 {
		t.Fatalf("invalid ephemeral cert chain info: %+v", info)
	}

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>HTTPS in RAM</h1>")
	rt, err := NewServerRuntime(Config{RootDir: root, Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	srv := &http.Server{Handler: rt.Handler}
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close() }()

	// Trust ONLY the generated local Root CA (`Certificate[1]`) so Go verifies the full CA -> RAM leaf chain & SANs strictly!
	caCert, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[1])
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	resp, err := client.Get("https://" + rawLn.Addr().String() + "/")
	if err != nil {
		t.Fatalf("HTTPS GET over ephemeral in-memory cert failed SAN verification: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "HTTPS in RAM") {
		t.Fatalf("HTTPS GET = %d body=%q", resp.StatusCode, string(body))
	}
	if gotHSTS := resp.Header.Get("Strict-Transport-Security"); gotHSTS != "" {
		t.Fatalf("expected no Strict-Transport-Security HSTS header on loopback ephemeral HTTPS, got %q", gotHSTS)
	}

	// Loopback self-healthcheck (`zerven -probe https://127.0.0.1:<port>/healthz`) succeeds against ephemeral self-signed TLS
	if err := RunHealthProbe("https://"+rawLn.Addr().String()+"/healthz", 2*time.Second); err != nil {
		t.Fatalf("RunHealthProbe over loopback ephemeral HTTPS failed: %v", err)
	}
}

func TestInMemoryRuntimeEnvInjectionCSPEndpointAndSelfProbe(t *testing.T) {
	root := t.TempDir()
	origHTML := "<!doctype html><html><head><title>App</title></head><body><div id=\"root\"></div></body></html>"
	writeTestFile(t, root, "index.html", origHTML)

	rt, err := NewServerRuntime(Config{
		RootDir:           root,
		SPAMode:           true,
		EnableCompression: true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets/"},
		EnvPrefix:         "PUBLIC_,VITE_PUBLIC_",
		EnvGlobal:         "__ENV__",
		Environ: []string{
			"PUBLIC_API_URL=https://api.prod.example.com",
			"VITE_PUBLIC_XSS=</script><script>alert(1)</script>",
			"DATABASE_SECRET_URL=postgres://secret-must-never-leak",
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	srv := httptest.NewServer(rt.Handler)
	defer srv.Close()

	// 1. Self-healthcheck `-probe` succeeds against live `/healthz` and fails against `/missing`
	if err := RunHealthProbe(srv.URL+"/healthz", 2*time.Second); err != nil {
		t.Fatalf("RunHealthProbe(/healthz) failed: %v", err)
	}
	if err := RunHealthProbe(srv.URL+"/assets/nonexistent-404.js", 2*time.Second); err == nil {
		t.Fatal("RunHealthProbe expected error on 404 endpoint")
	}

	// 2. Root `/` serves RAM-injected HTML while disk file stays untouched
	recRoot := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	body := recRoot.Body.String()
	if !strings.Contains(body, "window.__ENV__=Object.freeze(") || !strings.Contains(body, "https://api.prod.example.com") {
		t.Fatalf("missing injected env in HTML: %s", body)
	}
	if strings.Contains(body, "DATABASE_SECRET_URL") || strings.Contains(body, "</script><script>alert(1)") {
		t.Fatal("secret or unescaped XSS tag leaked into HTML!")
	}
	diskBytes, _ := os.ReadFile(filepath.Join(root, "index.html"))
	if string(diskBytes) != origHTML {
		t.Fatal("runtime env injection mutated disk file!")
	}

	// 3. CSP-safe `/__env.js` endpoint serves freeze script with Cache-Control: no-store
	recJS := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, "/__env.js", nil))
	if recJS.Code != http.StatusOK || recJS.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/__env.js code=%d cc=%q", recJS.Code, recJS.Header().Get("Cache-Control"))
	}
}
