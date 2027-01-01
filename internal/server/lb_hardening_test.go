package server

import (
	"bytes"
	"context"
	"errors"
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/proxy"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNonWebSocketUpgradeStrippedWhileWebSocketAllowed(t *testing.T) {
	var gotUpgrade, gotH2Settings, gotConnection string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUpgrade = r.Header.Get("Upgrade")
		gotH2Settings = r.Header.Get("HTTP2-Settings")
		gotConnection = r.Header.Get("Connection")
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	rt, err := NewServerRuntime(config.Config{
		RootDir:    t.TempDir(),
		Quiet:      true,
		ProxyRules: []string{"/api/=" + upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. `Upgrade: h2c` + `HTTP2-Settings` must NOT be treated as an upgrade or forwarded upstream.
	reqH2C := httptest.NewRequest(http.MethodGet, "http://example.com/api/test", nil)
	reqH2C.Header.Set("Connection", "Upgrade, HTTP2-Settings, keep-alive")
	reqH2C.Header.Set("Upgrade", "h2c")
	reqH2C.Header.Set("HTTP2-Settings", "AAMAAABkAAQAoAAAAAIAAAAA")
	if proxy.IsWebSocketUpgradeRequest(reqH2C) {
		t.Fatal("h2c request was treated as a WebSocket upgrade")
	}
	recH2C := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recH2C, reqH2C)
	if recH2C.Code != http.StatusOK {
		t.Fatalf("h2c stripped request status = %d, want 200", recH2C.Code)
	}
	if gotUpgrade != "" || gotH2Settings != "" || strings.Contains(strings.ToLower(gotConnection), "upgrade") {
		t.Fatalf("non-WebSocket Upgrade headers reached upstream: Upgrade=%q HTTP2-Settings=%q Connection=%q",
			gotUpgrade, gotH2Settings, gotConnection)
	}

	// 2. `Upgrade: websocket` WITHOUT `Connection: upgrade` must also be stripped.
	reqHalfWS := httptest.NewRequest(http.MethodGet, "http://example.com/api/test", nil)
	reqHalfWS.Header.Set("Upgrade", "websocket")
	if proxy.IsWebSocketUpgradeRequest(reqHalfWS) {
		t.Fatal("Upgrade: websocket without Connection: upgrade should not be treated as an upgrade")
	}
	recHalf := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recHalf, reqHalfWS)
	if gotUpgrade != "" {
		t.Fatalf("Upgrade: websocket without Connection: upgrade reached upstream: %q", gotUpgrade)
	}

	// 3. Genuine RFC 6455 `Connection: keep-alive, Upgrade` + `Upgrade: websocket` IS preserved upstream.
	reqWS := httptest.NewRequest(http.MethodGet, "http://example.com/api/ws", nil)
	reqWS.Header.Set("Connection", "keep-alive, Upgrade")
	reqWS.Header.Set("Upgrade", "WebSocket")
	if !proxy.IsWebSocketUpgradeRequest(reqWS) {
		t.Fatal("valid WebSocket handshake was rejected by proxy.IsWebSocketUpgradeRequest")
	}
	recWS := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recWS, reqWS)
	if !strings.EqualFold(gotUpgrade, "websocket") {
		t.Fatalf("valid WebSocket Upgrade header did not reach upstream: got %q", gotUpgrade)
	}
}

type failingClientBody struct{}

func (failingClientBody) Read([]byte) (int, error) {
	return 0, errors.New("simulated client upload disconnect")
}
func (failingClientBody) Close() error { return nil }

func TestLoadBalancerClientAbortsDoNotMarkBackendsDead(t *testing.T) {
	slowEntered := make(chan struct{}, 8)
	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/slow" {
			slowEntered <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "b1")
	}))
	defer b1.Close()

	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/slow" {
			slowEntered <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "b2")
	}))
	defer b2.Close()

	// Disable active health probes (-lb-health-path "") to verify client aborts never knock nodes out.
	rt, err := NewServerRuntime(config.Config{
		RootDir:      t.TempDir(),
		Quiet:        true,
		LBHealthPath: "",
		ProxyRules:   []string{"/api/=" + b1.URL + "," + b2.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Six client-aborted slow requests across both backends.
	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodGet, "http://example.com/api/slow", nil).WithContext(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			rt.Handler.ServeHTTP(httptest.NewRecorder(), req)
		}()
		<-slowEntered
		cancel()
		<-done
	}

	// 2. Two client upload body-read failures must also NOT mark nodes dead.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/api/upload", failingClientBody{})
		req.ContentLength = 64
		rt.Handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	// Both backends must still be healthy and share normal requests 2/2!
	counts := map[string]int{}
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/api/ok", nil))
		counts[rec.Body.String()]++
	}
	if counts["b1"] != 2 || counts["b2"] != 2 {
		t.Fatalf("client aborts knocked backend(s) out of rotation: got %v, want b1=2 b2=2", counts)
	}
}

func TestLoadBalancerHealthPath404StaysAliveWithSingleWarning(t *testing.T) {
	var logBuf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logBuf)

	var healthProbes atomic.Int64
	makeNoHealthBackend := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				healthProbes.Add(1)
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, name)
		}))
	}
	b1 := makeNoHealthBackend("b1")
	defer b1.Close()
	b2 := makeNoHealthBackend("b2")
	defer b2.Close()

	rt, err := NewServerRuntime(config.Config{
		RootDir:          t.TempDir(),
		Quiet:            true,
		LBHealthPath:     "/healthz",
		LBHealthInterval: 20 * time.Millisecond,
		ProxyRules:       []string{"/api/=" + b1.URL + "," + b2.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	deadline := time.Now().Add(2 * time.Second)
	for healthProbes.Load() < 6 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}

	counts := map[string]int{}
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/api/data", nil))
		counts[rec.Body.String()]++
	}
	if counts["b1"] != 2 || counts["b2"] != 2 {
		t.Fatalf("backends returning 404 on default /healthz stopped sharing traffic: %v", counts)
	}
	// Exactly one warning per node (2 total), even after multiple probe intervals.
	if gotWarns := strings.Count(logBuf.String(), "returned 404 for health path"); gotWarns != 2 {
		t.Fatalf("expected 1 warning per node (2 total), got %d:\n%s", gotWarns, logBuf.String())
	}
}
