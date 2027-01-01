package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoadBalancerPassiveCooldownRecoveryAndAllDeadRotation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	flakyAddr := ln.Addr().String()
	_ = ln.Close()

	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "b2")
	}))
	defer b2.Close()

	pool, err := NewUpstreamPool("/api/", []string{"http://" + flakyAddr, b2.URL}, "round-robin", "", 0, false, false, false, func(up *UpstreamPool) {
		up.PassiveCooldown = 60 * time.Millisecond
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	rec1 := httptest.NewRecorder()
	pool.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://example.com/api/items", nil))
	if rec1.Code != http.StatusOK || rec1.Body.String() != "b2" {
		t.Fatalf("passive failover = %d %q, want 200 b2", rec1.Code, rec1.Body.String())
	}

	recoveredLn, err := net.Listen("tcp", flakyAddr)
	if err != nil {
		t.Skipf("ephemeral port %s was reused concurrently: %v", flakyAddr, err)
	}
	recoveredSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "b1-recovered")
	})}
	go func() { _ = recoveredSrv.Serve(recoveredLn) }()
	defer func() { _ = recoveredSrv.Close() }()

	time.Sleep(80 * time.Millisecond)

	counts := map[string]int{}
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		pool.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/api/items", nil))
		counts[rec.Body.String()]++
	}
	if counts["b1-recovered"] != 2 || counts["b2"] != 2 {
		t.Fatalf("node did not recover after passive cooldown without healthLoop: got %v", counts)
	}

	future := time.Now().Add(time.Minute).UnixNano()
	for _, n := range pool.nodes {
		n.deadUntilNano.Store(future)
	}
	allDeadCounts := map[string]int{}
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		pool.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://example.com/api/items", strings.NewReader("x")))
		allDeadCounts[rec.Body.String()]++
	}
	if allDeadCounts["b1-recovered"] != 2 || allDeadCounts["b2"] != 2 {
		t.Fatalf("all-dead fallback pinned node 0 instead of rotating: %v", allDeadCounts)
	}
}
