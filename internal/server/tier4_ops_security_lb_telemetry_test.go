package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
)

func writeTimedTestCertPair(t *testing.T, certPath, keyPath, cn string, notBefore, notAfter time.Time) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             notBefore.UTC(),
		NotAfter:              notAfter.UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{cn},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTier4IPAccessControlScopedCIDRsIPv4MappedIPv6AndRewriteParity(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "home-ok")
	writeTestFile(t, filepath.Join(root, "admin"), "panel", "admin-secret")
	writeTestFile(t, filepath.Join(root, "public"), "info", "public-ok")

	cfg := config.Config{
		RootDir:        root,
		Quiet:          true,
		TrustProxy:     true,
		TrustedProxies: []string{"127.0.0.0/8"},
		RewriteSpecs: []string{
			"^/open-backdoor$=/admin/panel",
		},
		IPACLSpecs: []string{
			"allow 10.0.0.0/8",
			"allow 2001:db8:cafe::/48",
			"deny all",
			"/admin/=allow 10.99.0.0/16",
			"/admin/=deny all",
			"/public/=allow all",
		},
	}
	if _, err := config.ValidateConfigStrict(cfg); err != nil {
		t.Fatalf("ValidateConfigStrict failed: %v", err)
	}

	rt, err := NewServerRuntime(cfg)
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	doReq := func(target, remoteAddr, xff string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://example.com"+target, nil)
		req.RemoteAddr = remoteAddr
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// 1. Standard 10.0.0.0/8 internal client (and IPv4-mapped IPv6 [::ffff:10.1.2.3])
	// can access /, but is denied on /admin/ including case-fold, path-param, and internal-rewrite bypasses.
	for _, remote := range []string{"10.1.2.3:50000", "[::ffff:10.1.2.3]:50000", "[2001:db8:cafe:1::9]:50000"} {
		if code, body := doReq("/index.html", remote, ""); code != http.StatusOK || body != "home-ok" {
			t.Fatalf("remote %s GET /index.html = %d (%q), want 200 home-ok", remote, code, body)
		}
		for _, protectedTarget := range []string{
			"/admin/panel",
			"/ADMIN/panel",
			"/admin;v=1/panel",
			"/open-backdoor",
		} {
			if code, _ := doReq(protectedTarget, remote, ""); code != http.StatusForbidden {
				t.Fatalf("remote %s GET %s = %d, want 403 Forbidden", remote, protectedTarget, code)
			}
		}
	}

	// 2. Privileged 10.99.0.0/16 admin subnet accesses both /admin/panel and rewritten /open-backdoor.
	for _, target := range []string{"/admin/panel", "/open-backdoor"} {
		if code, body := doReq(target, "10.99.1.5:50000", ""); code != http.StatusOK || body != "admin-secret" {
			t.Fatalf("admin subnet GET %s = %d (%q), want 200 admin-secret", target, code, body)
		}
	}

	// 3. External internet IP 203.0.113.9 is blocked on /index.html, allowed on /public/info (most-specific scope wins),
	// and allowed on /healthz (unauthenticated liveness probe exemption).
	if code, _ := doReq("/index.html", "203.0.113.9:50000", ""); code != http.StatusForbidden {
		t.Fatalf("external IP GET /index.html = %d, want 403", code)
	}
	if code, body := doReq("/public/info", "203.0.113.9:50000", ""); code != http.StatusOK || body != "public-ok" {
		t.Fatalf("external IP GET /public/info = %d (%q), want 200 public-ok", code, body)
	}
	if code, _ := doReq("/healthz", "203.0.113.9:50000", ""); code != http.StatusOK {
		t.Fatalf("external IP GET /healthz = %d, want 200", code)
	}

	// 4. Spoofed X-Forwarded-For from untrusted peer is ignored (403), while trusted loopback proxy forwards 10.99.1.5 cleanly (200).
	if code, _ := doReq("/admin/panel", "203.0.113.9:50000", "10.99.1.5"); code != http.StatusForbidden {
		t.Fatalf("spoofed XFF from untrusted peer = %d, want 403", code)
	}
	if code, body := doReq("/admin/panel", "127.0.0.1:50000", "10.99.1.5"); code != http.StatusOK || body != "admin-secret" {
		t.Fatalf("trusted proxy XFF 10.99.1.5 = %d (%q), want 200 admin-secret", code, body)
	}
}

func TestTier4WeightedLoadBalancingAndBackupStandbyIsolation(t *testing.T) {
	// Reject an all-backup upstream pool at config validation & runtime creation.
	badCfg := config.Config{
		Quiet:      true,
		ProxyRules: []string{"/api=http://127.0.0.1:18001;backup,http://127.0.0.1:18002;backup"},
	}
	if _, err := config.InspectConfig(badCfg); err == nil {
		t.Fatal("expected InspectConfig to reject all-backup upstream pool")
	}
	if _, err := NewServerRuntime(badCfg); err == nil {
		t.Fatal("expected NewServerRuntime to reject all-backup upstream pool")
	}

	// 1. Smooth Weighted Round-Robin (weight 3 : 1) + standby backup isolation.
	var hits1, hits2, hitsBackup atomic.Int64
	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits1.Add(1)
		_, _ = io.WriteString(w, "b1")
	}))
	defer b1.Close()
	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits2.Add(1)
		_, _ = io.WriteString(w, "b2")
	}))
	defer b2.Close()
	bBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsBackup.Add(1)
		_, _ = io.WriteString(w, "backup")
	}))
	defer bBackup.Close()

	swrrCfg := config.Config{
		Quiet:      true,
		LBStrategy: "round-robin",
		ProxyRules: []string{
			fmt.Sprintf("/api=%s;weight=3,%s;weight=1,%s;backup", b1.URL, b2.URL, bBackup.URL),
		},
	}
	if _, err := config.ValidateConfigStrict(swrrCfg); err != nil {
		t.Fatalf("ValidateConfigStrict SWRR: %v", err)
	}
	rtSWRR, err := NewServerRuntime(swrrCfg)
	if err != nil {
		t.Fatalf("NewServerRuntime SWRR: %v", err)
	}
	defer rtSWRR.Close()

	seq := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/api/ping", nil)
		rec := httptest.NewRecorder()
		rtSWRR.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("SWRR request %d status = %d", i, rec.Code)
		}
		seq = append(seq, rec.Body.String())
	}
	wantSeq := []string{"b1", "b1", "b2", "b1", "b1", "b1", "b2", "b1"}
	if hits1.Load() != 6 || hits2.Load() != 2 || hitsBackup.Load() != 0 {
		t.Fatalf("SWRR 8-request distribution = (b1=%d, b2=%d, backup=%d; seq=%v), want (6, 2, 0)",
			hits1.Load(), hits2.Load(), hitsBackup.Load(), seq)
	}
	for i := range wantSeq {
		if seq[i] != wantSeq[i] {
			t.Fatalf("SWRR sequence = %v, want exact NGINX SWRR interleaving %v", seq, wantSeq)
		}
	}

	// Shut down both primary backends -> traffic must fail over seamlessly to `;backup`.
	b1.Close()
	b2.Close()
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/api/failover", nil)
		rec := httptest.NewRecorder()
		rtSWRR.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "backup" {
			t.Fatalf("failover request %d = %d (%q), want 200 backup", i, rec.Code, rec.Body.String())
		}
	}
	if hitsBackup.Load() < 3 {
		t.Fatalf("expected >= 3 backup failover hits after primary outage, got %d", hitsBackup.Load())
	}

	// 2. Weight-normalized least-conn (load/weight comparison) + backup exclusion.
	block1 := make(chan struct{})
	entered1 := make(chan struct{}, 4)
	block2 := make(chan struct{})
	entered2 := make(chan struct{}, 4)

	lc1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/hold") {
			entered1 <- struct{}{}
			<-block1
		}
		_, _ = io.WriteString(w, "lc1")
	}))
	defer lc1.Close()
	lc2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/hold") {
			entered2 <- struct{}{}
			<-block2
		}
		_, _ = io.WriteString(w, "lc2")
	}))
	defer lc2.Close()
	lcBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "lc-backup")
	}))
	defer lcBackup.Close()

	rtLC, err := NewServerRuntime(config.Config{
		Quiet:      true,
		LBStrategy: "least-conn",
		ProxyRules: []string{
			fmt.Sprintf("/api=%s;weight=3,%s;weight=1,%s;backup", lc1.URL, lc2.URL, lcBackup.URL),
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime least-conn: %v", err)
	}
	defer rtLC.Close()

	// Stage 3 held requests sequentially so in-flight counts update deterministically before each pick:
	// - req 1: lc1 (0/3 == 0/1 -> higher weight=3 wins) -> lc1 inFlight=1, lc2 inFlight=0
	// - req 2: lc2 (0/1 < 1/3) -> lc1 inFlight=1, lc2 inFlight=1
	// - req 3: lc1 (1/3 < 1/1) -> lc1 inFlight=2, lc2 inFlight=1
	doneHold := make(chan struct{}, 3)
	startHeld := func() {
		go func() {
			defer func() { doneHold <- struct{}{} }()
			req := httptest.NewRequest(http.MethodGet, "http://example.com/api/hold", nil)
			rec := httptest.NewRecorder()
			rtLC.Handler.ServeHTTP(rec, req)
		}()
	}
	startHeld()
	<-entered1
	startHeld()
	<-entered2
	startHeld()
	<-entered1

	// Now lc1 has load 2/3 (0.67) and lc2 has load 1/1 (1.0): next fast probe must pick lc1 (2*1 < 1*3), NOT lc2 or lc-backup!
	probeReq := httptest.NewRequest(http.MethodGet, "http://example.com/api/fast", nil)
	probeRec := httptest.NewRecorder()
	rtLC.Handler.ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusOK || probeRec.Body.String() != "lc1" {
		t.Fatalf("weighted least-conn probe at (lc1=2/3, lc2=1/1) routed to %q (code %d), want lc1",
			probeRec.Body.String(), probeRec.Code)
	}

	close(block1)
	close(block2)
	for i := 0; i < 3; i++ {
		<-doneHold
	}

	// 3. Weighted ip-hash: sticky per client IP, backup excluded, ~3:1 hash ring share.
	var ipHits1, ipHits2, ipHitsBackup atomic.Int64
	ih1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ipHits1.Add(1)
		_, _ = io.WriteString(w, "ih1")
	}))
	defer ih1.Close()
	ih2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ipHits2.Add(1)
		_, _ = io.WriteString(w, "ih2")
	}))
	defer ih2.Close()
	ihBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ipHitsBackup.Add(1)
		_, _ = io.WriteString(w, "ih-backup")
	}))
	defer ihBackup.Close()

	rtIH, err := NewServerRuntime(config.Config{
		Quiet:      true,
		LBStrategy: "ip-hash",
		ProxyRules: []string{
			fmt.Sprintf("/api=%s;weight=3,%s;weight=1,%s;backup", ih1.URL, ih2.URL, ihBackup.URL),
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime ip-hash: %v", err)
	}
	defer rtIH.Close()

	for i := 1; i <= 80; i++ {
		clientAddr := fmt.Sprintf("198.51.100.%d:40000", i)
		req1 := httptest.NewRequest(http.MethodGet, "http://example.com/api/sticky", nil)
		req1.RemoteAddr = clientAddr
		rec1 := httptest.NewRecorder()
		rtIH.Handler.ServeHTTP(rec1, req1)

		req2 := httptest.NewRequest(http.MethodGet, "http://example.com/api/sticky", nil)
		req2.RemoteAddr = clientAddr
		rec2 := httptest.NewRecorder()
		rtIH.Handler.ServeHTTP(rec2, req2)
		if rec1.Body.String() != rec2.Body.String() {
			t.Fatalf("ip-hash sticky mismatch for %s: %q vs %q", clientAddr, rec1.Body.String(), rec2.Body.String())
		}
	}
	if ipHitsBackup.Load() != 0 {
		t.Fatalf("ip-hash sent %d requests to backup while primaries were healthy", ipHitsBackup.Load())
	}
	// Out of 160 total requests (80 IPs * 2), weight 3:1 should give ih1 a clear majority (>= 96/160 = 60%).
	if ipHits1.Load() < 96 {
		t.Fatalf("weighted ip-hash ih1 share too low: ih1=%d ih2=%d (expected ih1 >= 96 of 160)",
			ipHits1.Load(), ipHits2.Load())
	}
}

func TestTier4TLSCertificateExpiryMetricsAndValidation(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "www")
	writeTestFile(t, root, "index.html", "tls-ok")
	now := time.Now().UTC()

	// 1. Already-expired certificate -> InspectConfig returns hard error.
	expCert := filepath.Join(dir, "expired.crt")
	expKey := filepath.Join(dir, "expired.key")
	writeTimedTestCertPair(t, expCert, expKey, "expired.example.com", now.Add(-90*24*time.Hour), now.Add(-1*time.Hour))
	if _, err := config.InspectConfig(config.Config{
		RootDir: root,
		Quiet:   true,
		TLSCert: expCert,
		TLSKey:  expKey,
	}); err == nil || !strings.Contains(err.Error(), "expired at") {
		t.Fatalf("InspectConfig on expired cert = %v, want hard error containing 'expired at'", err)
	}

	// 2. Expiring-soon production certificate (90d lifetime, 5d remaining) -> warning in InspectConfig, error in ValidateConfigStrict.
	soonCert := filepath.Join(dir, "soon.crt")
	soonKey := filepath.Join(dir, "soon.key")
	writeTimedTestCertPair(t, soonCert, soonKey, "soon.example.com", now.Add(-85*24*time.Hour), now.Add(5*24*time.Hour))
	soonCfg := config.Config{
		RootDir: root,
		Quiet:   true,
		TLSCert: soonCert,
		TLSKey:  soonKey,
	}
	warnings, err := config.InspectConfig(soonCfg)
	if err != nil {
		t.Fatalf("InspectConfig on expiring-soon cert returned unexpected error: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "expires in") {
		t.Fatalf("expected <14d expiry warning from InspectConfig, got %v", warnings)
	}
	if _, err := config.ValidateConfigStrict(soonCfg); err == nil {
		t.Fatal("expected ValidateConfigStrict to fail on <14d certificate expiry warning")
	}

	// 3. Healthy 90-day certificate (60d remaining) -> passes ValidateConfigStrict & exposes Prometheus TLS expiry gauges.
	goodCert := filepath.Join(dir, "good.crt")
	goodKey := filepath.Join(dir, "good.key")
	targetNotAfter := now.Add(60 * 24 * time.Hour).Truncate(time.Second)
	writeTimedTestCertPair(t, goodCert, goodKey, "app.example.com", now.Add(-30*24*time.Hour), targetNotAfter)

	goodCfg := config.Config{
		Quiet:         true,
		EnableMetrics: true,
		Sites: map[string]config.Config{
			"app.example.com": {
				RootDir: root,
				Quiet:   true,
				TLSCert: goodCert,
				TLSKey:  goodKey,
			},
		},
	}
	if _, err := config.ValidateConfigStrict(goodCfg); err != nil {
		t.Fatalf("ValidateConfigStrict on healthy 60d cert failed: %v", err)
	}

	rr, _, err := NewReloadableRuntime(goodCfg, time.Hour)
	if err != nil {
		t.Fatalf("NewReloadableRuntime: %v", err)
	}
	defer rr.Close()

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/metrics", nil)
	req.Host = "app.example.com"
	req.RemoteAddr = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	rr.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	wantNotAfter := fmt.Sprintf(`zerven_tls_certificate_not_after_seconds{site="app.example.com"} %d`, targetNotAfter.Unix())
	if !strings.Contains(body, wantNotAfter) {
		t.Fatalf("/metrics missing %q in:\n%s", wantNotAfter, body)
	}
	const daysPrefix = `zerven_tls_certificate_days_remaining{site="app.example.com"} `
	idx := strings.Index(body, daysPrefix)
	if idx < 0 {
		t.Fatalf("/metrics missing %q in:\n%s", daysPrefix, body)
	}
	remLine := body[idx+len(daysPrefix):]
	if nl := strings.IndexByte(remLine, '\n'); nl >= 0 {
		remLine = remLine[:nl]
	}
	daysVal, err := strconv.ParseFloat(strings.TrimSpace(remLine), 64)
	if err != nil || daysVal < 59.5 || daysVal > 60.5 {
		t.Fatalf("unexpected zerven_tls_certificate_days_remaining value %q (parsed=%v, err=%v)", remLine, daysVal, err)
	}
}

func assertValidMintedHexID(t *testing.T, id string) {
	t.Helper()
	if len(id) != 32 {
		t.Fatalf("expected 32-char hex request ID, got %q (len=%d)", id, len(id))
	}
	if _, err := hex.DecodeString(id); err != nil || strings.ToLower(id) != id {
		t.Fatalf("expected lowercase hex request ID, got %q (err=%v)", id, err)
	}
}

func TestTier4RequestIDValidationMintingUpstreamForwardingAndJSONLog(t *testing.T) {
	var upstreamSeenID atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSeenID.Store(r.Header.Get("X-Request-Id"))
		_, _ = io.WriteString(w, "proxied-ok")
	}))
	defer upstream.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "hello")

	var logBuf bytes.Buffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&logBuf)
	defer func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	}()

	cfg := config.Config{
		Quiet:     false,
		LogFormat: "json",
		Sites: map[string]config.Config{
			"app.example.com": {
				RootDir:    root,
				LogFormat:  "json",
				ProxyRules: []string{"/api=" + upstream.URL},
			},
			"text.example.com": {
				RootDir:   root,
				LogFormat: "text",
			},
		},
	}
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	handler := rt.Handler

	// 1. Valid incoming X-Request-Id is preserved end-to-end across response, upstream, and JSON access log.
	logBuf.Reset()
	reqValid := httptest.NewRequest(http.MethodGet, "http://app.example.com/api/orders", nil)
	reqValid.Host = "app.example.com"
	reqValid.Header.Set("X-Request-Id", "req-trace_2027.01")
	recValid := httptest.NewRecorder()
	handler.ServeHTTP(recValid, reqValid)

	if recValid.Code != http.StatusOK {
		t.Fatalf("GET /api/orders = %d, want 200", recValid.Code)
	}
	if got := recValid.Header().Get("X-Request-Id"); got != "req-trace_2027.01" {
		t.Fatalf("response X-Request-Id = %q, want req-trace_2027.01", got)
	}
	if got, _ := upstreamSeenID.Load().(string); got != "req-trace_2027.01" {
		t.Fatalf("upstream X-Request-Id = %q, want req-trace_2027.01", got)
	}
	var entryValid httpx.AccessLogEntry
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entryValid); err != nil {
		t.Fatalf("unmarshal JSON access log (%q): %v", logBuf.String(), err)
	}
	if entryValid.RequestID != "req-trace_2027.01" {
		t.Fatalf("JSON access log request_id = %q, want req-trace_2027.01", entryValid.RequestID)
	}

	// 2. Missing, CRLF/log-injection, and >128-byte X-Request-Id headers are rejected and replaced with a fresh 32-hex ID.
	for _, badHeader := range []string{
		"",
		"bad space id",
		"forged\nline",
		strings.Repeat("a", 129),
	} {
		logBuf.Reset()
		upstreamSeenID.Store("")
		req := httptest.NewRequest(http.MethodGet, "http://app.example.com/api/orders", nil)
		req.Host = "app.example.com"
		if badHeader != "" {
			req.Header.Set("X-Request-Id", badHeader)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		respID := rec.Header().Get("X-Request-Id")
		assertValidMintedHexID(t, respID)
		if upID, _ := upstreamSeenID.Load().(string); upID != respID {
			t.Fatalf("badHeader len=%d: upstream X-Request-Id %q != response %q", len(badHeader), upID, respID)
		}
		var entry httpx.AccessLogEntry
		if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
			t.Fatalf("unmarshal JSON access log: %v", err)
		}
		if entry.RequestID != respID {
			t.Fatalf("JSON access log request_id %q != response %q", entry.RequestID, respID)
		}
	}

	// 3. Text access log emits req_id=<id>, and unmatched vhost 421 + HTTP->HTTPS 308 redirect also emit X-Request-Id.
	logBuf.Reset()
	reqText := httptest.NewRequest(http.MethodGet, "http://text.example.com/index.html", nil)
	reqText.Host = "text.example.com"
	reqText.Header.Set("X-Request-Id", "text-corr-99")
	recText := httptest.NewRecorder()
	handler.ServeHTTP(recText, reqText)
	if !strings.Contains(logBuf.String(), "req_id=text-corr-99") {
		t.Fatalf("text access log missing req_id=text-corr-99: %q", logBuf.String())
	}

	req421 := httptest.NewRequest(http.MethodGet, "http://unknown.example.com/", nil)
	req421.Host = "unknown.example.com"
	rec421 := httptest.NewRecorder()
	handler.ServeHTTP(rec421, req421)
	if rec421.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status = %d, want 421", rec421.Code)
	}
	assertValidMintedHexID(t, rec421.Header().Get("X-Request-Id"))

	redirCert := filepath.Join(t.TempDir(), "redir.crt")
	redirKey := filepath.Join(t.TempDir(), "redir.key")
	writeTestCertPair(t, redirCert, redirKey, "app.example.com", "tier4-test", []string{"app.example.com"})
	rrRedir, _, err := NewReloadableRuntime(config.Config{
		Quiet:            true,
		HTTPRedirectAddr: ":8080",
		Sites: map[string]config.Config{
			"app.example.com": {
				RootDir: root,
				Quiet:   true,
				TLSCert: redirCert,
				TLSKey:  redirKey,
			},
		},
	}, time.Hour)
	if err != nil {
		t.Fatalf("NewReloadableRuntime redirect test: %v", err)
	}
	defer rrRedir.Close()

	redirHandler := rrRedir.NewHTTPRedirectHandler(":443")
	reqRedir := httptest.NewRequest(http.MethodGet, "http://app.example.com/login", nil)
	reqRedir.Host = "app.example.com"
	recRedir := httptest.NewRecorder()
	redirHandler.ServeHTTP(recRedir, reqRedir)
	if recRedir.Code != http.StatusPermanentRedirect {
		t.Fatalf("redirect status = %d, want 308", recRedir.Code)
	}
	assertValidMintedHexID(t, recRedir.Header().Get("X-Request-Id"))
}

func TestTier4FromNginxStrictAllowDenyWeightsAndBackup(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "migrated-ok")

	nginxConf := fmt.Sprintf(`
http {
    upstream api_backends {
        least_conn;
        server 127.0.0.1:18081 weight=9;
        server 127.0.0.1:18082 weight=1;
        server 127.0.0.1:18089 backup;
    }

    server {
        listen 8080;
        server_name internal.example.com;
        root %s;

        allow 10.0.0.0/8;
        allow 192.168.1.10;
        deny all;

        location / {
            try_files $uri /index.html;
        }

        location /admin/ {
            allow 10.99.0.0/16;
            deny all;
            proxy_pass http://api_backends/;
        }
    }
}
`, root)

	res, err := nginx.ConvertNginxString(nginxConf, "")
	if err != nil {
		t.Fatalf("ConvertNginxString: %v", err)
	}
	if res.ManualReviewCount != 0 {
		t.Fatalf("expected 0 manual-review items for allow/deny + weight/backup, got %d:\n%s",
			res.ManualReviewCount, string(res.JSONBytes))
	}

	jsonPath := filepath.Join(t.TempDir(), "zerven.json")
	if err := os.WriteFile(jsonPath, res.JSONBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	if err := config.ApplyConfigFile(jsonPath, flag.NewFlagSet("test", flag.ContinueOnError), &cfg); err != nil {
		t.Fatalf("ApplyConfigFile: %v\nJSON:\n%s", err, string(res.JSONBytes))
	}
	if _, err := config.ValidateConfigStrict(cfg); err != nil {
		t.Fatalf("ValidateConfigStrict failed on converted Tier 4 config: %v\nJSON:\n%s", err, string(res.JSONBytes))
	}

	siteCfg, ok := cfg.Sites["internal.example.com"]
	if !ok {
		// Single-server block emits top-level config directly.
		siteCfg = cfg
	}
	wantACL := []string{
		"allow 10.0.0.0/8",
		"allow 192.168.1.10",
		"deny all",
		"/admin/=allow 10.99.0.0/16",
		"/admin/=deny all",
	}
	if len(siteCfg.IPACLSpecs) != len(wantACL) {
		t.Fatalf("converted ip-acl = %v, want %v", siteCfg.IPACLSpecs, wantACL)
	}
	for i := range wantACL {
		if siteCfg.IPACLSpecs[i] != wantACL[i] {
			t.Fatalf("converted ip-acl[%d] = %q, want %q", i, siteCfg.IPACLSpecs[i], wantACL[i])
		}
	}
	if len(siteCfg.ProxyRules) != 1 || !strings.Contains(siteCfg.ProxyRules[0], ";weight=9") || !strings.Contains(siteCfg.ProxyRules[0], ";backup") {
		t.Fatalf("converted proxy rules missing ;weight=9 or ;backup: %v", siteCfg.ProxyRules)
	}
}
