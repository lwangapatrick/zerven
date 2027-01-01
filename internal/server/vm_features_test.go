package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/scaffold"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeTestCertPair(t *testing.T, certPath, keyPath, cn, orgUnit string, dnsNames []string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         cn,
			OrganizationalUnit: []string{orgUnit},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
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

func TestHotTLSReloaderAndMultiDomainSNI(t *testing.T) {
	dir := t.TempDir()
	appCert := filepath.Join(dir, "app.crt")
	appKey := filepath.Join(dir, "app.key")
	wildCert := filepath.Join(dir, "wild.crt")
	wildKey := filepath.Join(dir, "wild.key")

	writeTestCertPair(t, appCert, appKey, "app.example.com", "certbot-gen-1", []string{"app.example.com"})
	writeTestCertPair(t, wildCert, wildKey, "*.example.com", "wildcard-gen-1", []string{"*.example.com"})

	appRoot := filepath.Join(dir, "app")
	writeTestFile(t, appRoot, "index.html", "app-home")

	cfg := config.Config{
		Quiet: true,
		Sites: map[string]config.Config{
			"app.example.com": {
				RootDir: appRoot,
				Quiet:   true,
				TLSCert: appCert,
				TLSKey:  appKey,
			},
			"*.example.com": {
				RootDir: appRoot,
				Quiet:   true,
				TLSCert: wildCert,
				TLSKey:  wildKey,
			},
		},
	}

	rr, _, err := NewReloadableRuntime(cfg, time.Millisecond)
	if err != nil {
		t.Fatalf("NewReloadableRuntime: %v", err)
	}
	defer rr.Close()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: rr.GetCertificate,
	})
	srv := &http.Server{Handler: rr}
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close() }()

	probeOU := func(sni string) string {
		t.Helper()
		conn, dErr := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
		if dErr != nil {
			t.Fatalf("tls.Dial(%s): %v", sni, dErr)
		}
		defer func() { _ = conn.Close() }()
		state := conn.ConnectionState()
		if len(state.PeerCertificates) == 0 || len(state.PeerCertificates[0].Subject.OrganizationalUnit) == 0 {
			t.Fatalf("missing peer certificate OU for %s", sni)
		}
		return state.PeerCertificates[0].Subject.OrganizationalUnit[0]
	}

	// 1. Exact SNI vs wildcard SNI routing
	if got := probeOU("app.example.com"); got != "certbot-gen-1" {
		t.Fatalf("SNI app.example.com OU = %q, want certbot-gen-1", got)
	}
	if got := probeOU("docs.example.com"); got != "wildcard-gen-1" {
		t.Fatalf("SNI docs.example.com OU = %q, want wildcard-gen-1", got)
	}

	// 2. Overwrite PEM on disk (Certbot renewal) -> next TLS handshake picks up certbot-gen-2 with zero restart!
	writeTestCertPair(t, appCert, appKey, "app.example.com", "certbot-gen-2", []string{"app.example.com"})
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(appCert, future, future)
	_ = os.Chtimes(appKey, future, future)
	time.Sleep(5 * time.Millisecond)

	if got := probeOU("app.example.com"); got != "certbot-gen-2" {
		t.Fatalf("hot-reloaded SNI app.example.com OU = %q, want certbot-gen-2", got)
	}

	// 3. Partial/corrupt write during renewal keeps serving last known-good certbot-gen-2!
	if err := os.WriteFile(appCert, []byte("half-written-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	future2 := future.Add(2 * time.Second)
	_ = os.Chtimes(appCert, future2, future2)
	time.Sleep(5 * time.Millisecond)

	if got := probeOU("app.example.com"); got != "certbot-gen-2" {
		t.Fatalf("after corrupt PEM write, OU = %q, want fallback to certbot-gen-2", got)
	}
}

func TestVHostMultiDomainRoutingAndProxyOnlySite(t *testing.T) {
	dir := t.TempDir()
	appDir := filepath.Join(dir, "app")
	docsDir := filepath.Join(dir, "docs")
	writeTestFile(t, appDir, "index.html", "<h1>App SPA</h1>")
	writeTestFile(t, docsDir, "index.html", "<h1>Wildcard Docs</h1>")

	apiUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "api-ok:"+r.URL.Path)
	}))
	defer apiUpstream.Close()

	cfgPath := filepath.Join(dir, "zerven.json")
	jsonBody := `{
		"quiet": true,
		"sites": {
			"app.example.com": {
				"root": "` + filepath.ToSlash(appDir) + `",
				"spa": true
			},
			"*.example.com": {
				"root": "` + filepath.ToSlash(docsDir) + `"
			},
			"api.other.io": {
				"proxy": ["strip:/v1/=` + apiUpstream.URL + `"]
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(jsonBody), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfg config.Config
	if err := config.ApplyConfigFile(cfgPath, flag.NewFlagSet("vhost", flag.ContinueOnError), &cfg); err != nil {
		t.Fatalf("config.ApplyConfigFile: %v", err)
	}

	rt, err := NewServerRuntime(cfg)
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	doHostReq := func(host, target string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Exact host + port + trailing FQDN dot + SPA route fallback
	if code, body := doHostReq("APP.EXAMPLE.COM.:8443", "/dashboard"); code != http.StatusOK || !strings.Contains(body, "App SPA") {
		t.Fatalf("exact vhost got %d %q", code, body)
	}

	// Single-label wildcard match
	if code, body := doHostReq("blog.example.com", "/"); code != http.StatusOK || !strings.Contains(body, "Wildcard Docs") {
		t.Fatalf("wildcard vhost got %d %q", code, body)
	}

	// Multi-label subdomain must NOT match single-label *.example.com
	if code, _ := doHostReq("deep.sub.example.com", "/"); code != http.StatusMisdirectedRequest {
		t.Fatalf("multi-label subdomain got %d, want 421", code)
	}

	// Proxy-only site (zero static root directory on disk!)
	if code, body := doHostReq("api.other.io", "/v1/users"); code != http.StatusOK || body != "api-ok:/users" {
		t.Fatalf("proxy-only vhost got %d %q", code, body)
	}

	// Loopback /healthz still returns 200 OK even when no top-level default site exists
	if code, body := doHostReq("127.0.0.1:8080", "/healthz"); code != http.StatusOK || strings.TrimSpace(body) != "ok" {
		t.Fatalf("loopback /healthz got %d %q", code, body)
	}
}

func TestValidateConfigAndZeroDowntimeAtomicReload(t *testing.T) {
	dir := t.TempDir()
	v1Dir := filepath.Join(dir, "v1")
	v2Dir := filepath.Join(dir, "v2")
	writeTestFile(t, v1Dir, "index.html", "release-v1")
	writeTestFile(t, v2Dir, "index.html", "release-v2")

	validV1 := config.Config{RootDir: v1Dir, SPAMode: true, Quiet: true}
	validV2 := config.Config{RootDir: v2Dir, SPAMode: true, Quiet: true}
	invalidBadRegex := config.Config{RootDir: v1Dir, Quiet: true, RewriteSpecs: []string{"^([unclosed=/out"}}
	invalidMissingTLSKey := config.Config{RootDir: v1Dir, Quiet: true, TLSCert: "/tmp/cert-only.pem"}

	if err := config.ValidateConfig(validV1); err != nil {
		t.Fatalf("config.ValidateConfig(validV1) failed: %v", err)
	}
	if err := config.ValidateConfig(invalidBadRegex); err == nil {
		t.Fatal("config.ValidateConfig expected error on invalid RE2 regex")
	}
	if err := config.ValidateConfig(invalidMissingTLSKey); err == nil {
		t.Fatal("config.ValidateConfig expected error on missing paired TLS key")
	}

	rr, _, err := NewReloadableRuntime(validV1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()

	// Hammer rr.ServeHTTP concurrently under -race while triggering both a rejected reload and a valid SIGHUP-equivalent swap.
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan string, 16)

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					rec := httptest.NewRecorder()
					rr.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
					body := rec.Body.String()
					if rec.Code != http.StatusOK || (body != "release-v1" && body != "release-v2") {
						select {
						case errCh <- body:
						default:
						}
						return
					}
				}
			}
		}()
	}

	if err := rr.Reload(invalidBadRegex); err == nil {
		t.Fatal("expected Reload(invalidBadRegex) to fail cleanly")
	}
	if err := rr.Reload(validV2); err != nil {
		t.Fatalf("Reload(validV2) failed: %v", err)
	}

	close(stopCh)
	wg.Wait()
	select {
	case bad := <-errCh:
		t.Fatalf("concurrent request failed during live reload: %q", bad)
	default:
	}

	recFinal := httptest.NewRecorder()
	rr.ServeHTTP(recFinal, httptest.NewRequest(http.MethodGet, "/", nil))
	if recFinal.Body.String() != "release-v2" {
		t.Fatalf("post-reload body = %q, want release-v2", recFinal.Body.String())
	}
}

func TestGenerateSystemdUnit(t *testing.T) {
	unit := scaffold.GenerateSystemdUnit(scaffold.ServiceOptions{
		BinaryPath: "/usr/local/bin/zerven",
		ConfigPath: "/etc/zerven/zerven.json",
		ListenAddr: ":443",
	})
	for _, needle := range []string{
		"DynamicUser=yes",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"ProtectSystem=strict",
		"ExecStartPre=/usr/local/bin/zerven -validate -config /etc/zerven/zerven.json",
		"ExecStart=/usr/local/bin/zerven -config /etc/zerven/zerven.json -addr :443",
		"ExecReload=/bin/kill -HUP $MAINPID",
	} {
		if !strings.Contains(unit, needle) {
			t.Fatalf("systemd unit missing %q:\n%s", needle, unit)
		}
	}
}
