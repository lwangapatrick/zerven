//go:build !windows

package cli

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHelperSocketActivatedChild(t *testing.T) {
	if os.Getenv("ZERVEN_SOCKET_ACTIVATION_HELPER") != "1" {
		return
	}
	// Simulate systemd setting LISTEN_PID to the spawned child's PID right before execve().
	_ = os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))

	rawArgs := strings.Split(os.Getenv("ZERVEN_HELPER_ARGS"), "\x1f")
	code := Run(rawArgs)
	os.Exit(code)
}

func TestSystemdSocketActivationDualListenerZeroListenEndToEnd(t *testing.T) {
	siteRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteRoot, "index.html"), []byte("<!doctype html><html><body>SOCKET_ACTIVATED_HTTPS</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	acmeRoot := t.TempDir()
	token := "SystemdSocketACMEToken_42"
	challDir := filepath.Join(acmeRoot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(challDir, token), []byte("ACME_SOCKET_OK"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-bind both TCP sockets in the parent process (simulating PID 1 systemd .socket).
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpsLn.Close() }()

	httpRedirLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpRedirLn.Close() }()

	httpsAddr := httpsLn.Addr().String()
	httpRedirAddr := httpRedirLn.Addr().String()

	httpsFile, err := httpsLn.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpsFile.Close() }()

	httpRedirFile, err := httpRedirLn.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpRedirFile.Close() }()

	// Close parent net.Listeners after extracting *os.File dupes so only the child serves on them.
	_ = httpsLn.Close()
	_ = httpRedirLn.Close()

	childArgs := []string{
		siteRoot,
		"-spa",
		"-https",
		"-quiet",
		"-addr", httpsAddr,
		"-http-redirect-addr", httpRedirAddr,
		"-acme-webroot", acmeRoot,
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSocketActivatedChild$")
	// ExtraFiles[0] -> fd 3, ExtraFiles[1] -> fd 4 (exact SD_LISTEN_FDS_START = 3 ABI!).
	cmd.ExtraFiles = []*os.File{httpsFile, httpRedirFile}
	cmd.Env = append(os.Environ(),
		"ZERVEN_SOCKET_ACTIVATION_HELPER=1",
		"ZERVEN_HELPER_ARGS="+strings.Join(childArgs, "\x1f"),
		"LISTEN_FDS=2",
		"LISTEN_FDNAMES=https:http-redirect",
		"HOME="+t.TempDir(),
	)
	outBuf := &strings.Builder{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start socket-activated child: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()

	// Release parent's duplicate *os.File handles now that child inherited fd 3 & fd 4.
	_ = httpsFile.Close()
	_ = httpRedirFile.Close()

	httpsClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	noRedirClient := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Wait until child begins accepting requests on the pre-bound HTTPS socket.
	var httpsBody string
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		resp, reqErr := httpsClient.Get("https://" + httpsAddr + "/")
		if reqErr == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				httpsBody = string(b)
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !strings.Contains(httpsBody, "SOCKET_ACTIVATED_HTTPS") {
		t.Fatalf("socket-activated HTTPS listener did not serve expected content (body=%q, logs=%s)", httpsBody, outBuf.String())
	}

	// Verify ACME HTTP-01 challenge on inherited fd 4.
	acmeReq, _ := http.NewRequest(http.MethodGet, "http://"+httpRedirAddr+"/.well-known/acme-challenge/"+token, nil)
	acmeReq.Host = "localhost"
	acmeResp, err := noRedirClient.Do(acmeReq)
	if err != nil {
		t.Fatalf("socket-activated ACME HTTP-01 request failed: %v", err)
	}
	acmeBytes, _ := io.ReadAll(acmeResp.Body)
	_ = acmeResp.Body.Close()
	if acmeResp.StatusCode != http.StatusOK || string(acmeBytes) != "ACME_SOCKET_OK" {
		t.Fatalf("socket-activated ACME response: status=%d body=%q", acmeResp.StatusCode, string(acmeBytes))
	}

	// Verify 308 HTTP->HTTPS redirect on inherited fd 4 points to https://localhost:<httpsPort>/pricing?x=1.
	_, httpsPort, _ := net.SplitHostPort(httpsAddr)
	redirReq, _ := http.NewRequest(http.MethodGet, "http://"+httpRedirAddr+"/pricing?x=1", nil)
	redirReq.Host = "localhost"
	redirResp, err := noRedirClient.Do(redirReq)
	if err != nil {
		t.Fatalf("socket-activated HTTP redirect request failed: %v", err)
	}
	_ = redirResp.Body.Close()
	wantLoc := fmt.Sprintf("https://localhost:%s/pricing?x=1", httpsPort)
	if redirResp.StatusCode != http.StatusPermanentRedirect || redirResp.Header.Get("Location") != wantLoc {
		t.Fatalf("socket-activated 308 redirect: status=%d Location=%q, want %q",
			redirResp.StatusCode, redirResp.Header.Get("Location"), wantLoc)
	}

	// Send SIGTERM and verify graceful exit 0.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("socket-activated child did not exit 0 on SIGTERM: %v\nlogs:\n%s", err, outBuf.String())
	}
}

func TestConsumeSystemdListenersPIDMismatchAndServiceSocketCLI(t *testing.T) {
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+99999))
	t.Setenv("LISTEN_FDS", "2")
	t.Setenv("LISTEN_FDNAMES", "https:http-redirect")

	pool, err := ConsumeSystemdListeners()
	if err != nil || pool != nil {
		t.Fatalf("expected mismatched LISTEN_PID to return (nil, nil), got (%v, %v)", pool, err)
	}
	if os.Getenv("LISTEN_PID") != "" || os.Getenv("LISTEN_FDS") != "" || os.Getenv("LISTEN_FDNAMES") != "" {
		t.Fatalf("ConsumeSystemdListeners must unset LISTEN_PID/LISTEN_FDS/LISTEN_FDNAMES")
	}

	// Test `zerven service -socket -out <dir>/zerven.service` writes both .socket and .service files.
	outDir := t.TempDir()
	svcOut := filepath.Join(outDir, "zerven.service")
	sockOut := filepath.Join(outDir, "zerven.socket")
	code := Run([]string{"service", "-socket", "-addr", ":443", "-https", "-http-redirect-addr", ":80", "-out", svcOut})
	if code != 0 {
		t.Fatalf("zerven service -socket exit code = %d, want 0", code)
	}
	sockBytes, err := os.ReadFile(sockOut)
	if err != nil {
		t.Fatalf("expected %s to be written: %v", sockOut, err)
	}
	svcBytes, err := os.ReadFile(svcOut)
	if err != nil {
		t.Fatalf("expected %s to be written: %v", svcOut, err)
	}
	if !strings.Contains(string(sockBytes), "ListenStream=443") || !strings.Contains(string(sockBytes), "ListenStream=80") {
		t.Fatalf("unexpected zerven.socket:\n%s", string(sockBytes))
	}
	if !strings.Contains(string(svcBytes), "Requires=zerven.socket") || strings.Contains(string(svcBytes), "CAP_NET_BIND_SERVICE") {
		t.Fatalf("unexpected zerven.service:\n%s", string(svcBytes))
	}
}
