package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalCAPersistenceReadOnlyFallbackAndTrustCommands(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca-store")
	t.Setenv("ZERVEN_CA_DIR", caDir)

	// 1. First boot generates and persists local Root CA with strict 0600 private key permissions.
	_, info1, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatalf("first GenerateEphemeralTLSConfig: %v", err)
	}
	if !info1.CAPersisted || info1.CACertPath == "" {
		t.Fatalf("expected persisted CA, got %+v", info1)
	}
	keyInfo, err := os.Stat(filepath.Join(caDir, "ca-key.pem"))
	if err != nil {
		t.Fatalf("stat ca-key.pem: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("ca-key.pem permissions = %o, want 0600", perm)
	}

	// 2. Second boot reuses the exact same persisted Root CA while minting a fresh RAM leaf fingerprint.
	ca1, err := loadOrCreateLocalCA(true)
	if err != nil {
		t.Fatalf("loadOrCreateLocalCA(1): %v", err)
	}
	_, info2, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatalf("second GenerateEphemeralTLSConfig: %v", err)
	}
	ca2, err := loadOrCreateLocalCA(true)
	if err != nil {
		t.Fatalf("loadOrCreateLocalCA(2): %v", err)
	}
	if ca1.Cert.SerialNumber.Cmp(ca2.Cert.SerialNumber) != 0 {
		t.Fatalf("Root CA serial changed across restarts: %s vs %s", ca1.Cert.SerialNumber, ca2.Cert.SerialNumber)
	}
	if info1.FingerprintSHA256 == info2.FingerprintSHA256 {
		t.Fatal("expected fresh ephemeral RAM leaf certificate on second boot")
	}

	// 3. Simulated macOS & Windows trust / untrust commands invoke expected OS tools without touching real Keychain.
	var calls []string
	fakeRun := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte("ok"), nil
	}

	resDarwin, err := runTrustLocalCAWith("darwin", false, fakeRun)
	if err != nil || len(resDarwin.StoreNotes) == 0 {
		t.Fatalf("runTrustLocalCAWith(darwin): res=%+v err=%v", resDarwin, err)
	}
	if len(calls) == 0 || !strings.Contains(calls[0], "security add-trusted-cert -r trustRoot -k") {
		t.Fatalf("unexpected darwin trust command: %v", calls)
	}

	calls = nil
	resWin, err := runTrustLocalCAWith("windows", false, fakeRun)
	if err != nil || len(resWin.StoreNotes) == 0 {
		t.Fatalf("runTrustLocalCAWith(windows): res=%+v err=%v", resWin, err)
	}
	if len(calls) == 0 || !strings.Contains(calls[0], "certutil -user -addstore -f Root") {
		t.Fatalf("unexpected windows trust command: %v", calls)
	}

	if _, err := runUntrustLocalCAWith("darwin", false, fakeRun); err != nil {
		t.Fatalf("runUntrustLocalCAWith(darwin): %v", err)
	}
	if _, err := os.Stat(filepath.Join(caDir, "ca-key.pem")); !os.IsNotExist(err) {
		t.Fatal("expected ca-key.pem to be deleted after untrust")
	}

	// 4. Read-only container fallback: blocking ZERVEN_CA_DIR with a regular file falls back cleanly to 100% RAM CA.
	blockerFile := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockerFile, []byte("ro"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZERVEN_CA_DIR", filepath.Join(blockerFile, "nested"))
	_, roInfo, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatalf("read-only fallback GenerateEphemeralTLSConfig failed: %v", err)
	}
	if roInfo.CAPersisted {
		t.Fatal("expected CAPersisted=false on non-writable CA directory")
	}
}
