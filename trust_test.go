package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLocalCAPersistenceReadOnlyFallbackAndTrustCommands(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca-store")
	t.Setenv("ZERVEN_CA_DIR", caDir)

	// 1. First boot generates and persists local Root CA with strict 0600 private key permissions and <= 825-day lifetime.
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
	if caLifetime := ca1.Cert.NotAfter.Sub(ca1.Cert.NotBefore); caLifetime > 826*24*time.Hour {
		t.Fatalf("local Root CA lifetime = %v, want <= 825 days", caLifetime)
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

func TestLinuxUntrustRebuildsSystemTrustBundleAcrossDistros(t *testing.T) {
	const (
		debianAnchor = "/usr/local/share/ca-certificates/zerven-local-ca.crt"
		rhelAnchor   = "/etc/pki/ca-trust/source/anchors/zerven-local-ca.pem"
	)

	cases := []struct {
		name        string
		anchor      string
		isRoot      bool
		wantCmds    []string
		wantRemoved []string
	}{
		{
			name:        "debian_root",
			anchor:      debianAnchor,
			isRoot:      true,
			wantCmds:    []string{"update-ca-certificates"},
			wantRemoved: []string{debianAnchor},
		},
		{
			name:     "debian_non_root_sudo",
			anchor:   debianAnchor,
			isRoot:   false,
			wantCmds: []string{"sudo rm -f " + debianAnchor, "sudo update-ca-certificates"},
		},
		{
			name:        "rhel_fedora_root",
			anchor:      rhelAnchor,
			isRoot:      true,
			wantCmds:    []string{"update-ca-trust"},
			wantRemoved: []string{rhelAnchor},
		},
		{
			name:     "rhel_fedora_non_root_sudo",
			anchor:   rhelAnchor,
			isRoot:   false,
			wantCmds: []string{"sudo rm -f " + rhelAnchor, "sudo update-ca-trust"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caDir := filepath.Join(t.TempDir(), "ca")
			t.Setenv("ZERVEN_CA_DIR", caDir)
			t.Setenv("HOME", t.TempDir())
			if _, _, err := GenerateEphemeralTLSConfig(); err != nil {
				t.Fatal(err)
			}

			var cmds []string
			var removed []string
			fakeRun := func(name string, args ...string) ([]byte, error) {
				if len(args) == 0 {
					cmds = append(cmds, name)
				} else {
					cmds = append(cmds, name+" "+strings.Join(args, " "))
				}
				return []byte("ok"), nil
			}
			fakeExists := func(p string) bool { return p == tc.anchor }
			fakeRemove := func(p string) error {
				removed = append(removed, p)
				return nil
			}

			if _, err := runUntrustLocalCAWithFS("linux", tc.isRoot, fakeRun, fakeExists, fakeRemove); err != nil {
				t.Fatalf("runUntrustLocalCAWithFS: %v", err)
			}
			if !slices.Equal(cmds, tc.wantCmds) {
				t.Fatalf("commands = %v, want %v", cmds, tc.wantCmds)
			}
			if !slices.Equal(removed, tc.wantRemoved) {
				t.Fatalf("root removed = %v, want %v", removed, tc.wantRemoved)
			}
		})
	}

	// Updater failure MUST return an error instead of claiming the CA was removed.
	caDir := filepath.Join(t.TempDir(), "ca-err")
	t.Setenv("ZERVEN_CA_DIR", caDir)
	t.Setenv("HOME", t.TempDir())
	if _, _, err := GenerateEphemeralTLSConfig(); err != nil {
		t.Fatal(err)
	}
	failUpdater := func(name string, args ...string) ([]byte, error) {
		if name == "update-ca-trust" || slices.Contains(args, "update-ca-trust") {
			return []byte("bundle rebuild failed"), errors.New("exit status 1")
		}
		return []byte("ok"), nil
	}
	if _, err := runUntrustLocalCAWithFS("linux", false, failUpdater, func(p string) bool { return p == rhelAnchor }, os.Remove); err == nil {
		t.Fatal("expected Linux untrust to return error when sudo update-ca-trust fails")
	}
}

func TestLocalCARefusesGroupOrWorldReadableKeyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX group/world permission bits do not apply on Windows")
	}
	caDir := filepath.Join(t.TempDir(), "ca-perms")
	t.Setenv("ZERVEN_CA_DIR", caDir)

	if _, _, err := GenerateEphemeralTLSConfig(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(caDir, "ca-key.pem")
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}

	// Both `GenerateEphemeralTLSConfig` (`-https`) and `loadOrCreateLocalCA(true)` (`zerven trust`)
	// must refuse to load or silently overwrite a world-readable CA private key.
	if _, _, err := GenerateEphemeralTLSConfig(); !errors.Is(err, errUnsafeCAKeyPermissions) {
		t.Fatalf("GenerateEphemeralTLSConfig with 0644 key: got %v, want errUnsafeCAKeyPermissions", err)
	}
	if _, err := loadOrCreateLocalCA(true); !errors.Is(err, errUnsafeCAKeyPermissions) {
		t.Fatalf("loadOrCreateLocalCA(true) with 0644 key: got %v, want errUnsafeCAKeyPermissions", err)
	}

	// `zerven untrust` must still be able to clean up an exposed 0644 CA key!
	noopRun := func(string, ...string) ([]byte, error) { return nil, nil }
	if _, err := runUntrustLocalCAWith("darwin", false, noopRun); err != nil {
		t.Fatalf("untrust failed on 0644 key: %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatal("expected 0644 ca-key.pem to be deleted by untrust")
	}
}
