package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// TrustResult reports what `zerven trust` or `zerven untrust` installed or removed.
type TrustResult struct {
	CACertPath string
	CommonName string
	StoreNotes []string
}

type commandRunner func(name string, args ...string) ([]byte, error)

func defaultCommandRunner(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	return cmd.CombinedOutput()
}

// RunTrustLocalCA creates (or loads) the machine's unique local Root CA under
// `~/.zerven/ca-cert.pem` and installs it into the OS/browser trust store so
// `zerven -https` opens in Chrome, Safari, Edge, and `curl` with zero warnings.
func RunTrustLocalCA() (TrustResult, error) {
	return runTrustLocalCAWith(runtime.GOOS, os.Geteuid() == 0, defaultCommandRunner)
}

func runTrustLocalCAWith(goos string, isRoot bool, run commandRunner) (TrustResult, error) {
	ca, err := loadOrCreateLocalCA(true)
	if err != nil {
		return TrustResult{}, err
	}
	res := TrustResult{
		CACertPath: ca.CertPath,
		CommonName: ca.CommonName,
	}

	switch goos {
	case "darwin":
		var args []string
		if isRoot {
			args = []string{"add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", ca.CertPath}
		} else {
			home, hErr := os.UserHomeDir()
			if hErr != nil {
				return res, fmt.Errorf("resolve home directory for login keychain: %w", hErr)
			}
			loginKC := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
			if _, stErr := os.Stat(loginKC); stErr != nil {
				loginKC = filepath.Join(home, "Library", "Keychains", "login.keychain")
			}
			args = []string{"add-trusted-cert", "-r", "trustRoot", "-k", loginKC, ca.CertPath}
		}
		if out, cErr := run("security", args...); cErr != nil {
			return res, fmt.Errorf("macOS Keychain trust failed (%v): %s", cErr, strings.TrimSpace(string(out)))
		}
		res.StoreNotes = append(res.StoreNotes, "macOS Keychain (Chrome, Safari, Edge, Brave & curl)")

	case "windows":
		out, cErr := run("certutil", "-user", "-addstore", "-f", "Root", ca.CertPath)
		if cErr != nil {
			return res, fmt.Errorf("windows root store trust failed (%v): %s", cErr, strings.TrimSpace(string(out)))
		}
		res.StoreNotes = append(res.StoreNotes, "Windows Current-User Root Store (Chrome, Edge & PowerShell)")

	case "linux":
		installedAny := false
		// 1. Chromium / Chrome / Brave NSS store (~/.pki/nssdb) if `certutil` is present
		if home, hErr := os.UserHomeDir(); hErr == nil {
			nssDir := filepath.Join(home, ".pki", "nssdb")
			if _, stErr := os.Stat(nssDir); stErr == nil {
				if _, nErr := run("certutil", "-d", "sql:"+nssDir, "-A", "-t", "C,,", "-n", ca.CommonName, "-i", ca.CertPath); nErr == nil {
					res.StoreNotes = append(res.StoreNotes, "Linux NSS DB (~/.pki/nssdb for Chrome/Chromium/Brave)")
					installedAny = true
				}
			}
		}
		// 2. System CA bundle (Debian/Ubuntu or Fedora/RHEL/Arch)
		if _, stErr := os.Stat("/usr/local/share/ca-certificates"); stErr == nil {
			dst := "/usr/local/share/ca-certificates/zerven-local-ca.crt"
			if copySystemCA(isRoot, run, ca.CertPath, dst, "update-ca-certificates") == nil {
				res.StoreNotes = append(res.StoreNotes, "Linux system CA store (/usr/local/share/ca-certificates)")
				installedAny = true
			}
		} else if _, stErr := os.Stat("/etc/pki/ca-trust/source/anchors"); stErr == nil {
			dst := "/etc/pki/ca-trust/source/anchors/zerven-local-ca.pem"
			if copySystemCA(isRoot, run, ca.CertPath, dst, "update-ca-trust") == nil {
				res.StoreNotes = append(res.StoreNotes, "Linux system CA store (/etc/pki/ca-trust/source/anchors)")
				installedAny = true
			}
		}
		if !installedAny {
			return res, fmt.Errorf("could not install CA automatically on Linux (install libnss3-tools or re-run with sudo); CA saved at %s", ca.CertPath)
		}

	default:
		return res, fmt.Errorf("automatic trust store installation is not supported on %s; import %s manually", goos, ca.CertPath)
	}

	return res, nil
}

func copySystemCA(isRoot bool, run commandRunner, src, dst, updater string) error {
	if isRoot {
		if _, err := run("cp", src, dst); err != nil {
			return err
		}
		_, err := run(updater)
		return err
	}
	if _, err := run("sudo", "cp", src, dst); err != nil {
		return err
	}
	_, err := run("sudo", updater)
	return err
}

// RunUntrustLocalCA removes the local `zerven` Root CA from the OS trust store
// and deletes `~/.zerven/ca-cert.pem` and `~/.zerven/ca-key.pem`.
func RunUntrustLocalCA() (TrustResult, error) {
	return runUntrustLocalCAWith(runtime.GOOS, os.Geteuid() == 0, defaultCommandRunner)
}

func runUntrustLocalCAWith(goos string, isRoot bool, run commandRunner) (TrustResult, error) {
	dir, err := resolveCADir()
	if err != nil {
		return TrustResult{}, err
	}
	certPath := filepath.Join(dir, "ca-cert.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")
	cn := localCACommonName()
	if existing, lErr := loadCAFromDisk(certPath, keyPath); lErr == nil {
		cn = existing.CommonName
	}

	res := TrustResult{
		CACertPath: certPath,
		CommonName: cn,
	}

	switch goos {
	case "darwin":
		if _, stErr := os.Stat(certPath); stErr == nil {
			if isRoot {
				_, _ = run("security", "remove-trusted-cert", "-d", certPath)
			} else {
				_, _ = run("security", "remove-trusted-cert", certPath)
			}
		}
		_, _ = run("security", "delete-certificate", "-c", cn)
		res.StoreNotes = append(res.StoreNotes, "removed from macOS Keychain")

	case "windows":
		_, _ = run("certutil", "-user", "-delstore", "Root", cn)
		res.StoreNotes = append(res.StoreNotes, "removed from Windows Current-User Root Store")

	case "linux":
		if home, hErr := os.UserHomeDir(); hErr == nil {
			nssDir := filepath.Join(home, ".pki", "nssdb")
			_, _ = run("certutil", "-d", "sql:"+nssDir, "-D", "-n", cn)
		}
		for _, p := range []string{"/usr/local/share/ca-certificates/zerven-local-ca.crt", "/etc/pki/ca-trust/source/anchors/zerven-local-ca.pem"} {
			if _, stErr := os.Stat(p); stErr == nil {
				if isRoot {
					_ = os.Remove(p)
				} else {
					_, _ = run("sudo", "rm", "-f", p)
				}
			}
		}
		res.StoreNotes = append(res.StoreNotes, "removed from Linux trust store")
	}

	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	return res, nil
}
