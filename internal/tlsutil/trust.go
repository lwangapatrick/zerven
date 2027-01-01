package tlsutil

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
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

type linuxCAAnchor struct {
	path    string
	updater string
}

var linuxSystemCAAnchors = []linuxCAAnchor{
	{path: "/usr/local/share/ca-certificates/zerven-local-ca.crt", updater: "update-ca-certificates"},
	{path: "/etc/pki/ca-trust/source/anchors/zerven-local-ca.pem", updater: "update-ca-trust"},
}

// RunTrustLocalCA creates (or loads) the machine's unique local Root CA under
// `~/.zerven/ca-cert.pem` and installs it into the OS/browser trust store.
// Note: Firefox maintains its own NSS trust database separate from the OS store
// unless `security.enterprise_roots.enabled` is active.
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
		for _, anchor := range linuxSystemCAAnchors {
			dir := filepath.Dir(anchor.path)
			if _, stErr := os.Stat(dir); stErr == nil {
				if copySystemCA(isRoot, run, ca.CertPath, anchor.path, anchor.updater) == nil {
					res.StoreNotes = append(res.StoreNotes, fmt.Sprintf("Linux system CA store (%s)", dir))
					installedAny = true
				}
				break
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

func untrustLinuxSystemAnchors(isRoot bool, run commandRunner, fileExists func(string) bool, removeFile func(string) error) []string {
	var errs []string
	for _, anchor := range linuxSystemCAAnchors {
		if !fileExists(anchor.path) {
			continue
		}
		if isRoot {
			if rmErr := removeFile(anchor.path); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("remove %s: %v", anchor.path, rmErr))
				continue
			}
			if out, uErr := run(anchor.updater); uErr != nil {
				errs = append(errs, fmt.Sprintf("%s failed (%v): %s", anchor.updater, uErr, strings.TrimSpace(string(out))))
			}
		} else {
			if out, sErr := run("sudo", "rm", "-f", anchor.path); sErr != nil {
				errs = append(errs, fmt.Sprintf("sudo rm %s failed (%v): %s", anchor.path, sErr, strings.TrimSpace(string(out))))
				continue
			}
			if out, uErr := run("sudo", anchor.updater); uErr != nil {
				errs = append(errs, fmt.Sprintf("sudo %s failed (%v): %s", anchor.updater, uErr, strings.TrimSpace(string(out))))
			}
		}
	}
	return errs
}

func readCertCommonName(certPath string) (string, bool) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return "", false
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.Subject.CommonName == "" {
		return "", false
	}
	return cert.Subject.CommonName, true
}

// RunUntrustLocalCA removes the local `zerven` Root CA from the OS trust store
// and deletes `~/.zerven/ca-cert.pem` and `~/.zerven/ca-key.pem`, returning an
// error if trust-store removal or CA file deletion fails.
func RunUntrustLocalCA() (TrustResult, error) {
	return runUntrustLocalCAWith(runtime.GOOS, os.Geteuid() == 0, defaultCommandRunner)
}

func runUntrustLocalCAWith(goos string, isRoot bool, run commandRunner) (TrustResult, error) {
	return runUntrustLocalCAWithFS(goos, isRoot, run, func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}, os.Remove)
}

func runUntrustLocalCAWithFS(goos string, isRoot bool, run commandRunner, sysFileExists func(string) bool, sysRemove func(string) error) (TrustResult, error) {
	dir, err := resolveCADir()
	if err != nil {
		return TrustResult{}, err
	}
	certPath := filepath.Join(dir, "ca-cert.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")
	cn := localCACommonName()
	certOnDisk := false
	if _, stErr := os.Stat(certPath); stErr == nil {
		certOnDisk = true
	}
	if diskCN, ok := readCertCommonName(certPath); ok {
		cn = diskCN
	}

	res := TrustResult{
		CACertPath: certPath,
		CommonName: cn,
	}

	var errs []string

	switch goos {
	case "darwin":
		if certOnDisk {
			var rErr error
			if isRoot {
				_, rErr = run("security", "remove-trusted-cert", "-d", certPath)
			} else {
				_, rErr = run("security", "remove-trusted-cert", certPath)
			}
			_, dErr := run("security", "delete-certificate", "-c", cn)
			if rErr != nil && dErr != nil {
				errs = append(errs, fmt.Sprintf("macOS Keychain removal failed: %v", dErr))
			}
		} else {
			_, _ = run("security", "delete-certificate", "-c", cn)
		}
		res.StoreNotes = append(res.StoreNotes, "removed from macOS Keychain")

	case "windows":
		if out, cErr := run("certutil", "-user", "-delstore", "Root", cn); cErr != nil && certOnDisk {
			errs = append(errs, fmt.Sprintf("windows root store removal failed (%v): %s", cErr, strings.TrimSpace(string(out))))
		}
		res.StoreNotes = append(res.StoreNotes, "removed from Windows Current-User Root Store")

	case "linux":
		if home, hErr := os.UserHomeDir(); hErr == nil {
			nssDir := filepath.Join(home, ".pki", "nssdb")
			if _, stErr := os.Stat(nssDir); stErr == nil {
				_, _ = run("certutil", "-d", "sql:"+nssDir, "-D", "-n", cn)
			}
		}
		errs = append(errs, untrustLinuxSystemAnchors(isRoot, run, sysFileExists, sysRemove)...)
		if len(errs) == 0 {
			res.StoreNotes = append(res.StoreNotes, "removed from Linux trust store")
		}
	}

	for _, p := range []string{certPath, keyPath} {
		if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			errs = append(errs, fmt.Sprintf("delete %s: %v", p, rmErr))
		}
	}
	if len(errs) > 0 {
		return res, errors.New(strings.Join(errs, "; "))
	}
	return res, nil
}
