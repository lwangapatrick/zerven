package tlsutil

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

// DefaultTLSReloadCheckInterval is the default mtime/size check interval for renewed PEM certificates.
const DefaultTLSReloadCheckInterval = 5 * time.Second

// SystemdCredentialID returns a deterministic systemd credential name (`tls-<16hex>`)
// for an absolute certificate or private-key path so `DynamicUser=yes` units can
// read `0600 root:root` Certbot files from `$CREDENTIALS_DIRECTORY` without root.
func SystemdCredentialID(filePath string) string {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	sum := sha256.Sum256([]byte(clean))
	return "tls-" + hex.EncodeToString(sum[:8])
}

// CertReloader caches a PEM TLS keypair in memory and transparently reloads it
// whenever the underlying certificate or private key file changes on disk
// (e.g. after Certbot / ACME renewal on a Linux VM), with automatic fallback to
// systemd's `$CREDENTIALS_DIRECTORY` when `0600 root:root` keys are supplied via
// `LoadCredential=` to an unprivileged `DynamicUser=yes` service.
type CertReloader struct {
	certPath      string
	keyPath       string
	checkInterval time.Duration

	nextCheckNano atomic.Int64
	mu            sync.RWMutex
	cert          *tls.Certificate
	certModNano   int64
	certSize      int64
	keyModNano    int64
	keySize       int64
}

// NewCertReloader loads and caches the PEM keypair at (certPath, keyPath).
func NewCertReloader(certPath, keyPath string, checkInterval time.Duration) (*CertReloader, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" || keyPath == "" {
		return nil, errors.New("both tls-cert and tls-key paths must be set")
	}
	if checkInterval <= 0 {
		checkInterval = DefaultTLSReloadCheckInterval
	}
	cr := &CertReloader{
		certPath:      certPath,
		keyPath:       keyPath,
		checkInterval: checkInterval,
	}
	if err := cr.reloadNow(true); err != nil {
		return nil, err
	}
	return cr, nil
}

// resolveReadableTLSPath checks whether `origPath` can be opened directly; if
// direct access fails with `ErrPermission` or `ErrNotExist` and systemd's
// `CREDENTIALS_DIRECTORY` holds a matching `LoadCredential=` copy, it returns
// that credential file path instead.
func resolveReadableTLSPath(origPath string) (string, os.FileInfo, error) {
	if f, err := os.Open(origPath); err == nil {
		fi, stErr := f.Stat()
		_ = f.Close()
		if stErr == nil {
			return origPath, fi, nil
		}
	} else if errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
		if credDir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")); credDir != "" {
			cand := filepath.Join(credDir, SystemdCredentialID(origPath))
			if f2, cErr := os.Open(cand); cErr == nil {
				fi2, stErr2 := f2.Stat()
				_ = f2.Close()
				if stErr2 == nil {
					return cand, fi2, nil
				}
			}
		}
		return "", nil, err
	} else {
		return "", nil, err
	}
	fi, err := os.Stat(origPath)
	return origPath, fi, err
}

func (cr *CertReloader) reloadNow(initial bool) error {
	resolvedCert, cInfo, err := resolveReadableTLSPath(cr.certPath)
	if err != nil {
		return fmt.Errorf("open tls-cert %q: %w", cr.certPath, err)
	}
	resolvedKey, kInfo, err := resolveReadableTLSPath(cr.keyPath)
	if err != nil {
		return fmt.Errorf("open tls-key %q: %w", cr.keyPath, err)
	}

	cMod, cSize := cInfo.ModTime().UnixNano(), cInfo.Size()
	kMod, kSize := kInfo.ModTime().UnixNano(), kInfo.Size()

	if !initial {
		cr.mu.RLock()
		unchanged := cMod == cr.certModNano && cSize == cr.certSize && kMod == cr.keyModNano && kSize == cr.keySize
		cr.mu.RUnlock()
		if unchanged {
			cr.nextCheckNano.Store(time.Now().Add(cr.checkInterval).UnixNano())
			return nil
		}
	}

	pair, err := tls.LoadX509KeyPair(resolvedCert, resolvedKey)
	if err != nil {
		cr.nextCheckNano.Store(time.Now().Add(cr.checkInterval).UnixNano())
		return fmt.Errorf("load TLS keypair (%q, %q): %w", cr.certPath, cr.keyPath, err)
	}
	if pair.Leaf == nil && len(pair.Certificate) > 0 {
		if leaf, pErr := x509.ParseCertificate(pair.Certificate[0]); pErr == nil {
			pair.Leaf = leaf
		}
	}

	cr.mu.Lock()
	cr.cert = &pair
	cr.certModNano = cMod
	cr.certSize = cSize
	cr.keyModNano = kMod
	cr.keySize = kSize
	cr.mu.Unlock()
	cr.nextCheckNano.Store(time.Now().Add(cr.checkInterval).UnixNano())
	if !initial {
		log.Printf("tls: hot-reloaded renewed certificate %q", cr.certPath)
	}
	return nil
}

func (cr *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if time.Now().UnixNano() >= cr.nextCheckNano.Load() {
		if err := cr.reloadNow(false); err != nil {
			log.Printf("tls: keeping active certificate (reload check failed: %v)", err)
		}
	}
	cr.mu.RLock()
	c := cr.cert
	cr.mu.RUnlock()
	return c, nil
}

// CertExpiryInfo summarizes the validity window of a loaded X.509 leaf certificate.
type CertExpiryInfo struct {
	Site      string
	CertPath  string
	NotBefore time.Time
	NotAfter  time.Time
}

// ExpiryInfo refreshes cr if its check interval has elapsed and returns its leaf validity window.
func (cr *CertReloader) ExpiryInfo(site string) (CertExpiryInfo, bool) {
	if cr == nil {
		return CertExpiryInfo{}, false
	}
	cert, err := cr.GetCertificate(nil)
	if err != nil || cert == nil || cert.Leaf == nil {
		return CertExpiryInfo{}, false
	}
	return CertExpiryInfo{
		Site:      site,
		CertPath:  cr.certPath,
		NotBefore: cert.Leaf.NotBefore,
		NotAfter:  cert.Leaf.NotAfter,
	}, true
}

// SiteCertSpec describes a virtual host's TLS certificate/key pair for BuildMultiCertSelector.
type SiteCertSpec struct {
	HostKey string
	TLSCert string
	TLSKey  string
}

// MultiCertSelector dispatches TLS handshakes by SNI (`ClientHelloInfo.ServerName`)
// across per-vhost `CertReloader`s (exact host, then single-label `*.domain` wildcard)
// with deterministic fallback to the top-level or lexicographically first site certificate.
type MultiCertSelector struct {
	defaultCert *CertReloader
	exact       map[string]*CertReloader
	wildcards   map[string]*CertReloader // keyed by ".example.com"
}

// BuildMultiCertSelector constructs an SNI certificate selector across top-level and per-site certs.
func BuildMultiCertSelector(topCert, topKey string, sites []SiteCertSpec, checkInterval time.Duration) (*MultiCertSelector, error) {
	sel := &MultiCertSelector{
		exact:     make(map[string]*CertReloader),
		wildcards: make(map[string]*CertReloader),
	}

	if (topCert == "") != (topKey == "") {
		return nil, errors.New("top-level tls-cert and tls-key must both be provided together")
	}
	if topCert != "" {
		cr, err := NewCertReloader(topCert, topKey, checkInterval)
		if err != nil {
			return nil, err
		}
		sel.defaultCert = cr
	}

	sorted := append([]SiteCertSpec(nil), sites...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].HostKey < sorted[j].HostKey })

	for _, sc := range sorted {
		if (sc.TLSCert == "") != (sc.TLSKey == "") {
			return nil, fmt.Errorf("site %q: tls-cert and tls-key must both be provided together", sc.HostKey)
		}
		if sc.TLSCert == "" {
			continue
		}
		pattern, err := httpx.NormalizeSitePattern(sc.HostKey)
		if err != nil {
			return nil, err
		}
		cr, err := NewCertReloader(sc.TLSCert, sc.TLSKey, checkInterval)
		if err != nil {
			return nil, fmt.Errorf("site %q: %w", sc.HostKey, err)
		}
		if strings.HasPrefix(pattern, "*.") {
			sel.wildcards[pattern[1:]] = cr
		} else {
			sel.exact[pattern] = cr
		}
		if sel.defaultCert == nil {
			sel.defaultCert = cr
		}
	}

	if sel.defaultCert == nil && len(sel.exact) == 0 && len(sel.wildcards) == 0 {
		return nil, nil
	}
	return sel, nil
}

func (s *MultiCertSelector) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s == nil {
		return nil, errors.New("no TLS certificate configured")
	}
	if hello != nil && hello.ServerName != "" {
		sni := httpx.NormalizeHostHeader(hello.ServerName)
		if cr, ok := s.exact[sni]; ok {
			return cr.GetCertificate(hello)
		}
		if dot := strings.IndexByte(sni, '.'); dot > 0 {
			if cr, ok := s.wildcards[sni[dot:]]; ok {
				return cr.GetCertificate(hello)
			}
		}
	}
	if s.defaultCert != nil {
		return s.defaultCert.GetCertificate(hello)
	}
	return nil, errors.New("no matching SNI TLS certificate configured")
}

func certCoversHost(cert *tls.Certificate, host string) bool {
	if cert == nil || cert.Leaf == nil || host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return cert.Leaf.VerifyHostname(host) == nil
	}
	return cert.Leaf.VerifyHostname(host) == nil
}

// AllowsHost reports whether rawHost is explicitly configured as a site key on s or
// matches the X.509 SANs/CommonName of the selected certificate.
func (s *MultiCertSelector) AllowsHost(rawHost string) bool {
	if s == nil {
		return false
	}
	host := httpx.NormalizeHostHeader(rawHost)
	if host == "" {
		return false
	}
	if _, ok := s.exact[host]; ok {
		return true
	}
	if dot := strings.IndexByte(host, '.'); dot > 0 {
		if _, ok := s.wildcards[host[dot:]]; ok {
			return true
		}
	}
	cert, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
	if err != nil || cert == nil {
		return false
	}
	return certCoversHost(cert, host)
}

// CertificateExpiries returns deterministic sorted X.509 leaf expiry metadata across all configured certificates.
func (s *MultiCertSelector) CertificateExpiries() []CertExpiryInfo {
	if s == nil {
		return nil
	}
	var out []CertExpiryInfo
	seenReloader := make(map[*CertReloader]bool)

	exactKeys := make([]string, 0, len(s.exact))
	for k := range s.exact {
		exactKeys = append(exactKeys, k)
	}
	sort.Strings(exactKeys)
	for _, k := range exactKeys {
		cr := s.exact[k]
		seenReloader[cr] = true
		if info, ok := cr.ExpiryInfo(k); ok {
			out = append(out, info)
		}
	}

	wildKeys := make([]string, 0, len(s.wildcards))
	for k := range s.wildcards {
		wildKeys = append(wildKeys, k)
	}
	sort.Strings(wildKeys)
	for _, k := range wildKeys {
		cr := s.wildcards[k]
		seenReloader[cr] = true
		if info, ok := cr.ExpiryInfo("*" + k); ok {
			out = append(out, info)
		}
	}

	if s.defaultCert != nil && !seenReloader[s.defaultCert] {
		if info, ok := s.defaultCert.ExpiryInfo("default"); ok {
			out = append(out, info)
		}
	}
	return out
}
