package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultTLSReloadCheckInterval = 5 * time.Second

// CertReloader caches a PEM TLS keypair in memory and transparently reloads it
// whenever the underlying certificate or private key file changes on disk
// (e.g. after Certbot / ACME renewal on a Linux VM), without restarting zerven.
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

func NewCertReloader(certPath, keyPath string, checkInterval time.Duration) (*CertReloader, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" || keyPath == "" {
		return nil, errors.New("both tls-cert and tls-key paths must be set")
	}
	if checkInterval <= 0 {
		checkInterval = defaultTLSReloadCheckInterval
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

func (cr *CertReloader) reloadNow(initial bool) error {
	cInfo, err := os.Stat(cr.certPath)
	if err != nil {
		return fmt.Errorf("stat tls-cert %q: %w", cr.certPath, err)
	}
	kInfo, err := os.Stat(cr.keyPath)
	if err != nil {
		return fmt.Errorf("stat tls-key %q: %w", cr.keyPath, err)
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

	pair, err := tls.LoadX509KeyPair(cr.certPath, cr.keyPath)
	if err != nil {
		cr.nextCheckNano.Store(time.Now().Add(cr.checkInterval).UnixNano())
		return fmt.Errorf("load TLS keypair (%q, %q): %w", cr.certPath, cr.keyPath, err)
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

// MultiCertSelector dispatches TLS handshakes by SNI (`ClientHelloInfo.ServerName`)
// across per-vhost `CertReloader`s (exact host, then single-label `*.domain` wildcard)
// with fallback to a default `CertReloader`.
type MultiCertSelector struct {
	defaultCert *CertReloader
	exact       map[string]*CertReloader
	wildcards   map[string]*CertReloader // keyed by ".example.com"
}

func BuildMultiCertSelector(cfg Config, checkInterval time.Duration) (*MultiCertSelector, error) {
	sel := &MultiCertSelector{
		exact:     make(map[string]*CertReloader),
		wildcards: make(map[string]*CertReloader),
	}

	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, errors.New("top-level tls-cert and tls-key must both be provided together")
	}
	if cfg.TLSCert != "" {
		cr, err := NewCertReloader(cfg.TLSCert, cfg.TLSKey, checkInterval)
		if err != nil {
			return nil, err
		}
		sel.defaultCert = cr
	}

	for rawHost, siteCfg := range cfg.Sites {
		if (siteCfg.TLSCert == "") != (siteCfg.TLSKey == "") {
			return nil, fmt.Errorf("site %q: tls-cert and tls-key must both be provided together", rawHost)
		}
		if siteCfg.TLSCert == "" {
			continue
		}
		pattern, err := normalizeSitePattern(rawHost)
		if err != nil {
			return nil, err
		}
		cr, err := NewCertReloader(siteCfg.TLSCert, siteCfg.TLSKey, checkInterval)
		if err != nil {
			return nil, fmt.Errorf("site %q: %w", rawHost, err)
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
		sni := normalizeHostHeader(hello.ServerName)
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
