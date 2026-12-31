package main

import (
	"crypto/tls"
	"net/http"
	"sync/atomic"
	"time"
)

// ReloadableRuntime wraps an active `*ServerRuntime` (and optional `*MultiCertSelector`)
// behind lock-free `atomic.Pointer`s so `SIGHUP` (`systemctl reload zerven`) swaps
// routes, virtual hosts, rate limiters, and TLS certificates while draining
// in-flight requests on the retiring runtime before closing its background resources.
type ReloadableRuntime struct {
	activeRT   atomic.Pointer[ServerRuntime]
	activeCert atomic.Pointer[MultiCertSelector]
	tlsCheck   time.Duration
}

func NewReloadableRuntime(cfg Config, tlsCheckInterval time.Duration) (*ReloadableRuntime, *MultiCertSelector, error) {
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		return nil, nil, err
	}
	sel, err := BuildMultiCertSelector(cfg, tlsCheckInterval)
	if err != nil {
		rt.Close()
		return nil, nil, err
	}
	rr := &ReloadableRuntime{tlsCheck: tlsCheckInterval}
	rr.activeRT.Store(rt)
	if sel != nil {
		rr.activeCert.Store(sel)
	}
	return rr, sel, nil
}

// ValidateConfig verifies a `Config` (including all virtual hosts, RE2 regexes,
// upstream URLs, static root directories, trusted proxy CIDRs, and TLS certificate
// keypairs) without binding a network listener (`zerven validate -config zerven.json`).
func ValidateConfig(cfg Config) error {
	rr, _, err := NewReloadableRuntime(cfg, 0)
	if err != nil {
		return err
	}
	rr.Close()
	return nil
}

func (rr *ReloadableRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rt := rr.activeRT.Load(); rt != nil {
		rt.inflight.Add(1)
		defer rt.inflight.Add(-1)
		rt.Handler.ServeHTTP(w, r)
	}
}

func (rr *ReloadableRuntime) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sel := rr.activeCert.Load()
	return sel.GetCertificate(hello)
}

// Reload validates and constructs a fresh runtime + TLS selector from `nextCfg`
// before atomically swapping it in. If validation fails, the existing active
// runtime continues serving traffic uninterrupted. In-flight requests on the
// previous runtime drain cleanly before its background tickers/idle pools close.
func (rr *ReloadableRuntime) Reload(nextCfg Config) error {
	nextRT, err := NewServerRuntime(nextCfg)
	if err != nil {
		return err
	}
	nextSel, err := BuildMultiCertSelector(nextCfg, rr.tlsCheck)
	if err != nil {
		nextRT.Close()
		return err
	}
	rr.activeCert.Store(nextSel)
	oldRT := rr.activeRT.Swap(nextRT)
	if oldRT != nil {
		go drainAndCloseRuntime(oldRT, 30*time.Second)
	}
	return nil
}

func drainAndCloseRuntime(rt *ServerRuntime, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for rt.inflight.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	rt.Close()
}

func (rr *ReloadableRuntime) Close() {
	if rr == nil {
		return
	}
	if rt := rr.activeRT.Swap(nil); rt != nil {
		rt.Close()
	}
}
