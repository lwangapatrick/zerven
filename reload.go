package main

import (
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ReloadableRuntime wraps an active `*ServerRuntime` (and optional `*MultiCertSelector`)
// behind lock-free `atomic.Pointer`s so `SIGHUP` (`systemctl reload zerven`) swaps
// routes, virtual hosts, rate limiters, and TLS certificates while draining
// in-flight requests on the retiring runtime. Listener mode switches (plain HTTP <->
// HTTPS) are explicitly rejected on SIGHUP so a reload never silently half-applies.
type ReloadableRuntime struct {
	activeRT             atomic.Pointer[ServerRuntime]
	activeCert           atomic.Pointer[MultiCertSelector]
	tlsCheck             time.Duration
	tlsListenerActive    bool
	ephemeralHTTPSActive bool
	reloadMu             sync.Mutex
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
	rr := &ReloadableRuntime{
		tlsCheck:             tlsCheckInterval,
		tlsListenerActive:    sel != nil,
		ephemeralHTTPSActive: sel == nil && cfg.HTTPS,
	}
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
	for {
		rt := rr.activeRT.Load()
		if rt == nil {
			http.Error(w, "service shutting down", http.StatusServiceUnavailable)
			return
		}
		if !rt.tryAcquireRequest() {
			// Retiring runtime just closed while loading pointer; retry with newly swapped runtime.
			continue
		}
		defer rt.releaseRequest()
		rt.Handler.ServeHTTP(w, r)
		return
	}
}

func (rr *ReloadableRuntime) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sel := rr.activeCert.Load()
	return sel.GetCertificate(hello)
}

// Reload validates and constructs a fresh runtime + TLS selector from `nextCfg`
// before atomically swapping it in. If validation fails — or if `nextCfg` attempts
// to switch the listener between plain HTTP and HTTPS — the reload is rejected
// with an error and the active runtime continues serving uninterrupted.
func (rr *ReloadableRuntime) Reload(nextCfg Config) error {
	rr.reloadMu.Lock()
	defer rr.reloadMu.Unlock()

	nextRT, err := NewServerRuntime(nextCfg)
	if err != nil {
		return err
	}
	nextSel, err := BuildMultiCertSelector(nextCfg, rr.tlsCheck)
	if err != nil {
		nextRT.Close()
		return err
	}

	nextTLSListener := nextSel != nil
	nextEphemeral := nextSel == nil && nextCfg.HTTPS

	if nextTLSListener != rr.tlsListenerActive || nextEphemeral != rr.ephemeralHTTPSActive {
		nextRT.Close()
		return errors.New("cannot switch listener TLS mode (HTTP <-> HTTPS) via SIGHUP reload; restart the process to recreate the listener")
	}

	rr.activeCert.Store(nextSel)
	oldRT := rr.activeRT.Swap(nextRT)
	if oldRT != nil {
		go drainAndCloseRuntime(oldRT, 30*time.Second)
	}
	return nil
}

func drainAndCloseRuntime(rt *ServerRuntime, maxWait time.Duration) {
	rt.waitAndClose(maxWait)
}

func (rr *ReloadableRuntime) Close() {
	if rr == nil {
		return
	}
	if rt := rr.activeRT.Swap(nil); rt != nil {
		rt.Close()
	}
}
