package server

import (
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
)

// ReloadableRuntime wraps an active *ServerRuntime and optional *tlsutil.MultiCertSelector
// behind lock-free atomic.Pointers so SIGHUP swaps routes and certificates while draining in-flight requests.
type ReloadableRuntime struct {
	activeRT             atomic.Pointer[ServerRuntime]
	activeCert           atomic.Pointer[tlsutil.MultiCertSelector]
	tlsCheck             time.Duration
	tlsListenerActive    bool
	ephemeralHTTPSActive bool
	reloadMu             sync.Mutex
}

// NewReloadableRuntime validates cfg, constructs the active ServerRuntime and TLS selector, and returns both.
func NewReloadableRuntime(cfg config.Config, tlsCheckInterval time.Duration) (*ReloadableRuntime, *tlsutil.MultiCertSelector, error) {
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		return nil, nil, err
	}
	sel, err := config.BuildCertSelector(cfg, tlsCheckInterval)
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

func (rr *ReloadableRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for {
		rt := rr.activeRT.Load()
		if rt == nil {
			http.Error(w, "service shutting down", http.StatusServiceUnavailable)
			return
		}
		if !rt.tryAcquireRequest() {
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

// Reload validates and constructs a fresh runtime + TLS selector from nextCfg before atomically swapping it in.
func (rr *ReloadableRuntime) Reload(nextCfg config.Config) error {
	rr.reloadMu.Lock()
	defer rr.reloadMu.Unlock()

	nextRT, err := NewServerRuntime(nextCfg)
	if err != nil {
		return err
	}
	nextSel, err := config.BuildCertSelector(nextCfg, rr.tlsCheck)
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
		go oldRT.waitAndClose(30 * time.Second)
	}
	return nil
}

func (rr *ReloadableRuntime) Close() {
	if rr == nil {
		return
	}
	if rt := rr.activeRT.Swap(nil); rt != nil {
		rt.Close()
	}
}
