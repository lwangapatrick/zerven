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
	ephemeralIssuer      atomic.Pointer[tlsutil.EphemeralCAIssuer]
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

// SetEphemeralIssuer attaches the active `-https` local-CA issuer so SIGHUP configuration
// reloads dynamically update allowed `"sites"` SAN patterns and redirect host validation.
func (rr *ReloadableRuntime) SetEphemeralIssuer(issuer *tlsutil.EphemeralCAIssuer) {
	if rr == nil {
		return
	}
	rr.ephemeralIssuer.Store(issuer)
}

// AllowsTLSRedirectHost reports whether rawHost is safe to use in a same-port HTTP->HTTPS
// 308 Location header: the host must both be routable by the active ServerRuntime AND be
// covered by the active TLS certificate SANs (or local-CA `-https` issuer), blocking
// unconfigured Host-header open-redirect probes with 421 Misdirected Request.
func (rr *ReloadableRuntime) AllowsTLSRedirectHost(rawHost string) bool {
	if rr == nil {
		return false
	}
	rt := rr.activeRT.Load()
	if rt == nil || !rt.AllowsHost(rawHost) {
		return false
	}
	if sel := rr.activeCert.Load(); sel != nil {
		return sel.AllowsHost(rawHost)
	}
	if iss := rr.ephemeralIssuer.Load(); iss != nil {
		return iss.AllowsHost(rawHost)
	}
	return false
}

func collectSiteHostPatterns(cfg config.Config) []string {
	if len(cfg.Sites) == 0 {
		return nil
	}
	out := make([]string, 0, len(cfg.Sites))
	for k := range cfg.Sites {
		out = append(out, k)
	}
	return out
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

	if iss := rr.ephemeralIssuer.Load(); iss != nil {
		iss.SetAllowedSitePatterns(collectSiteHostPatterns(nextCfg))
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
