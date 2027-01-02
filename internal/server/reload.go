package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
)

type acmeRootHolder struct {
	realPath string
	root     *os.Root
}

func (a *acmeRootHolder) close() {
	if a != nil && a.root != nil {
		_ = a.root.Close()
	}
}

func openACMERootHolder(rawPath string) (*acmeRootHolder, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return nil, nil
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("acme-webroot: %w", err)
	}
	realPath := absPath
	if resolved, rErr := filepath.EvalSymlinks(absPath); rErr == nil {
		realPath = resolved
	}
	r, err := os.OpenRoot(realPath)
	if err != nil {
		return nil, fmt.Errorf("open acme-webroot %q: %w", realPath, err)
	}
	return &acmeRootHolder{realPath: realPath, root: r}, nil
}

func normalizeOptionalRedirectAddr(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if norm, _, err := httpx.ParseListenAddr(trimmed); err == nil {
		return norm
	}
	return trimmed
}

// ReloadableRuntime wraps an active *ServerRuntime and optional *tlsutil.MultiCertSelector
// behind lock-free atomic.Pointers so SIGHUP swaps routes and certificates while draining in-flight requests.
type ReloadableRuntime struct {
	activeRT             atomic.Pointer[ServerRuntime]
	activeCert           atomic.Pointer[tlsutil.MultiCertSelector]
	ephemeralIssuer      atomic.Pointer[tlsutil.EphemeralCAIssuer]
	activeACME           atomic.Pointer[acmeRootHolder]
	tlsCheck             time.Duration
	tlsListenerActive    bool
	ephemeralHTTPSActive bool
	httpRedirectAddr     string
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
	acmeHolder, err := openACMERootHolder(cfg.ACMEWebroot)
	if err != nil {
		rt.Close()
		return nil, nil, err
	}
	rr := &ReloadableRuntime{
		tlsCheck:             tlsCheckInterval,
		tlsListenerActive:    sel != nil,
		ephemeralHTTPSActive: sel == nil && cfg.HTTPS,
		httpRedirectAddr:     normalizeOptionalRedirectAddr(cfg.HTTPRedirectAddr),
	}
	rr.activeRT.Store(rt)
	if sel != nil {
		rr.activeCert.Store(sel)
	}
	if acmeHolder != nil {
		rr.activeACME.Store(acmeHolder)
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

// HTTPRedirectAddr returns the normalized companion HTTP->HTTPS redirect listen address (or "").
func (rr *ReloadableRuntime) HTTPRedirectAddr() string {
	if rr == nil {
		return ""
	}
	return rr.httpRedirectAddr
}

// SetEphemeralIssuer attaches the active `-https` local-CA issuer so SIGHUP configuration
// reloads dynamically update allowed `"sites"` SAN patterns and redirect host validation.
func (rr *ReloadableRuntime) SetEphemeralIssuer(issuer *tlsutil.EphemeralCAIssuer) {
	if rr == nil {
		return
	}
	rr.ephemeralIssuer.Store(issuer)
}

// AllowsRoutedHost reports whether rawHost is routable by the active ServerRuntime
// (configured in `"sites"` or a single-site/catch-all runtime), independent of whether
// the host's SAN is already present in the current TLS certificate.
func (rr *ReloadableRuntime) AllowsRoutedHost(rawHost string) bool {
	if rr == nil {
		return false
	}
	rt := rr.activeRT.Load()
	return rt != nil && rt.AllowsHost(rawHost)
}

// AllowsTLSRedirectHost reports whether rawHost is safe to use in an HTTP->HTTPS
// 308 Location header: the host must both be routable by the active ServerRuntime AND be
// covered by the active TLS certificate SANs (or local-CA `-https` issuer), blocking
// unconfigured Host-header open-redirect probes with 421 Misdirected Request.
func (rr *ReloadableRuntime) AllowsTLSRedirectHost(rawHost string) bool {
	if !rr.AllowsRoutedHost(rawHost) {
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

	nextRedirAddr := normalizeOptionalRedirectAddr(nextCfg.HTTPRedirectAddr)
	if nextRedirAddr != rr.httpRedirectAddr {
		nextRT.Close()
		return errors.New("cannot change companion HTTP redirect listener address via SIGHUP reload; restart the process to recreate the listener")
	}

	nextACME, err := openACMERootHolder(nextCfg.ACMEWebroot)
	if err != nil {
		nextRT.Close()
		return err
	}

	if iss := rr.ephemeralIssuer.Load(); iss != nil {
		iss.SetAllowedSitePatterns(collectSiteHostPatterns(nextCfg))
	}
	rr.activeCert.Store(nextSel)
	oldACME := rr.activeACME.Swap(nextACME)
	if oldACME != nil {
		go func(prev *acmeRootHolder) {
			time.Sleep(5 * time.Second)
			prev.close()
		}(oldACME)
	}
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
	if acme := rr.activeACME.Swap(nil); acme != nil {
		acme.close()
	}
}
