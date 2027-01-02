package server

import (
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/proxy"
	"github.com/lwangapatrick/zerven/v2/internal/static"
)

var (
	rootIndexCanonicalPath = ingress.CleanPath("/index.html")
	root404CanonicalPath   = ingress.CleanPath("/404.html")
	root50xCanonicalPath   = ingress.CleanPath("/50x.html")
	root502CanonicalPath   = ingress.CleanPath("/502.html")
	root503CanonicalPath   = ingress.CleanPath("/503.html")
	root504CanonicalPath   = ingress.CleanPath("/504.html")
	apiRoutePrefix         = ingress.MustRoutePrefix("/api")
)

type runtimeMetricsContext struct {
	collector *httpx.MetricsCollector
	snapshot  func() httpx.RuntimeMetricsSnapshot
}

// ServerRuntime manages the HTTP handler and background resources for a single site or multi-vhost router.
type ServerRuntime struct {
	Handler          http.Handler
	siteLabel        string
	topPolicy        *httpx.HeaderPolicy
	quiet            bool
	logFormat        string
	identityResolver httpx.IdentityResolver
	hostMatcher      func(host string) bool
	activeInFlight   atomic.Int64
	drainMu          sync.Mutex
	draining         bool
	inflight         int64
	drainCond        *sync.Cond
	limiter          *ingress.RateLimiter
	connLimiter      *ingress.ConcurrencyLimiter
	assetCache       *static.StaticAssetCache
	pools            []*proxy.UpstreamPool
	watcher          *static.FileWatcher
	staticRoot       *os.Root
	children         []*ServerRuntime
}

func (sr *ServerRuntime) tryAcquireRequest() bool {
	if sr == nil {
		return false
	}
	sr.drainMu.Lock()
	if sr.draining {
		sr.drainMu.Unlock()
		return false
	}
	sr.inflight++
	sr.drainMu.Unlock()
	return true
}

func (sr *ServerRuntime) releaseRequest() {
	if sr == nil {
		return
	}
	sr.drainMu.Lock()
	sr.inflight--
	if sr.inflight <= 0 && sr.drainCond != nil {
		sr.drainCond.Broadcast()
	}
	sr.drainMu.Unlock()
}

func (sr *ServerRuntime) waitAndClose(maxWait time.Duration) {
	if sr == nil {
		return
	}
	sr.drainMu.Lock()
	sr.draining = true
	if sr.drainCond == nil {
		sr.drainCond = sync.NewCond(&sr.drainMu)
	}
	if maxWait > 0 && sr.inflight > 0 {
		timer := time.AfterFunc(maxWait, func() {
			sr.drainMu.Lock()
			sr.drainCond.Broadcast()
			sr.drainMu.Unlock()
		})
		defer timer.Stop()
		deadline := time.Now().Add(maxWait)
		for sr.inflight > 0 && time.Now().Before(deadline) {
			sr.drainCond.Wait()
		}
	}
	sr.drainMu.Unlock()
	sr.closeResources()
}

// Close releases background goroutines, upstream transports, and os.Root file descriptors.
func (sr *ServerRuntime) Close() {
	if sr == nil {
		return
	}
	sr.drainMu.Lock()
	sr.draining = true
	sr.drainMu.Unlock()
	sr.closeResources()
}

// AllowsHost reports whether normalized host is routable by this runtime (all hosts when
// single-site or when a fallback site exists, or configured exact/wildcard `"sites"` otherwise).
func (sr *ServerRuntime) AllowsHost(rawHost string) bool {
	if sr == nil {
		return false
	}
	if sr.hostMatcher == nil {
		return true
	}
	return sr.hostMatcher(httpx.NormalizeHostHeader(rawHost))
}

func (sr *ServerRuntime) closeResources() {
	sr.limiter.Close()
	sr.watcher.Close()
	if sr.staticRoot != nil {
		_ = sr.staticRoot.Close()
	}
	for _, p := range sr.pools {
		p.Close()
	}
	for _, ch := range sr.children {
		ch.Close()
	}
}

// CollectMetricsSnapshot aggregates live gauges and counters across sr and any child virtual-host runtimes.
func (sr *ServerRuntime) CollectMetricsSnapshot() httpx.RuntimeMetricsSnapshot {
	var snap httpx.RuntimeMetricsSnapshot
	sr.accumulateMetrics(&snap)
	return snap
}

func (sr *ServerRuntime) accumulateMetrics(dst *httpx.RuntimeMetricsSnapshot) {
	if sr == nil || dst == nil {
		return
	}
	dst.RequestsInFlight += sr.activeInFlight.Load()
	dst.RateLimitRejections += sr.limiter.RejectionsTotal()
	dst.ConnLimitRejections += sr.connLimiter.RejectionsTotal()
	hits, misses := sr.assetCache.Stats()
	dst.StaticCacheHits += hits
	dst.StaticCacheMisses += misses
	site := sr.siteLabel
	if site == "" {
		site = "default"
	}
	for _, p := range sr.pools {
		for _, bs := range p.MetricsSnapshots() {
			dst.Upstreams = append(dst.Upstreams, httpx.UpstreamMetricPoint{
				Site:          site,
				Prefix:        bs.Prefix,
				Backend:       bs.Backend,
				Healthy:       bs.Healthy,
				InFlight:      bs.InFlight,
				RequestsTotal: bs.RequestsTotal,
				FailuresTotal: bs.FailuresTotal,
			})
		}
	}
	for _, ch := range sr.children {
		ch.accumulateMetrics(dst)
	}
}

func serveMetricsIfAuthorized(w http.ResponseWriter, r *http.Request, policy *httpx.HeaderPolicy, mctx *runtimeMetricsContext, clientIP string, consumedBasicAuth bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		policy.Effective().Apply(w.Header(), r, "/metrics", false)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	allowed := consumedBasicAuth || (ingress.IsLoopbackRemoteAddr(r.RemoteAddr) && ingress.IsLoopbackIP(clientIP))
	if !allowed {
		policy.Effective().Apply(w.Header(), r, "/metrics", false)
		w.Header().Set("Cache-Control", "no-store")
		httpx.SetNote(w, "403-metrics-loopback-only")
		http.Error(w, "403 forbidden (metrics restricted to loopback or basic-auth)", http.StatusForbidden)
		return
	}
	var snap httpx.RuntimeMetricsSnapshot
	var col *httpx.MetricsCollector
	if mctx != nil {
		col = mctx.collector
		if mctx.snapshot != nil {
			snap = mctx.snapshot()
		}
	}
	col.WritePrometheus(w, r, policy, snap)
}

// NewServerRuntime compiles cfg via config.CompileServerPlan (the exact same compiler used by
// `zerven validate`) and materializes the live HTTP handler and runtime resources.
func NewServerRuntime(cfg config.Config) (*ServerRuntime, error) {
	var mctx *runtimeMetricsContext
	var rootPtr atomic.Pointer[ServerRuntime]
	if cfg.EnableMetrics {
		mctx = &runtimeMetricsContext{
			collector: httpx.NewMetricsCollector(),
			snapshot: func() httpx.RuntimeMetricsSnapshot {
				if rt := rootPtr.Load(); rt != nil {
					return rt.CollectMetricsSnapshot()
				}
				return httpx.RuntimeMetricsSnapshot{}
			},
		}
	}
	rt, err := newServerRuntimeInternal(cfg, mctx)
	if err != nil {
		return nil, err
	}
	rootPtr.Store(rt)
	return rt, nil
}

func newServerRuntimeInternal(cfg config.Config, mctx *runtimeMetricsContext) (*ServerRuntime, error) {
	plan, _, err := config.CompileServerPlan(cfg, true)
	if err != nil {
		return nil, err
	}
	if plan.IsVHost {
		return buildVHostRuntimeFromPlan(plan, mctx)
	}
	return buildSiteRuntimeFromPlan(plan.Single, "default", plan.Cfg.EnableMetrics, mctx)
}

// NewHandler constructs a ServerRuntime and returns its top-level http.Handler.
func NewHandler(cfg config.Config) (http.Handler, error) {
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		return nil, err
	}
	return rt.Handler, nil
}

func makeIdentityResolver(trustProxy bool, trustedNets []*net.IPNet) httpx.IdentityResolver {
	return func(r *http.Request) (string, string) {
		id := ingress.ResolveClientIdentity(r, trustProxy, trustedNets)
		return id.ClientIP, id.ForwardedHost
	}
}

func buildVHostRuntimeFromPlan(plan *config.ServerPlan, mctx *runtimeMetricsContext) (*ServerRuntime, error) {
	cfg := plan.Cfg
	topPolicy := plan.HeaderPolicy.Effective()
	exact := make(map[string]*ServerRuntime, len(plan.Sites))
	wildcards := make(map[string]*ServerRuntime)
	var children []*ServerRuntime

	cleanup := func() {
		for _, c := range children {
			c.Close()
		}
	}

	for _, ns := range plan.Sites {
		rt, err := buildSiteRuntimeFromPlan(ns.Plan, ns.Pattern, cfg.EnableMetrics, mctx)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("site %q: %w", ns.RawHost, err)
		}
		children = append(children, rt)
		if strings.HasPrefix(ns.Pattern, "*.") {
			wildcards[ns.Pattern[1:]] = rt
		} else {
			exact[ns.Pattern] = rt
		}
	}

	var fallback *ServerRuntime
	if plan.Fallback != nil {
		rt, err := buildSiteRuntimeFromPlan(plan.Fallback, "default", cfg.EnableMetrics, mctx)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("default site: %w", err)
		}
		fallback = rt
		children = append(children, rt)
	}

	var col *httpx.MetricsCollector
	if mctx != nil {
		col = mctx.collector
	}
	idResolver := makeIdentityResolver(cfg.TrustProxy, plan.TrustedNets)
	unmatchedHandler := httpx.WrapAccessLoggerWithMetrics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = httpx.EnsureRequestID(w, r)
		cp, err := ingress.ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
		if err != nil {
			topPolicy.Apply(w.Header(), r, "/", false)
			w.Header().Set("Cache-Control", "no-store")
			httpx.SetNote(w, "400-bad-path")
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cp.Clean() == "/healthz" {
			httpx.WriteHealthzOKWithPolicy(w, r, topPolicy)
			return
		}
		if cfg.EnableMetrics && cp.Clean() == "/metrics" {
			clientID := ingress.ResolveClientIdentity(r, cfg.TrustProxy, plan.TrustedNets)
			serveMetricsIfAuthorized(w, r, topPolicy, mctx, clientID.ClientIP, false)
			return
		}
		folded := ingress.FoldPathForScopeMatch(cp.Clean())
		topPolicy.Apply(w.Header(), r, folded, false)
		w.Header().Set("Cache-Control", "no-store")
		httpx.SetNote(w, "421-unconfigured-host")
		http.Error(w, "421 misdirected request (unconfigured host)", http.StatusMisdirectedRequest)
	}), cfg.Quiet, cfg.LogFormat, idResolver, col)

	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := httpx.NormalizeHostHeader(r.Host)
		if rt, ok := exact[host]; ok {
			rt.Handler.ServeHTTP(w, r)
			return
		}
		if dot := strings.IndexByte(host, '.'); dot > 0 {
			if rt, ok := wildcards[host[dot:]]; ok {
				rt.Handler.ServeHTTP(w, r)
				return
			}
		}
		if fallback != nil {
			fallback.Handler.ServeHTTP(w, r)
			return
		}
		unmatchedHandler.ServeHTTP(w, r)
	})

	hostMatcher := func(host string) bool {
		if host == "" {
			return false
		}
		if _, ok := exact[host]; ok {
			return true
		}
		if dot := strings.IndexByte(host, '.'); dot > 0 {
			if _, ok := wildcards[host[dot:]]; ok {
				return true
			}
		}
		return fallback != nil
	}

	return &ServerRuntime{
		Handler:          router,
		topPolicy:        topPolicy,
		quiet:            cfg.Quiet,
		logFormat:        cfg.LogFormat,
		identityResolver: idResolver,
		hostMatcher:      hostMatcher,
		children:         children,
	}, nil
}

func buildSiteRuntimeFromPlan(sp *config.SitePlan, siteLabel string, enableMetrics bool, mctx *runtimeMetricsContext) (*ServerRuntime, error) {
	cfg := sp.Cfg
	hasStaticRoot := sp.HasStaticRoot
	rootReal := sp.RootReal
	headerPolicy := sp.HeaderPolicy.Effective()

	var staticRoot *os.Root
	var assetCache *static.StaticAssetCache
	closeStaticRoot := func() {
		if staticRoot != nil {
			_ = staticRoot.Close()
		}
	}
	if hasStaticRoot {
		var err error
		staticRoot, err = os.OpenRoot(rootReal)
		if err != nil {
			return nil, fmt.Errorf("open root directory %q: %w", rootReal, err)
		}
		if !cfg.Watch {
			assetCache = static.NewStaticAssetCache(rootReal, 0)
		}
	}

	var gatewayErrorFn proxy.GatewayErrorWriter
	pools, err := proxy.ParseProxyPools(cfg.ProxyRules, cfg.LBStrategy, cfg.LBHealthPath, cfg.LBHealthInterval, cfg.DebugHeaders, cfg.TrustProxy, cfg.ProxyStrip, func(up *proxy.UpstreamPool) {
		up.EnableCompression = cfg.EnableCompression
		up.HeaderPolicy = headerPolicy
		up.TrustedNets = sp.TrustedNets
		up.MaxBodyBytes = cfg.MaxBodyBytes
		up.MaxBodyBytesUnlimited = cfg.MaxBodyBytesUnlimited
		up.ResponseHeaderTimeout = cfg.ProxyTimeout
		up.WriteIdleTimeout = cfg.StreamWriteIdleTimeout
		up.ReadIdleTimeout = cfg.StreamReadIdleTimeout
		up.GatewayError = func(w http.ResponseWriter, r *http.Request, status int, foldedPath, clientIP, note, plainMsg string) bool {
			return gatewayErrorFn != nil && gatewayErrorFn(w, r, status, foldedPath, clientIP, note, plainMsg)
		}
	})
	if err != nil {
		closeStaticRoot()
		return nil, err
	}

	limiter := ingress.NewRateLimiter(cfg.RatePerSec, cfg.RateBurst, cfg.TrustProxy, sp.TrustedNets...)
	connLimiter := ingress.NewConcurrencyLimiter(cfg.MaxConns, cfg.MaxConnsPerIP)

	var envBundle *static.RuntimeEnvBundle
	var inlineEnvScriptTag string
	if strings.TrimSpace(cfg.EnvPrefix) != "" {
		envSource := cfg.Environ
		if envSource == nil {
			envSource = os.Environ()
		}
		pubEnv := static.CollectPublicEnvWithLog(cfg.EnvPrefix, envSource, !cfg.Quiet)
		var rawIndexHTML []byte
		var indexInfo fs.FileInfo
		if hasStaticRoot {
			if idxFile, _, idxFi, ok := static.OpenRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
				if b, readErr := io.ReadAll(idxFile); readErr == nil {
					rawIndexHTML = b
					indexInfo = idxFi
				}
				_ = idxFile.Close()
			}
		}
		var envErr error
		envBundle, envErr = static.NewRuntimeEnvBundle(rawIndexHTML, indexInfo, cfg.EnvGlobal, pubEnv)
		if envErr != nil {
			closeStaticRoot()
			limiter.Close()
			for _, p := range pools {
				p.Close()
			}
			return nil, envErr
		}
		if envBundle != nil {
			inlineEnvScriptTag = envBundle.InlineScriptTag
		}
	}

	var watcher *static.FileWatcher
	if cfg.Watch && hasStaticRoot {
		watcher = static.NewFileWatcher(rootReal, cfg.WatchInterval)
	}

	renderWatchHTMLBytes := func(rawBytes []byte) []byte {
		if inlineEnvScriptTag != "" {
			rawBytes = static.InjectHeadScript(rawBytes, inlineEnvScriptTag)
		}
		return static.InjectReloadScript(rawBytes, static.LiveReloadScriptTag)
	}

	gatewayErrorCandidates := func(status int) [2]ingress.CanonicalPath {
		switch status {
		case http.StatusBadGateway:
			return [2]ingress.CanonicalPath{root502CanonicalPath, root50xCanonicalPath}
		case http.StatusServiceUnavailable:
			return [2]ingress.CanonicalPath{root503CanonicalPath, root50xCanonicalPath}
		case http.StatusGatewayTimeout:
			return [2]ingress.CanonicalPath{root504CanonicalPath, root50xCanonicalPath}
		default:
			return [2]ingress.CanonicalPath{root50xCanonicalPath, root50xCanonicalPath}
		}
	}

	gatewayErrorFn = func(w http.ResponseWriter, r *http.Request, status int, foldedPath, clientIP, _, _ string) bool {
		if !hasStaticRoot {
			return false
		}
		cands := gatewayErrorCandidates(status)
		for i, errCP := range cands {
			if i == 1 && cands[0].Clean() == cands[1].Clean() {
				break
			}
			canRead := sp.AuthGuard == nil || sp.AuthGuard.AuthorizeIngress(r, errCP, clientIP).Authorized
			if !canRead {
				continue
			}
			if cfg.Watch {
				if errFile, _, _, ok := static.OpenRegularFileWithinRoot(staticRoot, rootReal, errCP); ok {
					rawBytes, readErr := io.ReadAll(errFile)
					_ = errFile.Close()
					if readErr == nil {
						rendered := renderWatchHTMLBytes(rawBytes)
						hdr := w.Header()
						headerPolicy.Apply(hdr, r, foldedPath, false)
						hdr.Set("Content-Type", "text/html; charset=utf-8")
						hdr.Set("Cache-Control", "no-store")
						hdr.Set("Content-Length", strconv.Itoa(len(rendered)))
						httpx.SetNote(w, "custom-50x")
						w.WriteHeader(status)
						if r.Method != http.MethodHead {
							_, _ = w.Write(rendered)
						}
						return true
					}
				}
				continue
			}
			if rel50x, fi50x, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, errCP); ok {
				if envBundle != nil && envBundle.ServeHTMLWithinRoot(w, r, staticRoot, rel50x, fi50x, "no-store", status, "custom-50x", headerPolicy, foldedPath, cfg.EnableCompression) {
					return true
				}
				errOpts := static.ServeOptions{
					EnableCORS:             cfg.EnableCORS,
					HeaderPolicy:           headerPolicy,
					FoldedPath:             foldedPath,
					EnableCompression:      cfg.EnableCompression,
					AllowDotfiles:          cfg.AllowDotfiles,
					StreamWriteIdleTimeout: cfg.StreamWriteIdleTimeout,
				}
				if static.ServeStaticErrorDocument(w, r, staticRoot, rel50x, fi50x, status, "custom-50x", errOpts) {
					return true
				}
			}
		}
		return false
	}

	writeSiteNotFound := func(w http.ResponseWriter, r *http.Request, foldedPath, clientIP string) {
		if hasStaticRoot && !cfg.SPAMode {
			canRead404 := sp.AuthGuard == nil || sp.AuthGuard.AuthorizeIngress(r, root404CanonicalPath, clientIP).Authorized
			if canRead404 {
				if cfg.Watch {
					if errFile, _, _, ok := static.OpenRegularFileWithinRoot(staticRoot, rootReal, root404CanonicalPath); ok {
						rawBytes, readErr := io.ReadAll(errFile)
						_ = errFile.Close()
						if readErr == nil {
							rendered := renderWatchHTMLBytes(rawBytes)
							hdr := w.Header()
							headerPolicy.Apply(hdr, r, foldedPath, false)
							hdr.Set("Content-Type", "text/html; charset=utf-8")
							hdr.Set("Cache-Control", "no-store")
							hdr.Set("Content-Length", strconv.Itoa(len(rendered)))
							httpx.SetNote(w, "custom-404")
							w.WriteHeader(http.StatusNotFound)
							if r.Method != http.MethodHead {
								_, _ = w.Write(rendered)
							}
							return
						}
					}
				} else if rel404, fi404, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, root404CanonicalPath); ok {
					if envBundle != nil && envBundle.ServeHTMLWithinRoot(w, r, staticRoot, rel404, fi404, "no-cache", http.StatusNotFound, "custom-404", headerPolicy, foldedPath, cfg.EnableCompression) {
						return
					}
					errOpts := static.ServeOptions{
						EnableCORS:             cfg.EnableCORS,
						HeaderPolicy:           headerPolicy,
						FoldedPath:             foldedPath,
						EnableCompression:      cfg.EnableCompression,
						AllowDotfiles:          cfg.AllowDotfiles,
						StreamWriteIdleTimeout: cfg.StreamWriteIdleTimeout,
					}
					if static.ServeStaticErrorDocument(w, r, staticRoot, rel404, fi404, http.StatusNotFound, "custom-404", errOpts) {
						return
					}
				}
			}
		}
		httpx.WriteNotFoundWithPolicy(w, r, headerPolicy, foldedPath)
	}

	makeServeOpts := func(foldedPath, clientIP string) static.ServeOptions {
		return static.ServeOptions{
			EnableCORS:             cfg.EnableCORS,
			HeaderPolicy:           headerPolicy,
			FoldedPath:             foldedPath,
			ClientIP:               clientIP,
			SiteNotFound:           writeSiteNotFound,
			EnableCompression:      cfg.EnableCompression,
			AllowDotfiles:          cfg.AllowDotfiles,
			StreamWriteIdleTimeout: cfg.StreamWriteIdleTimeout,
		}
	}

	serveWatchHTML := func(w http.ResponseWriter, r *http.Request, htmlFile *os.File, foldedPath, clientIP string) {
		rawBytes, readErr := io.ReadAll(htmlFile)
		if readErr != nil {
			writeSiteNotFound(w, r, foldedPath, clientIP)
			return
		}
		rawBytes = renderWatchHTMLBytes(rawBytes)
		hdr := w.Header()
		headerPolicy.Apply(hdr, r, foldedPath, false)
		hdr.Set("Content-Type", "text/html; charset=utf-8")
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("Content-Length", strconv.Itoa(len(rawBytes)))
		httpx.SetNote(w, "watch-html")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(rawBytes)
		}
	}

	gate := &ingress.IngressGate{
		EnableCORS:    cfg.EnableCORS,
		HeaderPolicy:  headerPolicy,
		ProxyPrefixes: sp.ProxyPrefixes,
		TrustProxy:    cfg.TrustProxy,
		TrustedNets:   sp.TrustedNets,
		Limiter:       limiter,
		ConnLimiter:   connLimiter,
		IPACL:         sp.IPACL,
		AuthGuard:     sp.AuthGuard,
		Rewrites:      sp.Rewrites,
	}

	writeCleanURLAuthDenied := func(w http.ResponseWriter, r *http.Request, foldedHTML string, dec ingress.AuthDecision) {
		headerPolicy.Apply(w.Header(), r, foldedHTML, false)
		w.Header().Set("Cache-Control", "no-store")
		if dec.TooManyRequests {
			retry := dec.RetryAfterSecs
			if retry < 1 {
				retry = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			httpx.SetNote(w, "429-auth-throttle")
			http.Error(w, "429 too many authentication attempts", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="zerven", charset="UTF-8"`)
		httpx.SetNote(w, "401-basic-auth")
		http.Error(w, "401 unauthorized", http.StatusUnauthorized)
	}

	serveHTMLFileEntry := func(w http.ResponseWriter, r *http.Request, rel string, fi fs.FileInfo, cacheCtrl, extraNote, foldedPath, clientIP string, serveOpts static.ServeOptions) {
		if cfg.Watch {
			if f, openedFi, ok := static.OpenSameInodeInRoot(staticRoot, rel, fi); ok && openedFi.Mode().IsRegular() {
				defer func() { _ = f.Close() }()
				if extraNote != "" {
					httpx.SetNote(w, extraNote)
				}
				serveWatchHTML(w, r, f, foldedPath, clientIP)
				return
			}
			writeSiteNotFound(w, r, foldedPath, clientIP)
			return
		}
		if envBundle != nil && envBundle.ServeHTMLWithinRoot(w, r, staticRoot, rel, fi, cacheCtrl, http.StatusOK, extraNote, headerPolicy, foldedPath, cfg.EnableCompression) {
			return
		}
		if extraNote != "" {
			httpx.SetNote(w, extraNote)
		}
		if assetCache != nil {
			assetCache.PopulateAndServe(w, r, staticRoot, "/"+strings.TrimPrefix(rel, "/"), rel, fi, cacheCtrl, serveOpts)
			return
		}
		static.ServeStaticFile(w, r, staticRoot, nil, rel, fi, cacheCtrl, serveOpts)
	}

	authorizeResolvedStaticTarget := func(w http.ResponseWriter, r *http.Request, targetCP ingress.CanonicalPath, clientIP string) (string, bool) {
		foldedTarget := ingress.FoldPathForScopeMatch(targetCP.Clean())
		if sp.IPACL != nil && !sp.IPACL.Allows(targetCP, clientIP) {
			headerPolicy.Apply(w.Header(), r, foldedTarget, false)
			w.Header().Set("Cache-Control", "no-store")
			httpx.SetNote(w, "403-ip-acl")
			http.Error(w, "403 forbidden", http.StatusForbidden)
			return foldedTarget, true
		}
		if sp.AuthGuard != nil {
			dec := sp.AuthGuard.AuthorizeIngress(r, targetCP, clientIP)
			if !dec.Authorized {
				writeCleanURLAuthDenied(w, r, foldedTarget, dec)
				return foldedTarget, true
			}
			if dec.MatchedScope && dec.User != "" {
				httpx.SetAccessIdentity(w, "", "", dec.User)
			}
		}
		return foldedTarget, false
	}

	tryServeCleanHTML := func(w http.ResponseWriter, r *http.Request, cp ingress.CanonicalPath, clientIP string) bool {
		clean := cp.Clean()
		if clean == "/" || cp.HasTrailingSlash() || path.Ext(clean) != "" {
			return false
		}
		htmlCP := ingress.CleanPath(clean + ".html")
		if !cfg.AllowDotfiles && ingress.IsBlockedDotPath(htmlCP) {
			return false
		}
		htmlRel, htmlFi, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, htmlCP)
		if !ok {
			return false
		}
		foldedHTML, denied := authorizeResolvedStaticTarget(w, r, htmlCP, clientIP)
		if denied {
			return true
		}
		serveHTMLFileEntry(w, r, htmlRel, htmlFi, "no-cache", "clean-html", foldedHTML, clientIP, makeServeOpts(foldedHTML, clientIP))
		return true
	}

	sr := &ServerRuntime{
		siteLabel:   siteLabel,
		topPolicy:   headerPolicy,
		quiet:       cfg.Quiet,
		logFormat:   cfg.LogFormat,
		limiter:     limiter,
		connLimiter: connLimiter,
		assetCache:  assetCache,
		pools:       pools,
		watcher:     watcher,
		staticRoot:  staticRoot,
	}

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sr.activeInFlight.Add(1)
		defer sr.activeInFlight.Add(-1)

		if sp.SuppressHSTS || cfg.HTTPS {
			r = httpx.WithSuppressedHSTS(r)
		}
		ing, handled := gate.Admit(w, r)
		if handled {
			return
		}
		defer ing.Release()

		cp := ing.Path
		cleanPath := cp.Clean()
		foldedPath := ing.FoldedPath
		if foldedPath == "" {
			foldedPath = ingress.FoldPathForScopeMatch(cleanPath)
		}
		clientIP := ing.Client.ClientIP

		if enableMetrics && cleanPath == "/metrics" {
			serveMetricsIfAuthorized(w, r, headerPolicy, mctx, clientIP, ing.ConsumedBasicAuth)
			return
		}

		for _, pool := range pools {
			if pool.MatchesCanonical(cp) {
				pool.ServeIngress(w, ing)
				return
			}
		}

		if r.Method == http.MethodOptions && headerPolicy.CORSActiveFor(foldedPath) {
			headerPolicy.WriteCORSPreflight(w, r, foldedPath, false)
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			headerPolicy.Apply(w.Header(), r, foldedPath, false)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if cleanPath == "/healthz" {
			httpx.WriteHealthzOKWithPolicy(w, r, headerPolicy)
			return
		}

		if cleanPath == static.LiveReloadEndpoint && watcher != nil {
			watcher.ServeSSEWithPolicy(w, r, headerPolicy)
			return
		}

		if cleanPath == "/__env.js" && envBundle != nil && envBundle.JSAsset != nil {
			envBundle.JSAsset.ServeHTTPWithPolicy(w, r, headerPolicy, foldedPath, cfg.EnableCompression)
			return
		}

		if (cleanPath == "/" || cleanPath == "/index.html") && envBundle != nil && envBundle.RootIndex != nil && !cfg.Watch {
			effFolded := foldedPath
			if cleanPath == "/" {
				var denied bool
				effFolded, denied = authorizeResolvedStaticTarget(w, r, rootIndexCanonicalPath, clientIP)
				if denied {
					return
				}
			}
			envBundle.RootIndex.ServeHTTPWithPolicy(w, r, headerPolicy, effFolded, cfg.EnableCompression)
			return
		}

		if (cfg.SPAMode && apiRoutePrefix.Matches(cp)) || !hasStaticRoot {
			httpx.WriteNotFoundWithPolicy(w, r, headerPolicy, foldedPath)
			return
		}

		if !cfg.AllowDotfiles && ingress.IsBlockedDotPath(cp) {
			writeSiteNotFound(w, r, foldedPath, clientIP)
			return
		}

		serveOpts := makeServeOpts(foldedPath, clientIP)

		if ingress.MatchesAnyRoutePrefix(cp, sp.ImmutablePrefixes) {
			if assetCache != nil {
				if assetCache.ServeCachedOrDisk(w, r, staticRoot, cp, "public, max-age=31536000, immutable", serveOpts) {
					return
				}
			} else if rel, fi, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, cp); ok {
				static.ServeStaticFile(w, r, staticRoot, nil, rel, fi, "public, max-age=31536000, immutable", serveOpts)
				return
			}
			writeSiteNotFound(w, r, foldedPath, clientIP)
			return
		}

		if assetCache != nil && !cp.HasTrailingSlash() {
			lower := strings.ToLower(cleanPath)
			isHTML := strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")
			if !isHTML || envBundle == nil {
				cc := "public, max-age=3600"
				if isHTML || strings.HasSuffix(lower, "/version.json") {
					cc = "no-cache"
				}
				if cleanPath == "/version.json" {
					cc = "no-store"
				}
				if assetCache.TryServeHit(w, r, staticRoot, cp, cc, serveOpts) {
					return
				}
			}
		}

		if rel, fi, ok := static.StatWithinRoot(staticRoot, rootReal, cp); ok {
			if fi.Mode().IsRegular() {
				lower := strings.ToLower(cleanPath)
				isHTML := strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")
				if isHTML {
					serveHTMLFileEntry(w, r, rel, fi, "no-cache", "", foldedPath, clientIP, serveOpts)
					return
				}
				cc := "public, max-age=3600"
				if strings.HasSuffix(lower, "/version.json") {
					cc = "no-cache"
				}
				if cleanPath == "/version.json" {
					cc = "no-store"
				}
				if assetCache != nil {
					assetCache.PopulateAndServe(w, r, staticRoot, cleanPath, rel, fi, cc, serveOpts)
					return
				}
				static.ServeStaticFile(w, r, staticRoot, nil, rel, fi, cc, serveOpts)
				return
			}
			if fi.IsDir() {
				indexCP := ingress.CleanPath(path.Join(cleanPath, "index.html"))
				idxRel, idxFi, hasIdx := static.StatRegularFileWithinRoot(staticRoot, rootReal, indexCP)
				if cleanPath != "/" && !cp.HasTrailingSlash() {
					// Next.js / Astro / VitePress sibling layout (`out/blog.html` + `out/blog/post.html` without `out/blog/index.html`):
					// serve `blog.html` directly instead of redirecting `301 -> /blog/` into a missing directory index.
					if !hasIdx && !cfg.DirListing && tryServeCleanHTML(w, r, cp, clientIP) {
						return
					}
					target := cleanPath + "/"
					httpx.SetNote(w, fmt.Sprintf("redirect:%d->%s", http.StatusMovedPermanently, target))
					if r.URL.RawQuery != "" {
						target += "?" + r.URL.RawQuery
					}
					headerPolicy.Apply(w.Header(), r, foldedPath, true)
					w.Header().Set("Location", target)
					w.WriteHeader(http.StatusMovedPermanently)
					return
				}
				if hasIdx {
					foldedIdx, denied := authorizeResolvedStaticTarget(w, r, indexCP, clientIP)
					if denied {
						return
					}
					serveHTMLFileEntry(w, r, idxRel, idxFi, "no-cache", "", foldedIdx, clientIP, makeServeOpts(foldedIdx, clientIP))
					return
				}
				if cfg.DirListing {
					if dirFile, openedFi, ok := static.OpenSameInodeInRoot(staticRoot, rel, fi); ok && openedFi.IsDir() {
						defer func() { _ = dirFile.Close() }()
						static.RenderDirectoryListingWithPolicy(w, r, dirFile, cp, headerPolicy, cfg.AllowDotfiles, func(w http.ResponseWriter, r *http.Request) {
							writeSiteNotFound(w, r, foldedPath, clientIP)
						})
						return
					}
				}
			}
		}

		if tryServeCleanHTML(w, r, cp, clientIP) {
			return
		}

		if cfg.SPAMode && !static.IsNonHTMLStaticAssetPath(cp) {
			foldedSPA, denied := authorizeResolvedStaticTarget(w, r, rootIndexCanonicalPath, clientIP)
			if denied {
				return
			}
			spaServeOpts := makeServeOpts(foldedSPA, clientIP)
			if cfg.Watch {
				if idxFile, _, _, ok := static.OpenRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
					defer func() { _ = idxFile.Close() }()
					httpx.SetNote(w, "spa-fallback")
					serveWatchHTML(w, r, idxFile, foldedSPA, clientIP)
					return
				}
			}
			if envBundle != nil && envBundle.RootIndex != nil {
				httpx.SetNote(w, "spa-fallback")
				envBundle.RootIndex.ServeHTTPWithPolicy(w, r, headerPolicy, foldedSPA, cfg.EnableCompression)
				return
			}
			if assetCache != nil {
				httpx.SetNote(w, "spa-fallback")
				if assetCache.ServeCachedOrDisk(w, r, staticRoot, rootIndexCanonicalPath, "no-cache", spaServeOpts) {
					return
				}
			} else if idxRel, idxFi, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
				httpx.SetNote(w, "spa-fallback")
				static.ServeStaticFile(w, r, staticRoot, nil, idxRel, idxFi, "no-cache", spaServeOpts)
				return
			}
		}

		writeSiteNotFound(w, r, foldedPath, clientIP)
	})

	var col *httpx.MetricsCollector
	if mctx != nil {
		col = mctx.collector
	}
	idResolver := makeIdentityResolver(cfg.TrustProxy, sp.TrustedNets)
	sr.identityResolver = idResolver
	sr.Handler = httpx.WrapAccessLoggerWithMetrics(core, cfg.Quiet, cfg.LogFormat, idResolver, col)

	return sr, nil
}
