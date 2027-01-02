package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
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
	apiRoutePrefix         = ingress.MustRoutePrefix("/api")
)

// ServerRuntime manages the HTTP handler and background resources for a single site or multi-vhost router.
type ServerRuntime struct {
	Handler    http.Handler
	drainMu    sync.Mutex
	draining   bool
	inflight   int64
	drainCond  *sync.Cond
	limiter    *ingress.RateLimiter
	pools      []*proxy.UpstreamPool
	watcher    *static.FileWatcher
	staticRoot *os.Root
	children   []*ServerRuntime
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

// NewServerRuntime compiles cfg via config.CompileServerPlan (the exact same compiler used by
// `zerven validate`) and materializes the live HTTP handler and runtime resources.
func NewServerRuntime(cfg config.Config) (*ServerRuntime, error) {
	plan, _, err := config.CompileServerPlan(cfg, true)
	if err != nil {
		return nil, err
	}
	if plan.IsVHost {
		return buildVHostRuntimeFromPlan(plan)
	}
	return buildSiteRuntimeFromPlan(plan.Single)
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

func buildVHostRuntimeFromPlan(plan *config.ServerPlan) (*ServerRuntime, error) {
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
		rt, err := buildSiteRuntimeFromPlan(ns.Plan)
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
		rt, err := buildSiteRuntimeFromPlan(plan.Fallback)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("default site: %w", err)
		}
		fallback = rt
		children = append(children, rt)
	}

	unmatchedHandler := httpx.WrapAccessLogger(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		folded := ingress.FoldPathForScopeMatch(cp.Clean())
		topPolicy.Apply(w.Header(), r, folded, false)
		w.Header().Set("Cache-Control", "no-store")
		httpx.SetNote(w, "421-unconfigured-host")
		http.Error(w, "421 misdirected request (unconfigured host)", http.StatusMisdirectedRequest)
	}), cfg.Quiet, cfg.LogFormat, makeIdentityResolver(cfg.TrustProxy, plan.TrustedNets))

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

	return &ServerRuntime{
		Handler:  router,
		children: children,
	}, nil
}

func buildSiteRuntimeFromPlan(sp *config.SitePlan) (*ServerRuntime, error) {
	cfg := sp.Cfg
	hasStaticRoot := sp.HasStaticRoot
	rootReal := sp.RootReal
	headerPolicy := sp.HeaderPolicy.Effective()

	var staticRoot *os.Root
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
	}

	pools, err := proxy.ParseProxyPools(cfg.ProxyRules, cfg.LBStrategy, cfg.LBHealthPath, cfg.LBHealthInterval, cfg.DebugHeaders, cfg.TrustProxy, cfg.ProxyStrip, func(up *proxy.UpstreamPool) {
		up.HeaderPolicy = headerPolicy
		up.TrustedNets = sp.TrustedNets
		up.MaxBodyBytes = cfg.MaxBodyBytes
		up.MaxBodyBytesUnlimited = cfg.MaxBodyBytesUnlimited
		up.WriteIdleTimeout = cfg.StreamWriteIdleTimeout
		up.ReadIdleTimeout = cfg.StreamReadIdleTimeout
	})
	if err != nil {
		closeStaticRoot()
		return nil, err
	}

	limiter := ingress.NewRateLimiter(cfg.RatePerSec, cfg.RateBurst, cfg.TrustProxy, sp.TrustedNets...)

	var envJSAsset *static.InMemoryAsset
	var envIndexAsset *static.InMemoryAsset
	var inlineEnvScriptTag string
	if strings.TrimSpace(cfg.EnvPrefix) != "" {
		envSource := cfg.Environ
		if envSource == nil {
			envSource = os.Environ()
		}
		pubEnv := static.CollectPublicEnvWithLog(cfg.EnvPrefix, envSource, !cfg.Quiet)
		var rawIndexHTML []byte
		var hasIndexHTML bool
		if hasStaticRoot {
			if idxFile, _, _, ok := static.OpenRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
				if b, readErr := io.ReadAll(idxFile); readErr == nil {
					rawIndexHTML = b
					hasIndexHTML = true
				}
				_ = idxFile.Close()
			}
		}
		var envErr error
		envJSAsset, envIndexAsset, envErr = static.BuildRuntimeEnvBundleFromHTML(rawIndexHTML, hasIndexHTML, cfg.EnvGlobal, pubEnv)
		if envErr != nil {
			closeStaticRoot()
			limiter.Close()
			for _, p := range pools {
				p.Close()
			}
			return nil, envErr
		}
		if envJSAsset != nil {
			inlineEnvScriptTag = "<script>" + strings.TrimSpace(string(envJSAsset.Raw)) + "</script>"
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
			NotFoundHandler:        func(w http.ResponseWriter, r *http.Request) { writeSiteNotFound(w, r, foldedPath, clientIP) },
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
		AuthGuard:     sp.AuthGuard,
		Rewrites:      sp.Rewrites,
	}

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.HTTPS {
			r = httpx.WithSuppressedHSTS(r)
		}
		ing, handled := gate.Admit(w, r)
		if handled {
			return
		}

		cp := ing.Path
		cleanPath := cp.Clean()
		foldedPath := ing.FoldedPath
		if foldedPath == "" {
			foldedPath = ingress.FoldPathForScopeMatch(cleanPath)
		}
		clientIP := ing.Client.ClientIP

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

		if cleanPath == "/__env.js" && envJSAsset != nil {
			envJSAsset.ServeHTTPWithPolicy(w, r, headerPolicy, foldedPath, cfg.EnableCompression)
			return
		}

		if (cleanPath == "/" || cleanPath == "/index.html") && envIndexAsset != nil && !cfg.Watch {
			envIndexAsset.ServeHTTPWithPolicy(w, r, headerPolicy, foldedPath, cfg.EnableCompression)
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
			if rel, fi, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, cp); ok {
				static.ServeStaticFile(w, r, staticRoot, nil, rel, fi, "public, max-age=31536000, immutable", serveOpts)
				return
			}
			writeSiteNotFound(w, r, foldedPath, clientIP)
			return
		}

		if rel, fi, ok := static.StatWithinRoot(staticRoot, rootReal, cp); ok {
			if fi.Mode().IsRegular() {
				lower := strings.ToLower(cleanPath)
				if cfg.Watch && (strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")) {
					if f, openedFi, ok := static.OpenSameInodeInRoot(staticRoot, rel, fi); ok && openedFi.Mode().IsRegular() {
						defer func() { _ = f.Close() }()
						serveWatchHTML(w, r, f, foldedPath, clientIP)
						return
					}
					writeSiteNotFound(w, r, foldedPath, clientIP)
					return
				}
				cc := "public, max-age=3600"
				if strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, "/version.json") {
					cc = "no-cache"
				}
				if cleanPath == "/version.json" {
					cc = "no-store"
				}
				static.ServeStaticFile(w, r, staticRoot, nil, rel, fi, cc, serveOpts)
				return
			}
			if fi.IsDir() {
				if cleanPath != "/" && !cp.HasTrailingSlash() {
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
				indexCP := ingress.CleanPath(path.Join(cleanPath, "index.html"))
				if cfg.Watch {
					if idxFile, _, _, hasIdx := static.OpenRegularFileWithinRoot(staticRoot, rootReal, indexCP); hasIdx {
						defer func() { _ = idxFile.Close() }()
						serveWatchHTML(w, r, idxFile, foldedPath, clientIP)
						return
					}
				} else if idxRel, idxFi, hasIdx := static.StatRegularFileWithinRoot(staticRoot, rootReal, indexCP); hasIdx {
					static.ServeStaticFile(w, r, staticRoot, nil, idxRel, idxFi, "no-cache", serveOpts)
					return
				}
				if cfg.DirListing {
					if dirFile, openedFi, ok := static.OpenSameInodeInRoot(staticRoot, rel, fi); ok && openedFi.IsDir() {
						defer func() { _ = dirFile.Close() }()
						static.RenderDirectoryListingWithPolicy(w, r, dirFile, cp, headerPolicy, cfg.AllowDotfiles, serveOpts.NotFoundHandler)
						return
					}
				}
			}
		}

		if cfg.SPAMode && !static.IsNonHTMLStaticAssetPath(cp) {
			if cfg.Watch {
				if idxFile, _, _, ok := static.OpenRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
					defer func() { _ = idxFile.Close() }()
					httpx.SetNote(w, "spa-fallback")
					serveWatchHTML(w, r, idxFile, foldedPath, clientIP)
					return
				}
			}
			if envIndexAsset != nil {
				httpx.SetNote(w, "spa-fallback")
				envIndexAsset.ServeHTTPWithPolicy(w, r, headerPolicy, foldedPath, cfg.EnableCompression)
				return
			}
			if idxRel, idxFi, ok := static.StatRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
				httpx.SetNote(w, "spa-fallback")
				static.ServeStaticFile(w, r, staticRoot, nil, idxRel, idxFi, "no-cache", serveOpts)
				return
			}
		}

		writeSiteNotFound(w, r, foldedPath, clientIP)
	})

	handler := httpx.WrapAccessLogger(core, cfg.Quiet, cfg.LogFormat, makeIdentityResolver(cfg.TrustProxy, sp.TrustedNets))

	return &ServerRuntime{
		Handler:    handler,
		limiter:    limiter,
		pools:      pools,
		watcher:    watcher,
		staticRoot: staticRoot,
	}, nil
}
