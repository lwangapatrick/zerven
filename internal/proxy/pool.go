package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
)

const (
	// DefaultProxyMaxBodyBytes is the 10 MiB secure default cap on reverse-proxied request bodies.
	DefaultProxyMaxBodyBytes int64 = 10 << 20
	// DefaultProxyResponseHeaderTimeout is the default 60s timeout waiting for an upstream's first response header.
	DefaultProxyResponseHeaderTimeout = 60 * time.Second
	defaultPassiveDeadCooldown        = 10 * time.Second
	defaultPassiveMaxFails            = 2
)

var errRetryUpstream5xx = errors.New("upstream returned retryable 502/503/504")

// BackendMetricsSnapshot reports lock-free per-backend health and request counters for Prometheus /metrics.
type BackendMetricsSnapshot struct {
	Prefix        string
	Backend       string
	Healthy       bool
	InFlight      int64
	RequestsTotal uint64
	FailuresTotal uint64
}

// GatewayErrorWriter renders an optional custom HTML error page (e.g. /50x.html) when an upstream gateway fails.
type GatewayErrorWriter func(w http.ResponseWriter, r *http.Request, status int, foldedPath, clientIP, note, plainMsg string) bool

type upstreamNode struct {
	target        *url.URL
	label         string
	isUnix        bool
	weight        int64
	backup        bool
	currentWeight int64 // guarded by UpstreamPool.swrrMu
	healthOK      atomic.Bool
	deadUntilNano atomic.Int64
	consecFails   atomic.Int32
	warned404     atomic.Bool
	inflight      atomic.Int64
	requestsTotal atomic.Uint64
	failuresTotal atomic.Uint64
	proxy         *httputil.ReverseProxy
}

func (n *upstreamNode) isHealthy(nowNano int64) bool {
	return n.healthOK.Load() && nowNano >= n.deadUntilNano.Load()
}

// UpstreamPool routes a canonicalized RoutePrefix across 1..N upstream HTTP/HTTPS backends.
type UpstreamPool struct {
	Prefix                string
	RoutePrefix           ingress.RoutePrefix
	StripPrefix           bool
	Strategy              string
	HealthPath            string
	HealthInterval        time.Duration
	PassiveCooldown       time.Duration
	PassiveMaxFails       int
	ResponseHeaderTimeout time.Duration
	WriteIdleTimeout      time.Duration
	ReadIdleTimeout       time.Duration
	DebugHeaders          bool
	EnableCompression     bool
	HeaderPolicy          *httpx.HeaderPolicy
	GatewayError          GatewayErrorWriter
	TrustProxy            bool
	TrustedNets           []*net.IPNet
	MaxBodyBytes          int64
	MaxBodyBytesUnlimited bool
	transport             *http.Transport
	nodes                 []*upstreamNode
	primaryHashRing       []*upstreamNode
	backupHashRing        []*upstreamNode
	hasCustomWeights      bool
	hasBackupNodes        bool
	swrrMu                sync.Mutex
	rrCounter             atomic.Uint64
	stopCh                chan struct{}
}

type retrySignalKey struct{}
type ingressContextKey struct{}
type clientBodyErrKey struct{}

type clientBodyErrorTracker struct {
	io.ReadCloser
	failed *atomic.Bool
}

func (c *clientBodyErrorTracker) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		c.failed.Store(true)
	}
	return n, err
}

// FormatRedactedUpstreamLabel renders strictly `scheme://host[:port]`, omitting userinfo, path, query, and fragments.
func FormatRedactedUpstreamLabel(u *url.URL) string {
	if u == nil {
		return ""
	}
	return (&url.URL{
		Scheme: strings.ToLower(u.Scheme),
		Host:   u.Host,
	}).String()
}

type responseStartedTracker struct {
	http.ResponseWriter
	started bool
}

func (rst *responseStartedTracker) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		rst.ResponseWriter.WriteHeader(code)
		return
	}
	rst.started = true
	rst.ResponseWriter.WriteHeader(code)
}

func (rst *responseStartedTracker) Write(b []byte) (int, error) {
	rst.started = true
	return rst.ResponseWriter.Write(b)
}

func (rst *responseStartedTracker) Flush() {
	if f, ok := rst.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (rst *responseStartedTracker) Unwrap() http.ResponseWriter {
	return rst.ResponseWriter
}

func newPooledUpstreamTransport(headerTimeout time.Duration, unixDialMap map[string]string) *http.Transport {
	if headerTimeout <= 0 {
		headerTimeout = DefaultProxyResponseHeaderTimeout
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dialCtx := dialer.DialContext
	if len(unixDialMap) > 0 {
		dialCtx = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if sockPath, ok := unixDialMap[addr]; ok {
				return dialer.DialContext(ctx, "unix", sockPath)
			}
			return dialer.DialContext(ctx, network, addr)
		}
	}
	return &http.Transport{
		DialContext:           dialCtx,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func joinUpstreamBaseAndRest(basePath, restPath string) string {
	if basePath == "" || basePath == "/" {
		if restPath == "" || !strings.HasPrefix(restPath, "/") {
			return "/" + restPath
		}
		return restPath
	}
	cleanBase := strings.TrimRight(basePath, "/")
	if restPath == "" || restPath == "/" {
		if strings.HasSuffix(basePath, "/") {
			return cleanBase + "/"
		}
		return cleanBase
	}
	return cleanBase + "/" + strings.TrimLeft(restPath, "/")
}

func headerHasToken(h http.Header, key, want string) bool {
	for _, line := range h.Values(key) {
		for _, part := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

// IsWebSocketUpgradeRequest permits protocol upgrades strictly for RFC 6455 WebSocket handshakes.
func IsWebSocketUpgradeRequest(r *http.Request) bool {
	return r != nil &&
		headerHasToken(r.Header, "Connection", "upgrade") &&
		headerHasToken(r.Header, "Upgrade", "websocket")
}

func stripNonWebSocketUpgradeHeaders(h http.Header) {
	h.Del("Upgrade")
	h.Del("HTTP2-Settings")
	lines := h.Values("Connection")
	if len(lines) == 0 {
		return
	}
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" || strings.EqualFold(tok, "upgrade") || strings.EqualFold(tok, "http2-settings") {
				continue
			}
			kept = append(kept, tok)
		}
	}
	if len(kept) == 0 {
		h.Del("Connection")
	} else {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

func (p *UpstreamPool) MatchesCanonical(cp ingress.CanonicalPath) bool {
	return p.RoutePrefix.Matches(cp)
}

func (p *UpstreamPool) Matches(rawPath string) bool {
	cp, err := ingress.ParseCanonicalPath(rawPath, "")
	if err != nil {
		return false
	}
	return p.MatchesCanonical(cp)
}

func (p *UpstreamPool) effectiveMaxBodyBytes() int64 {
	if p.MaxBodyBytesUnlimited {
		return 0
	}
	if p.MaxBodyBytes > 0 {
		return p.MaxBodyBytes
	}
	return DefaultProxyMaxBodyBytes
}

func (p *UpstreamPool) effectivePassiveCooldown() time.Duration {
	if p.PassiveCooldown > 0 {
		return p.PassiveCooldown
	}
	return defaultPassiveDeadCooldown
}

func (p *UpstreamPool) effectivePassiveMaxFails() int32 {
	if p.PassiveMaxFails > 0 {
		return int32(p.PassiveMaxFails)
	}
	return defaultPassiveMaxFails
}

// MetricsSnapshots returns a point-in-time lock-free snapshot of all backend nodes in p.
func (p *UpstreamPool) MetricsSnapshots() []BackendMetricsSnapshot {
	if p == nil || len(p.nodes) == 0 {
		return nil
	}
	nowNano := time.Now().UnixNano()
	out := make([]BackendMetricsSnapshot, 0, len(p.nodes))
	for _, n := range p.nodes {
		out = append(out, BackendMetricsSnapshot{
			Prefix:        p.Prefix,
			Backend:       n.label,
			Healthy:       n.isHealthy(nowNano),
			InFlight:      n.inflight.Load(),
			RequestsTotal: n.requestsTotal.Load(),
			FailuresTotal: n.failuresTotal.Load(),
		})
	}
	return out
}

func (p *UpstreamPool) writeGatewayFailure(w http.ResponseWriter, r *http.Request, ing *ingress.IngressRequest, status int, note, plainMsg string) {
	folded := "/"
	clientIP := ""
	if ing != nil {
		if ing.FoldedPath != "" {
			folded = ing.FoldedPath
		}
		clientIP = ing.Client.ClientIP
	}
	if p.GatewayError != nil && httpx.ClientPrefersHTML(r) {
		if p.GatewayError(w, r, status, folded, clientIP, note, plainMsg) {
			return
		}
	}
	if p.HeaderPolicy != nil {
		p.HeaderPolicy.Apply(w.Header(), r, folded, false)
	}
	w.Header().Set("Cache-Control", "no-store")
	if note != "" {
		httpx.SetNote(w, note)
	}
	http.Error(w, plainMsg, status)
}

func (p *UpstreamPool) effectiveResponseHeaderTimeout() time.Duration {
	if p.ResponseHeaderTimeout > 0 {
		return p.ResponseHeaderTimeout
	}
	return DefaultProxyResponseHeaderTimeout
}

func (p *UpstreamPool) effectiveWriteIdleTimeout() time.Duration {
	if p.WriteIdleTimeout > 0 {
		return p.WriteIdleTimeout
	}
	return httpx.DefaultWriteIdleTimeout
}

func (p *UpstreamPool) effectiveReadIdleTimeout() time.Duration {
	if p.ReadIdleTimeout > 0 {
		return p.ReadIdleTimeout
	}
	return httpx.DefaultReadIdleTimeout
}

// InspectProxySpecsWithPrefixes validates proxy specifications without opening transports
// or health loops, returning the canonicalized RoutePrefixes in declaration order.
func InspectProxySpecsWithPrefixes(scope string, specs []string, strategy string) ([]ingress.RoutePrefix, []string, error) {
	st := strings.ToLower(strings.TrimSpace(strategy))
	if st != "" && st != "round-robin" && st != "least-conn" && st != "ip-hash" {
		return nil, nil, fmt.Errorf("%sunsupported -lb-strategy %q (expected round-robin, least-conn, or ip-hash)", scope, strategy)
	}
	var prefixes []ingress.RoutePrefix
	var warnings []string
	for _, rawSpec := range specs {
		spec := strings.TrimSpace(rawSpec)
		if spec == "" {
			continue
		}
		if strings.HasPrefix(spec, "strip:") {
			spec = strings.TrimSpace(strings.TrimPrefix(spec, "strip:"))
		}
		eq := strings.IndexByte(spec, '=')
		if eq <= 0 {
			return nil, nil, fmt.Errorf("%sinvalid -proxy rule %q (expected [strip:]/prefix/=http://host1:port[,http://host2:port])", scope, rawSpec)
		}
		prefix := strings.TrimSpace(spec[:eq])
		rp, pErr := ingress.ParseRoutePrefix(prefix)
		if pErr != nil {
			return nil, nil, fmt.Errorf("%sproxy prefix %q: %w", scope, prefix, pErr)
		}
		targets := strings.Split(spec[eq+1:], ",")
		count := 0
		primaryCount := 0
		for _, rawTarget := range targets {
			rawTarget = strings.TrimSpace(rawTarget)
			if rawTarget == "" {
				continue
			}
			ut, err := ParseUpstreamTarget(rawTarget, count)
			if err != nil {
				return nil, nil, fmt.Errorf("%sinvalid proxy upstream %q for prefix %q (%v)", scope, rawTarget, rp.Clean(), err)
			}
			if !ut.Backup {
				primaryCount++
			}
			if ut.HasUser {
				warnings = append(warnings, fmt.Sprintf("%sproxy %q upstream %s embeds URL userinfo credentials; prefer upstream service tokens or mTLS", scope, rp.Clean(), ut.Label))
			}
			if ut.HasQuery {
				warnings = append(warnings, fmt.Sprintf("%sproxy %q upstream %s includes a static query/fragment component", scope, rp.Clean(), ut.Label))
			}
			count++
		}
		if count == 0 {
			return nil, nil, fmt.Errorf("%sproxy rule for %q has no upstream URLs", scope, rp.Clean())
		}
		if primaryCount == 0 {
			return nil, nil, fmt.Errorf("%sproxy rule for %q marks all upstream backends as ';backup' (at least one primary backend is required)", scope, rp.Clean())
		}
		prefixes = append(prefixes, rp)
	}
	return prefixes, warnings, nil
}

// InspectProxySpecsPure validates proxy specifications without opening transports or health loops.
func InspectProxySpecsPure(scope string, specs []string, strategy string) ([]string, error) {
	_, warnings, err := InspectProxySpecsWithPrefixes(scope, specs, strategy)
	return warnings, err
}

func NewUpstreamPool(prefix string, rawTargets []string, strategy, healthPath string, healthInterval time.Duration, debugHeaders, trustProxy, stripPrefix bool, extraOpts ...func(*UpstreamPool)) (*UpstreamPool, error) {
	rpPrefix, pErr := ingress.ParseRoutePrefix(prefix)
	if pErr != nil {
		return nil, fmt.Errorf("proxy prefix %q: %w", prefix, pErr)
	}
	strategy = strings.ToLower(strings.TrimSpace(strategy))
	if strategy == "" {
		strategy = "round-robin"
	}
	if strategy != "round-robin" && strategy != "least-conn" && strategy != "ip-hash" {
		return nil, fmt.Errorf("unsupported -lb-strategy %q (expected round-robin, least-conn, or ip-hash)", strategy)
	}

	pool := &UpstreamPool{
		Prefix:          rpPrefix.Clean(),
		RoutePrefix:     rpPrefix,
		StripPrefix:     stripPrefix,
		Strategy:        strategy,
		HealthPath:      strings.TrimSpace(healthPath),
		HealthInterval:  healthInterval,
		PassiveCooldown: defaultPassiveDeadCooldown,
		DebugHeaders:    debugHeaders,
		TrustProxy:      trustProxy,
		stopCh:          make(chan struct{}),
	}
	for _, fn := range extraOpts {
		fn(pool)
	}

	var parsedTargets []ParsedUpstreamTarget
	unixDialMap := make(map[string]string)
	primaryCount := 0
	for _, raw := range rawTargets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ut, err := ParseUpstreamTarget(raw, len(parsedTargets))
		if err != nil {
			return nil, fmt.Errorf("invalid proxy upstream %q for prefix %q (%v)", raw, prefix, err)
		}
		if ut.IsUnix {
			unixDialMap[ut.DialKey] = ut.SocketPath
		}
		if ut.Weight > 1 {
			pool.hasCustomWeights = true
		}
		if ut.Backup {
			pool.hasBackupNodes = true
		} else {
			primaryCount++
		}
		parsedTargets = append(parsedTargets, ut)
	}
	if len(parsedTargets) == 0 {
		return nil, fmt.Errorf("proxy rule for %q has no upstream URLs", prefix)
	}
	if primaryCount == 0 {
		return nil, fmt.Errorf("proxy rule for %q marks all upstream backends as ';backup' (at least one primary backend is required)", prefix)
	}

	tr := newPooledUpstreamTransport(pool.effectiveResponseHeaderTimeout(), unixDialMap)
	pool.transport = tr

	for _, ut := range parsedTargets {
		targetURL := ut.TargetURL
		isUnixTarget := ut.IsUnix
		node := &upstreamNode{
			target: targetURL,
			label:  ut.Label,
			isUnix: isUnixTarget,
			weight: int64(ut.Weight),
			backup: ut.Backup,
		}
		node.healthOK.Store(true)

		rp := &httputil.ReverseProxy{
			Transport:     tr,
			FlushInterval: -1,
			Rewrite: func(pr *httputil.ProxyRequest) {
				inReq := pr.In
				outReq := pr.Out
				ing, _ := inReq.Context().Value(ingressContextKey{}).(*ingress.IngressRequest)
				var clientID ingress.ClientIdentity
				var reqCP ingress.CanonicalPath
				var reqID string
				consumedAuth := false
				if ing != nil {
					clientID = ing.Client
					reqCP = ing.Path
					reqID = ing.RequestID
					consumedAuth = ing.ConsumedBasicAuth
				} else {
					clientID = ingress.ResolveClientIdentity(inReq, pool.TrustProxy, pool.TrustedNets)
					reqCP, _ = ingress.ParseCanonicalPath(inReq.URL.Path, inReq.URL.RawPath)
					reqID = httpx.ResolveOrMintRequestID(inReq.Header.Get("X-Request-Id"))
				}

				pr.SetURL(targetURL)

				if !IsWebSocketUpgradeRequest(inReq) {
					stripNonWebSocketUpgradeHeaders(outReq.Header)
				}

				for _, hdr := range []string{
					"X-Original-URL",
					"X-Rewrite-URL",
					"Forwarded",
					"CF-Connecting-IP",
					"True-Client-IP",
					"X-Client-IP",
					"X-Cluster-Client-IP",
					"X-Forwarded-For",
					"X-Forwarded-Host",
					"X-Forwarded-Proto",
					"X-Forwarded-Port",
					"X-Forwarded-Prefix",
					"X-Forwarded-Server",
					"X-Forwarded-User",
					"X-Authenticated-User",
					"Remote-User",
					"X-Real-IP",
				} {
					outReq.Header.Del(hdr)
				}
				// Strip underscore-named headers (matching NGINX 'underscores_in_headers off;') so CGI/WSGI/ASGI
				// backends that fold '_' to '-' cannot be spoofed via X_Forwarded_For or Content_Length.
				for hdrKey := range outReq.Header {
					if strings.ContainsRune(hdrKey, '_') {
						delete(outReq.Header, hdrKey)
					}
				}
				if consumedAuth {
					outReq.Header.Del("Authorization")
				}

				if isUnixTarget {
					if clientID.ForwardedHost != "" {
						outReq.Host = clientID.ForwardedHost
					} else {
						outReq.Host = "localhost"
					}
				} else {
					outReq.Host = targetURL.Host
				}

				if stripPrefix {
					stripped := pool.RoutePrefix.Strip(reqCP)
					outReq.URL.Path = joinUpstreamBaseAndRest(targetURL.Path, stripped)
					outReq.URL.RawPath = ""
				} else {
					outReq.URL.Path = joinUpstreamBaseAndRest(targetURL.Path, reqCP.WirePath())
					outReq.URL.RawPath = ""
				}

				if clientID.ForwardedFor != "" {
					outReq.Header.Set("X-Forwarded-For", clientID.ForwardedFor)
				}
				if clientID.ClientIP != "" {
					outReq.Header.Set("X-Real-IP", clientID.ClientIP)
				}
				if clientID.ForwardedHost != "" {
					outReq.Header.Set("X-Forwarded-Host", clientID.ForwardedHost)
				}
				if clientID.ForwardedProto != "" {
					outReq.Header.Set("X-Forwarded-Proto", clientID.ForwardedProto)
				}
				if reqID != "" {
					outReq.Header.Set("X-Request-Id", reqID)
				}
			},
		}
		rp.ModifyResponse = func(resp *http.Response) error {
			if resp.StatusCode == http.StatusBadGateway ||
				resp.StatusCode == http.StatusServiceUnavailable ||
				resp.StatusCode == http.StatusGatewayTimeout {
				node.failuresTotal.Add(1)
				if len(pool.nodes) > 1 && node.consecFails.Add(1) >= pool.effectivePassiveMaxFails() {
					node.deadUntilNano.Store(time.Now().Add(pool.effectivePassiveCooldown()).UnixNano())
				}
				if resp.Request != nil {
					if failedPtr, ok := resp.Request.Context().Value(retrySignalKey{}).(*bool); ok && failedPtr != nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						_ = resp.Body.Close()
						return errRetryUpstream5xx
					}
				}
			} else if resp.StatusCode < 500 {
				node.consecFails.Store(0)
			}

			var clientID ingress.ClientIdentity
			foldedPath := "/"
			var reqID string
			var inReq *http.Request
			if resp.Request != nil {
				inReq = resp.Request
				if ing, ok := resp.Request.Context().Value(ingressContextKey{}).(*ingress.IngressRequest); ok && ing != nil {
					clientID = ing.Client
					reqID = ing.RequestID
					if ing.FoldedPath != "" {
						foldedPath = ing.FoldedPath
					} else {
						foldedPath = ingress.FoldPathForScopeMatch(ing.Path.Clean())
					}
					if ing.Raw != nil {
						inReq = ing.Raw
					}
				} else {
					clientID = ingress.ResolveClientIdentity(resp.Request, pool.TrustProxy, pool.TrustedNets)
					foldedPath = ingress.FoldPathForScopeMatch(resp.Request.URL.Path)
				}
				if reqID == "" {
					reqID = resp.Request.Header.Get("X-Request-Id")
				}
			}
			if reqID != "" {
				resp.Header.Set("X-Request-Id", reqID)
			}
			if locs := resp.Header.Values("Location"); len(locs) > 0 {
				resp.Header.Del("Location")
				for _, loc := range locs {
					resp.Header.Add("Location", RewriteUpstreamLocationWithUnix(
						loc,
						targetURL,
						isUnixTarget,
						pool.RoutePrefix,
						stripPrefix,
						clientID.ForwardedProto,
						clientID.ForwardedHost,
					))
				}
			}
			if pool.HeaderPolicy != nil {
				pool.HeaderPolicy.ApplyProxyResponse(resp.Header, inReq, foldedPath)
			}
			if pool.EnableCompression && httpx.IsCompressibleContentType(resp.Header.Get("Content-Type")) {
				httpx.AddVaryToken(resp.Header, "Accept-Encoding")
			}
			if debugHeaders {
				resp.Header.Set("X-Upstream-Backend", node.label)
			}
			return nil
		}
		rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				httpx.SetNote(w, "413-max-body")
				http.Error(w, "413 request entity too large", http.StatusRequestEntityTooLarge)
				return
			}

			clientBodyFailed := false
			if flagPtr, ok := r.Context().Value(clientBodyErrKey{}).(*atomic.Bool); ok && flagPtr != nil {
				clientBodyFailed = flagPtr.Load()
			}
			clientCaused := r.Context().Err() != nil ||
				errors.Is(err, context.Canceled) ||
				(errors.Is(err, context.DeadlineExceeded) && r.Context().Err() != nil) ||
				clientBodyFailed
			if clientCaused {
				if r.Context().Err() == nil {
					http.Error(w, "bad request: client body read failed", http.StatusBadRequest)
				}
				return
			}

			if errors.Is(err, errRetryUpstream5xx) {
				if failedPtr, ok := r.Context().Value(retrySignalKey{}).(*bool); ok && failedPtr != nil {
					if rst, isRST := w.(*responseStartedTracker); !isRST || !rst.started {
						*failedPtr = true
						return
					}
				}
			}

			node.failuresTotal.Add(1)
			node.consecFails.Add(1)
			node.deadUntilNano.Store(time.Now().Add(pool.effectivePassiveCooldown()).UnixNano())
			if failedPtr, ok := r.Context().Value(retrySignalKey{}).(*bool); ok && failedPtr != nil {
				if rst, isRST := w.(*responseStartedTracker); !isRST || !rst.started {
					*failedPtr = true
					return
				}
			}
			ing, _ := r.Context().Value(ingressContextKey{}).(*ingress.IngressRequest)
			pool.writeGatewayFailure(w, r, ing, http.StatusBadGateway, "502-bad-gateway", "bad gateway: upstream unavailable")
		}
		node.proxy = rp
		pool.nodes = append(pool.nodes, node)
	}

	if len(pool.nodes) == 0 {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("proxy rule for %q has no upstream URLs", prefix)
	}

	pool.primaryHashRing = buildWeightedHashRing(pool.nodes, false)
	pool.backupHashRing = buildWeightedHashRing(pool.nodes, true)

	if len(pool.nodes) > 1 && pool.HealthPath != "" && pool.HealthInterval > 0 {
		go pool.healthLoop()
	}
	return pool, nil
}

func (p *UpstreamPool) Close() {
	select {
	case <-p.stopCh:
	default:
		close(p.stopCh)
	}
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}

func (p *UpstreamPool) healthLoop() {
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: p.transport,
	}
	ticker := time.NewTicker(p.HealthInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			for _, n := range p.nodes {
				probeURL := strings.TrimRight(n.target.String(), "/") + "/" + strings.TrimLeft(p.HealthPath, "/")
				resp, err := client.Get(probeURL)
				if err != nil {
					n.healthOK.Store(false)
					continue
				}
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusNotFound {
					if n.warned404.CompareAndSwap(false, true) {
						log.Printf("lb notice: upstream %s returned 404 for health path %q; treating node as alive (configure -lb-health-path or set \"\" to disable)", n.label, p.HealthPath)
					}
					n.healthOK.Store(true)
					n.consecFails.Store(0)
					n.deadUntilNano.Store(0)
					continue
				}
				ok := (resp.StatusCode >= 200 && resp.StatusCode < 400) ||
					resp.StatusCode == http.StatusUnauthorized ||
					resp.StatusCode == http.StatusForbidden
				n.healthOK.Store(ok)
				if ok {
					n.consecFails.Store(0)
					n.deadUntilNano.Store(0)
				}
			}
		}
	}
}

func gcdInt64(a, b int64) int64 {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 1 {
		return 1
	}
	return a
}

func buildWeightedHashRing(nodes []*upstreamNode, backupTier bool) []*upstreamNode {
	var tier []*upstreamNode
	var g int64
	for _, n := range nodes {
		if n.backup != backupTier {
			continue
		}
		tier = append(tier, n)
		if g == 0 {
			g = n.weight
		} else {
			g = gcdInt64(g, n.weight)
		}
	}
	if len(tier) == 0 {
		return nil
	}
	if g < 1 {
		g = 1
	}
	const maxRingSlots = 4096
	var totalSlots int64
	for _, n := range tier {
		totalSlots += n.weight / g
	}
	scale := int64(1)
	if totalSlots > maxRingSlots {
		scale = (totalSlots + maxRingSlots - 1) / maxRingSlots
	}
	ring := make([]*upstreamNode, 0, int(totalSlots/scale)+len(tier))
	for _, n := range tier {
		slots := (n.weight / g) / scale
		if slots < 1 {
			slots = 1
		}
		for s := int64(0); s < slots; s++ {
			ring = append(ring, n)
		}
	}
	return ring
}

func (p *UpstreamPool) pickNodeInTier(excluded map[*upstreamNode]bool, clientIP string, nowNano int64, backupTier bool) (*upstreamNode, int) {
	total := len(p.nodes)
	if p.Strategy == "ip-hash" {
		ring := p.primaryHashRing
		if backupTier {
			ring = p.backupHashRing
		}
		if len(ring) == 0 {
			return nil, 0
		}
		key := ingress.NormalizeClientBucketKey(clientIP)
		base := int(ingress.FNV1a64String(key) % uint64(len(ring)))
		for i := 0; i < len(ring); i++ {
			cand := ring[(base+i)%len(ring)]
			if !excluded[cand] && cand.isHealthy(nowNano) {
				return cand, 0
			}
		}
		return nil, 0
	}

	if p.Strategy == "least-conn" {
		start := int(p.rrCounter.Add(1)-1) % total
		var best *upstreamNode
		var bestLoad int64
		for i := 0; i < total; i++ {
			n := p.nodes[(start+i)%total]
			if n.backup != backupTier || excluded[n] || !n.isHealthy(nowNano) {
				continue
			}
			load := n.inflight.Load()
			// Compare weight-normalized load (load / weight) using exact integer cross-multiplication,
			// breaking ties in favor of higher-capacity weights (while preserving start-index rotation among equal weights).
			if best == nil ||
				load*best.weight < bestLoad*n.weight ||
				(load*best.weight == bestLoad*n.weight && n.weight > best.weight) {
				best = n
				bestLoad = load
			}
		}
		return best, start
	}

	// Fast lock-free round-robin when all weights are 1 and no backup nodes exist.
	if !p.hasCustomWeights && !p.hasBackupNodes {
		start := int(p.rrCounter.Add(1)-1) % total
		for i := 0; i < total; i++ {
			cand := p.nodes[(start+i)%total]
			if !excluded[cand] && cand.isHealthy(nowNano) {
				return cand, start
			}
		}
		return nil, start
	}

	// NGINX Smooth Weighted Round-Robin (SWRR) across eligible healthy nodes in this tier.
	p.swrrMu.Lock()
	var best *upstreamNode
	var totalWeight int64
	for _, n := range p.nodes {
		if n.backup != backupTier || excluded[n] || !n.isHealthy(nowNano) {
			continue
		}
		n.currentWeight += n.weight
		totalWeight += n.weight
		if best == nil || n.currentWeight > best.currentWeight {
			best = n
		}
	}
	if best != nil {
		best.currentWeight -= totalWeight
	}
	p.swrrMu.Unlock()
	return best, 0
}

func (p *UpstreamPool) pickNode(excluded map[*upstreamNode]bool, clientIP string) (*upstreamNode, int) {
	total := len(p.nodes)
	if total == 0 {
		return nil, 0
	}
	nowNano := time.Now().UnixNano()
	if n, idx := p.pickNodeInTier(excluded, clientIP, nowNano, false); n != nil {
		return n, idx
	}
	if p.hasBackupNodes {
		if n, idx := p.pickNodeInTier(excluded, clientIP, nowNano, true); n != nil {
			return n, idx
		}
	}
	return nil, int(p.rrCounter.Load()) % total
}

func (p *UpstreamPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cp, err := ingress.ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ing := &ingress.IngressRequest{
		Raw:         r,
		InitialPath: cp,
		Path:        cp,
		FoldedPath:  ingress.FoldPathForScopeMatch(cp.Clean()),
		Client:      ingress.ResolveClientIdentity(r, p.TrustProxy, p.TrustedNets),
	}
	p.ServeIngress(w, ing)
}

func (p *UpstreamPool) ServeIngress(w http.ResponseWriter, ing *ingress.IngressRequest) {
	r := ing.Raw
	bodyless := r.ContentLength == 0 && len(r.TransferEncoding) == 0

	upgrade := IsWebSocketUpgradeRequest(r)
	rc := http.NewResponseController(w)

	var clientBodyFailed atomic.Bool
	bodyCap := p.effectiveMaxBodyBytes()
	if bodyCap > 0 && r.ContentLength > bodyCap {
		httpx.SetNote(w, "413-max-body")
		http.Error(w, "413 request entity too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		readIdle := p.effectiveReadIdleTimeout()
		writeIdle := p.effectiveWriteIdleTimeout()
		_ = rc.SetReadDeadline(time.Now().Add(readIdle))
		r.Body = &httpx.SlidingReadDeadlineBody{
			ReadCloser:   r.Body,
			RC:           rc,
			Timeout:      readIdle,
			WriteTimeout: writeIdle,
		}
		if bodyCap > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, bodyCap)
		}
		r.Body = &clientBodyErrorTracker{ReadCloser: r.Body, failed: &clientBodyFailed}
	}

	writeIdle := p.effectiveWriteIdleTimeout()
	initialWait := p.effectiveResponseHeaderTimeout() + 5*time.Second
	if initialWait < writeIdle {
		initialWait = writeIdle
	}
	outW := httpx.NewSlidingWriteDeadlineWriterWithInitial(w, initialWait, writeIdle)

	baseCtx := context.WithValue(r.Context(), ingressContextKey{}, ing)
	baseCtx = context.WithValue(baseCtx, clientBodyErrKey{}, &clientBodyFailed)

	idempotent := (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && !upgrade && bodyless
	maxAttempts := 1
	if idempotent && len(p.nodes) > 1 {
		maxAttempts = len(p.nodes)
	}

	useProxyGzip := shouldWrapProxyGzip(p.EnableCompression, upgrade, r)

	excluded := make(map[*upstreamNode]bool, len(p.nodes))
	for attempt := 0; attempt < maxAttempts; attempt++ {
		node, startIdx := p.pickNode(excluded, ing.Client.ClientIP)
		if node == nil {
			total := len(p.nodes)
			// Prefer non-excluded primary nodes before falling back to backup nodes when all nodes are marked dead.
			for _, wantBackup := range []bool{false, true} {
				for i := 0; i < total; i++ {
					cand := p.nodes[(startIdx+i)%total]
					if cand.backup == wantBackup && !excluded[cand] {
						node = cand
						break
					}
				}
				if node != nil || !p.hasBackupNodes {
					break
				}
			}
			if node == nil {
				break
			}
		}

		excluded[node] = true
		node.requestsTotal.Add(1)

		if idempotent && attempt+1 < maxAttempts {
			retryNext := func() bool {
				node.inflight.Add(1)
				defer node.inflight.Add(-1)

				dialFailed := false
				rst := &responseStartedTracker{ResponseWriter: outW}
				attemptW := http.ResponseWriter(rst)
				var gzW *proxyGzipResponseWriter
				if useProxyGzip {
					gzW = &proxyGzipResponseWriter{ResponseWriter: rst}
					attemptW = gzW
				}
				defer func() {
					if gzW != nil && (!dialFailed || rst.started) {
						gzW.Close()
					}
				}()

				ctx := context.WithValue(baseCtx, retrySignalKey{}, &dialFailed)
				reqAttempt := r.Clone(ctx)
				node.proxy.ServeHTTP(attemptW, reqAttempt)
				if dialFailed && !rst.started {
					return true
				}
				httpx.SetNote(w, "lb->"+node.label)
				return false
			}()
			if retryNext {
				continue
			}
			return
		}

		func() {
			node.inflight.Add(1)
			defer node.inflight.Add(-1)

			attemptW := outW
			var gzW *proxyGzipResponseWriter
			if useProxyGzip {
				gzW = &proxyGzipResponseWriter{ResponseWriter: outW}
				attemptW = gzW
			}
			if gzW != nil {
				defer gzW.Close()
			}
			httpx.SetNote(w, "lb->"+node.label)
			node.proxy.ServeHTTP(attemptW, r.Clone(baseCtx))
		}()
		return
	}

	p.writeGatewayFailure(w, r, ing, http.StatusServiceUnavailable, "503-all-upstreams-down", "service unavailable: all upstream backends failed")
}

func ParseProxyPools(specs []string, strategy, healthPath string, healthInterval time.Duration, debugHeaders, trustProxy, defaultStrip bool, extraOpts ...func(*UpstreamPool)) ([]*UpstreamPool, error) {
	var pools []*UpstreamPool
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		ruleStrip := defaultStrip
		if strings.HasPrefix(spec, "strip:") {
			ruleStrip = true
			spec = strings.TrimPrefix(spec, "strip:")
		}
		eqIdx := strings.Index(spec, "=")
		if eqIdx <= 0 {
			for _, p := range pools {
				p.Close()
			}
			return nil, fmt.Errorf("invalid -proxy rule %q (expected [strip:]/prefix/=http://host1:port[,http://host2:port])", spec)
		}
		prefix := strings.TrimSpace(spec[:eqIdx])
		targets := strings.Split(spec[eqIdx+1:], ",")
		pool, err := NewUpstreamPool(prefix, targets, strategy, healthPath, healthInterval, debugHeaders, trustProxy, ruleStrip, extraOpts...)
		if err != nil {
			for _, p := range pools {
				p.Close()
			}
			return nil, err
		}
		pools = append(pools, pool)
	}
	ingress.SortByRoutePrefixDesc(pools, func(p *UpstreamPool) ingress.RoutePrefix { return p.RoutePrefix })
	return pools, nil
}
