package main

import (
	"bufio"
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
	"sync/atomic"
	"time"
)

const (
	defaultProxyMaxBodyBytes    int64 = 10 << 20 // 10 MiB secure default on reverse-proxied request bodies
	proxyStreamWriteIdleTimeout       = 60 * time.Second
	proxyStreamReadIdleTimeout        = 30 * time.Second
	defaultPassiveDeadCooldown        = 10 * time.Second
)

type upstreamNode struct {
	target        *url.URL
	label         string
	healthOK      atomic.Bool  // Managed by active healthLoop probes (default true)
	deadUntilNano atomic.Int64 // Temporary passive-failure cooldown deadline (0 = healthy)
	warned404     atomic.Bool
	inflight      atomic.Int64
	proxy         *httputil.ReverseProxy
}

func (n *upstreamNode) isHealthy(nowNano int64) bool {
	return n.healthOK.Load() && nowNano >= n.deadUntilNano.Load()
}

// UpstreamPool routes a canonicalized `RoutePrefix` across 1..N upstream HTTP/HTTPS
// servers using round-robin or least-connections, with passive dial failover on
// bodyless idempotent requests, temporary passive-failure cooldowns, active health
// probes, upstream Host/SNI alignment, optional path-prefix stripping, secure-by-default
// 10 MiB request-body caps, per-chunk sliding write deadlines, and a pooled HTTP transport.
type UpstreamPool struct {
	Prefix                string
	RoutePrefix           RoutePrefix
	StripPrefix           bool
	Strategy              string // "round-robin" or "least-conn"
	HealthPath            string
	HealthInterval        time.Duration
	PassiveCooldown       time.Duration // Cooldown after a genuine upstream error (defaults to 10s)
	WriteIdleTimeout      time.Duration // Per-write sliding deadline (defaults to 60s)
	ReadIdleTimeout       time.Duration // Per-read sliding deadline on proxied upload bodies (defaults to 30s)
	DebugHeaders          bool
	TrustProxy            bool
	TrustedNets           []*net.IPNet
	MaxBodyBytes          int64
	MaxBodyBytesUnlimited bool
	transport             *http.Transport
	nodes                 []*upstreamNode
	rrCounter             atomic.Uint64
	stopCh                chan struct{}
}

type retrySignalKey struct{}
type ingressContextKey struct{}
type clientBodyErrKey struct{}

// clientBodyErrorTracker distinguishes errors reading the client's incoming request
// body (e.g. a dropped client upload) from errors dialing or reading an upstream node.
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

// formatRedactedUpstreamLabel renders strictly `scheme://host[:port]`, omitting
// userinfo (including single-token `http://token@host` where `url.URL.Redacted()`
// does not redact!), path, query parameters, and fragments so secrets never leak
// into `X-Upstream-Backend` headers or `lb->...` access log notes.
func formatRedactedUpstreamLabel(u *url.URL) string {
	if u == nil {
		return ""
	}
	return (&url.URL{
		Scheme: strings.ToLower(u.Scheme),
		Host:   u.Host,
	}).String()
}

// responseStartedTracker records whether any response header or body byte has
// already been written to `ResponseWriter`, preventing passive failover from
// re-trying a request after partial upstream output has begun.
type responseStartedTracker struct {
	http.ResponseWriter
	started bool
}

func (rst *responseStartedTracker) WriteHeader(code int) {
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

// slidingWriteDeadlineWriter refreshes a 60-second socket write deadline immediately
// before each response write rather than clearing the socket write deadline to infinity.
// Quiet SSE streams can remain idle between events indefinitely without timing out,
// while stalled zero-window TCP clients fail cleanly within 60s instead of leaking goroutines.
type slidingWriteDeadlineWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
}

func (sw *slidingWriteDeadlineWriter) WriteHeader(code int) {
	if sw.rc != nil && sw.timeout > 0 {
		_ = sw.rc.SetWriteDeadline(time.Now().Add(sw.timeout))
	}
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *slidingWriteDeadlineWriter) Write(b []byte) (int, error) {
	if sw.rc != nil && sw.timeout > 0 {
		_ = sw.rc.SetWriteDeadline(time.Now().Add(sw.timeout))
	}
	return sw.ResponseWriter.Write(b)
}

func (sw *slidingWriteDeadlineWriter) Flush() {
	if sw.rc != nil && sw.timeout > 0 {
		_ = sw.rc.SetWriteDeadline(time.Now().Add(sw.timeout))
	}
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sw *slidingWriteDeadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support http.Hijacker")
	}
	return h.Hijack()
}

func (sw *slidingWriteDeadlineWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

func newSlidingWriteDeadlineWriter(w http.ResponseWriter, timeout time.Duration) http.ResponseWriter {
	if timeout <= 0 {
		return w
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(timeout))
	return &slidingWriteDeadlineWriter{
		ResponseWriter: w,
		rc:             rc,
		timeout:        timeout,
	}
}

// slidingReadDeadlineBody extends the client connection's read deadline whenever an
// incoming request body (such as a large proxied upload on a slow link) makes progress,
// while still timing out genuinely stalled uploads after `timeout` of inactivity.
type slidingReadDeadlineBody struct {
	io.ReadCloser
	rc      *http.ResponseController
	timeout time.Duration
}

func (sr *slidingReadDeadlineBody) Read(p []byte) (int, error) {
	if sr.rc != nil && sr.timeout > 0 {
		_ = sr.rc.SetReadDeadline(time.Now().Add(sr.timeout))
	}
	n, err := sr.ReadCloser.Read(p)
	if n > 0 && sr.rc != nil && sr.timeout > 0 {
		_ = sr.rc.SetReadDeadline(time.Now().Add(sr.timeout))
	}
	return n, err
}

func newPooledUpstreamTransport() *http.Transport {
	// Intentionally omits `http.ProxyFromEnvironment` so stray ambient HTTP_PROXY
	// variables on a VM never intercept internal `127.0.0.1` backend traffic.
	return &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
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

// isWebSocketUpgradeRequest permits protocol upgrades strictly for RFC 6455 WebSocket
// handshakes (`Connection: ... upgrade ...` and `Upgrade: websocket`), rejecting
// non-WebSocket upgrade tokens such as `Upgrade: h2c`.
func isWebSocketUpgradeRequest(r *http.Request) bool {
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

// MatchesCanonical reports whether canonical path `cp` falls within this pool's `RoutePrefix`.
func (p *UpstreamPool) MatchesCanonical(cp CanonicalPath) bool {
	return p.RoutePrefix.Matches(cp)
}

// Matches canonicalizes `rawPath` and checks segment-boundary prefix membership.
func (p *UpstreamPool) Matches(rawPath string) bool {
	cp, err := ParseCanonicalPath(rawPath, "")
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
	return defaultProxyMaxBodyBytes
}

func (p *UpstreamPool) effectivePassiveCooldown() time.Duration {
	if p.PassiveCooldown > 0 {
		return p.PassiveCooldown
	}
	return defaultPassiveDeadCooldown
}

func (p *UpstreamPool) effectiveWriteIdleTimeout() time.Duration {
	if p.WriteIdleTimeout > 0 {
		return p.WriteIdleTimeout
	}
	return proxyStreamWriteIdleTimeout
}

func (p *UpstreamPool) effectiveReadIdleTimeout() time.Duration {
	if p.ReadIdleTimeout > 0 {
		return p.ReadIdleTimeout
	}
	return proxyStreamReadIdleTimeout
}

func NewUpstreamPool(prefix string, rawTargets []string, strategy, healthPath string, healthInterval time.Duration, debugHeaders, trustProxy, stripPrefix bool, extraOpts ...func(*UpstreamPool)) (*UpstreamPool, error) {
	rpPrefix, pErr := ParseRoutePrefix(prefix)
	if pErr != nil {
		return nil, fmt.Errorf("proxy prefix %q: %w", prefix, pErr)
	}
	strategy = strings.ToLower(strings.TrimSpace(strategy))
	if strategy == "" {
		strategy = "round-robin"
	}
	if strategy != "round-robin" && strategy != "least-conn" {
		return nil, fmt.Errorf("unsupported -lb-strategy %q (expected round-robin or least-conn)", strategy)
	}

	tr := newPooledUpstreamTransport()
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
		transport:       tr,
		stopCh:          make(chan struct{}),
	}
	for _, fn := range extraOpts {
		fn(pool)
	}

	for _, raw := range rawTargets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			tr.CloseIdleConnections()
			return nil, fmt.Errorf("invalid proxy upstream %q for prefix %q (expected http:// or https:// host[:port])", raw, prefix)
		}
		targetURL := u
		node := &upstreamNode{
			target: targetURL,
			label:  formatRedactedUpstreamLabel(targetURL),
		}
		node.healthOK.Store(true)

		rp := &httputil.ReverseProxy{
			Transport:     tr,
			FlushInterval: -1, // Immediate chunk flushing for SSE (text/event-stream) & streaming APIs
			Rewrite: func(pr *httputil.ProxyRequest) {
				inReq := pr.In
				outReq := pr.Out
				ing, _ := inReq.Context().Value(ingressContextKey{}).(*IngressRequest)
				var clientID ClientIdentity
				var reqCP CanonicalPath
				consumedAuth := false
				if ing != nil {
					clientID = ing.Client
					reqCP = ing.Path
					consumedAuth = ing.ConsumedBasicAuth
				} else {
					clientID = ResolveClientIdentity(inReq, pool.TrustProxy, pool.TrustedNets)
					reqCP, _ = ParseCanonicalPath(inReq.URL.Path, inReq.URL.RawPath)
				}

				pr.SetURL(targetURL)

				if !isWebSocketUpgradeRequest(inReq) {
					stripNonWebSocketUpgradeHeaders(outReq.Header)
				}

				// Always strip URL-override and alternate-CDN identity headers unconditionally
				// (even behind trusted proxies) so legacy backend frameworks inspecting
				// X-Original-URL, X-Rewrite-URL, Forwarded, or CF-Connecting-IP can never be smuggled.
				for _, hdr := range []string{
					"X-Original-URL",
					"X-Rewrite-URL",
					"Forwarded",
					"CF-Connecting-IP",
					"True-Client-IP",
					"X-Client-IP",
					"X-Cluster-Client-IP",
					"X-Forwarded-For",
					"X-Real-IP",
				} {
					outReq.Header.Del(hdr)
				}
				if consumedAuth {
					// Strip Basic Auth credentials consumed at the zerven edge so edge passwords
					// are never leaked in cleartext to upstream services.
					outReq.Header.Del("Authorization")
				}

				// Align outbound Host header with the upstream target host so Cloudflare,
				// AWS API Gateway, Vercel, and multi-tenant TLS SNI upstreams do not reject
				// requests with 403/421, while preserving the canonical client identity headers.
				outReq.Host = targetURL.Host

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
			},
		}
		if debugHeaders {
			rp.ModifyResponse = func(resp *http.Response) error {
				resp.Header.Set("X-Upstream-Backend", node.label)
				return nil
			}
		}
		rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				setNote(w, "413-max-body")
				http.Error(w, "413 request entity too large", http.StatusRequestEntityTooLarge)
				return
			}

			// Do not penalize an upstream node when the failure originated on the client side
			// (client cancelled/disconnected or reading the incoming client request body failed).
			clientBodyFailed := false
			if flagPtr, ok := r.Context().Value(clientBodyErrKey{}).(*atomic.Bool); ok && flagPtr != nil {
				clientBodyFailed = flagPtr.Load()
			}
			clientCaused := r.Context().Err() != nil ||
				errors.Is(err, context.Canceled) ||
				errors.Is(err, context.DeadlineExceeded) && r.Context().Err() != nil ||
				clientBodyFailed
			if clientCaused {
				if r.Context().Err() == nil {
					http.Error(w, "bad request: client body read failed", http.StatusBadRequest)
				}
				return
			}

			node.deadUntilNano.Store(time.Now().Add(pool.effectivePassiveCooldown()).UnixNano())
			if failedPtr, ok := r.Context().Value(retrySignalKey{}).(*bool); ok && failedPtr != nil {
				if rst, isRST := w.(*responseStartedTracker); !isRST || !rst.started {
					*failedPtr = true
					return
				}
			}
			http.Error(w, "bad gateway: upstream unavailable", http.StatusBadGateway)
		}
		node.proxy = rp
		pool.nodes = append(pool.nodes, node)
	}

	if len(pool.nodes) == 0 {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("proxy rule for %q has no upstream URLs", prefix)
	}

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
					n.deadUntilNano.Store(0)
					continue
				}
				// Treat 2xx/3xx (plus 401/403 auth-gated probes) as alive, and mark 429/5xx unhealthy.
				ok := (resp.StatusCode >= 200 && resp.StatusCode < 400) ||
					resp.StatusCode == http.StatusUnauthorized ||
					resp.StatusCode == http.StatusForbidden
				n.healthOK.Store(ok)
				if ok {
					n.deadUntilNano.Store(0)
				}
			}
		}
	}
}

func (p *UpstreamPool) pickNode(excluded map[*upstreamNode]bool) (*upstreamNode, int) {
	total := len(p.nodes)
	if total == 0 {
		return nil, 0
	}
	nowNano := time.Now().UnixNano()
	start := int(p.rrCounter.Add(1)-1) % total
	if p.Strategy == "least-conn" {
		var best *upstreamNode
		var bestLoad int64
		for i := 0; i < total; i++ {
			n := p.nodes[(start+i)%total]
			if excluded[n] || !n.isHealthy(nowNano) {
				continue
			}
			load := n.inflight.Load()
			if best == nil || load < bestLoad {
				best = n
				bestLoad = load
			}
		}
		return best, start
	}

	for i := 0; i < total; i++ {
		cand := p.nodes[(start+i)%total]
		if !excluded[cand] && cand.isHealthy(nowNano) {
			return cand, start
		}
	}
	return nil, start
}

// ServeHTTP adapts raw `http.Handler` calls into `ServeIngress`.
func (p *UpstreamPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cp, err := ParseCanonicalPath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ing := &IngressRequest{
		Raw:         r,
		InitialPath: cp,
		Path:        cp,
		Client:      ResolveClientIdentity(r, p.TrustProxy, p.TrustedNets),
	}
	p.ServeIngress(w, ing)
}

// ServeIngress proxies a front-door-admitted `*IngressRequest` across the upstream pool.
func (p *UpstreamPool) ServeIngress(w http.ResponseWriter, ing *IngressRequest) {
	r := ing.Raw
	// Safe passive failover applies strictly to bodyless idempotent requests (excluding chunked
	// or unknown-length HTTP/1.1 & HTTP/2 streams where Go net/http sets ContentLength == -1)
	// before any response byte is written.
	bodyless := r.ContentLength == 0 && len(r.TransferEncoding) == 0

	upgrade := isWebSocketUpgradeRequest(r)
	rc := http.NewResponseController(w)

	var clientBodyFailed atomic.Bool
	bodyCap := p.effectiveMaxBodyBytes()
	if bodyCap > 0 && r.ContentLength > bodyCap {
		setNote(w, "413-max-body")
		http.Error(w, "413 request entity too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		if !upgrade {
			readIdle := p.effectiveReadIdleTimeout()
			_ = rc.SetReadDeadline(time.Now().Add(readIdle))
			r.Body = &slidingReadDeadlineBody{
				ReadCloser: r.Body,
				rc:         rc,
				timeout:    readIdle,
			}
		}
		if bodyCap > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, bodyCap)
		}
		r.Body = &clientBodyErrorTracker{ReadCloser: r.Body, failed: &clientBodyFailed}
	}

	outW := w
	if upgrade {
		// Hijacked WebSocket connections manage their own bidirectional framing.
		_ = rc.SetWriteDeadline(time.Time{})
		_ = rc.SetReadDeadline(time.Time{})
	} else {
		outW = newSlidingWriteDeadlineWriter(w, p.effectiveWriteIdleTimeout())
	}

	baseCtx := context.WithValue(r.Context(), ingressContextKey{}, ing)
	baseCtx = context.WithValue(baseCtx, clientBodyErrKey{}, &clientBodyFailed)

	idempotent := (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && !upgrade && bodyless
	maxAttempts := 1
	if idempotent && len(p.nodes) > 1 {
		maxAttempts = len(p.nodes)
	}

	excluded := make(map[*upstreamNode]bool, len(p.nodes))
	for attempt := 0; attempt < maxAttempts; attempt++ {
		node, startIdx := p.pickNode(excluded)
		if node == nil {
			total := len(p.nodes)
			for i := 0; i < total; i++ {
				cand := p.nodes[(startIdx+i)%total]
				if !excluded[cand] {
					node = cand
					break
				}
			}
			if node == nil {
				break
			}
		}

		excluded[node] = true
		node.inflight.Add(1)

		if idempotent && attempt+1 < maxAttempts {
			dialFailed := false
			rst := &responseStartedTracker{ResponseWriter: outW}
			ctx := context.WithValue(baseCtx, retrySignalKey{}, &dialFailed)
			// Clone `r` so `ReverseProxy.Rewrite` mutations on a failed dial attempt never corrupt retry attempts.
			reqAttempt := r.Clone(ctx)
			node.proxy.ServeHTTP(rst, reqAttempt)
			node.inflight.Add(-1)
			if dialFailed && !rst.started {
				continue
			}
			setNote(w, "lb->"+node.label)
			return
		}

		setNote(w, "lb->"+node.label)
		node.proxy.ServeHTTP(outW, r.Clone(baseCtx))
		node.inflight.Add(-1)
		return
	}

	setNote(w, "503-all-upstreams-down")
	http.Error(w, "service unavailable: all upstream backends failed", http.StatusServiceUnavailable)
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
			spec = strings.TrimSpace(strings.TrimPrefix(spec, "strip:"))
		}
		eq := strings.Index(spec, "=")
		if eq <= 0 {
			for _, existing := range pools {
				existing.Close()
			}
			return nil, fmt.Errorf("invalid -proxy rule %q (expected [strip:]/prefix/=http://host1:port[,http://host2:port])", spec)
		}
		prefix := strings.TrimSpace(spec[:eq])
		targets := strings.Split(spec[eq+1:], ",")
		pool, err := NewUpstreamPool(prefix, targets, strategy, healthPath, healthInterval, debugHeaders, trustProxy, ruleStrip, extraOpts...)
		if err != nil {
			for _, existing := range pools {
				existing.Close()
			}
			return nil, err
		}
		pools = append(pools, pool)
	}
	SortByRoutePrefixDesc(pools, func(p *UpstreamPool) RoutePrefix { return p.RoutePrefix })
	return pools, nil
}
