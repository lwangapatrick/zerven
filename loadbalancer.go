package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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
)

type upstreamNode struct {
	target   *url.URL
	label    string
	alive    atomic.Bool
	inflight atomic.Int64
	proxy    *httputil.ReverseProxy
}

// UpstreamPool routes a canonicalized `RoutePrefix` across 1..N upstream HTTP/HTTPS
// servers using round-robin or least-connections, with passive dial failover on
// bodyless idempotent requests, active health probes, upstream Host/SNI alignment,
// optional path-prefix stripping, secure-by-default 10 MiB request-body caps,
// per-chunk sliding write deadlines, and a pooled HTTP transport.
type UpstreamPool struct {
	Prefix                string
	RoutePrefix           RoutePrefix
	StripPrefix           bool
	Strategy              string // "round-robin" or "least-conn"
	HealthPath            string
	HealthInterval        time.Duration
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
		Prefix:         rpPrefix.Clean(),
		RoutePrefix:    rpPrefix,
		StripPrefix:    stripPrefix,
		Strategy:       strategy,
		HealthPath:     strings.TrimSpace(healthPath),
		HealthInterval: healthInterval,
		DebugHeaders:   debugHeaders,
		TrustProxy:     trustProxy,
		transport:      tr,
		stopCh:         make(chan struct{}),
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
		node.alive.Store(true)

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
			node.alive.Store(false)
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
				if err == nil {
					_ = resp.Body.Close()
					// Treat 2xx/3xx (plus 401/403 auth-gated probes) as alive, but mark 404/429/5xx unhealthy.
					ok := (resp.StatusCode >= 200 && resp.StatusCode < 400) || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
					n.alive.Store(ok)
				} else {
					n.alive.Store(false)
				}
			}
		}
	}
}

func (p *UpstreamPool) pickNode(excluded map[*upstreamNode]bool) *upstreamNode {
	total := len(p.nodes)
	if total == 0 {
		return nil
	}
	start := int(p.rrCounter.Add(1)-1) % total
	if p.Strategy == "least-conn" {
		var best *upstreamNode
		var bestLoad int64
		for i := 0; i < total; i++ {
			n := p.nodes[(start+i)%total]
			if excluded[n] || !n.alive.Load() {
				continue
			}
			load := n.inflight.Load()
			if best == nil || load < bestLoad {
				best = n
				bestLoad = load
			}
		}
		return best
	}

	for i := 0; i < total; i++ {
		cand := p.nodes[(start+i)%total]
		if !excluded[cand] && cand.alive.Load() {
			return cand
		}
	}
	return nil
}

func isUpgradeRequest(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("Upgrade")) != ""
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
	// before any response byte is written. Note: over HTTP/2 (`h2`), Go net/http populates a non-nil
	// `http2requestBody` (not `http.NoBody`) even when `END_STREAM` is set and `ContentLength == 0`.
	bodyless := r.ContentLength == 0 && len(r.TransferEncoding) == 0

	bodyCap := p.effectiveMaxBodyBytes()
	if bodyCap > 0 {
		if r.ContentLength > bodyCap {
			setNote(w, "413-max-body")
			http.Error(w, "413 request entity too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, bodyCap)
		}
	}

	upgrade := isUpgradeRequest(r)
	rc := http.NewResponseController(w)
	outW := w
	if upgrade {
		// Hijacked WebSocket / protocol-upgrade connections manage their own bidirectional framing.
		_ = rc.SetWriteDeadline(time.Time{})
		_ = rc.SetReadDeadline(time.Time{})
	} else {
		_ = rc.SetWriteDeadline(time.Now().Add(proxyStreamWriteIdleTimeout))
		outW = &slidingWriteDeadlineWriter{
			ResponseWriter: w,
			rc:             rc,
			timeout:        proxyStreamWriteIdleTimeout,
		}
	}

	baseCtx := context.WithValue(r.Context(), ingressContextKey{}, ing)

	idempotent := (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && !upgrade && bodyless
	maxAttempts := 1
	if idempotent && len(p.nodes) > 1 {
		maxAttempts = len(p.nodes)
	}

	excluded := make(map[*upstreamNode]bool, len(p.nodes))
	for attempt := 0; attempt < maxAttempts; attempt++ {
		node := p.pickNode(excluded)
		if node == nil {
			for _, cand := range p.nodes {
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
			// Clone `r` so `ReverseProxy.Director` mutations on a failed dial attempt never corrupt retry attempts.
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
