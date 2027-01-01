package main

import (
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

type upstreamNode struct {
	target   *url.URL
	label    string
	alive    atomic.Bool
	inflight atomic.Int64
	proxy    *httputil.ReverseProxy
}

// UpstreamPool routes a path prefix across 1..N upstream HTTP/HTTPS servers using
// round-robin or least-connections, with passive dial failover on idempotent requests,
// active health probes, upstream Host/SNI alignment, optional path-prefix stripping,
// request-body size caps, and a pooled HTTP transport.
type UpstreamPool struct {
	Prefix         string
	StripPrefix    bool
	Strategy       string // "round-robin" or "least-conn"
	HealthPath     string
	HealthInterval time.Duration
	DebugHeaders   bool
	TrustProxy     bool
	TrustedNets    []*net.IPNet
	MaxBodyBytes   int64
	transport      *http.Transport
	nodes          []*upstreamNode
	rrCounter      atomic.Uint64
	stopCh         chan struct{}
}

type retrySignalKey struct{}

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

func stripMatchedPrefix(reqPath, prefix string) string {
	trimmedPrefix := strings.TrimSuffix(prefix, "/")
	if trimmedPrefix == "" {
		if reqPath == "" {
			return "/"
		}
		return reqPath
	}
	if reqPath == trimmedPrefix {
		return "/"
	}
	if strings.HasPrefix(reqPath, trimmedPrefix+"/") {
		rest := reqPath[len(trimmedPrefix):]
		if rest == "" {
			return "/"
		}
		return rest
	}
	return reqPath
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

// Matches reports whether `rawPath` should be handled by this proxy pool.
func (p *UpstreamPool) Matches(rawPath string) bool {
	if strings.HasPrefix(rawPath, p.Prefix) {
		return true
	}
	if p.StripPrefix {
		bare := strings.TrimSuffix(p.Prefix, "/")
		if bare != "" && rawPath == bare {
			return true
		}
	}
	return false
}

func NewUpstreamPool(prefix string, rawTargets []string, strategy, healthPath string, healthInterval time.Duration, debugHeaders, trustProxy, stripPrefix bool, extraOpts ...func(*UpstreamPool)) (*UpstreamPool, error) {
	if !strings.HasPrefix(prefix, "/") {
		return nil, fmt.Errorf("proxy prefix %q must start with '/'", prefix)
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
		Prefix:         prefix,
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
			label:  targetURL.Redacted(),
		}
		node.alive.Store(true)

		rp := httputil.NewSingleHostReverseProxy(targetURL)
		rp.Transport = tr
		rp.FlushInterval = -1 // Immediate chunk flushing for SSE (text/event-stream) & streaming APIs
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			incomingHost := req.Host
			incomingTLS := req.TLS != nil
			peerTrusted := isTrustedProxyPeer(req.RemoteAddr, pool.TrustProxy, pool.TrustedNets)
			priorFwdHost := strings.TrimSpace(req.Header.Get("X-Forwarded-Host"))
			priorFwdProto := strings.TrimSpace(req.Header.Get("X-Forwarded-Proto"))
			priorRealIP := strings.TrimSpace(req.Header.Get("X-Real-IP"))
			origReqPath := req.URL.Path

			if !peerTrusted {
				// Prevent untrusted direct clients from smuggling spoofed identity or URL-override headers upstream.
				for _, hdr := range []string{
					"X-Forwarded-For",
					"Forwarded",
					"X-Real-IP",
					"CF-Connecting-IP",
					"True-Client-IP",
					"X-Client-IP",
					"X-Original-URL",
					"X-Rewrite-URL",
				} {
					req.Header.Del(hdr)
				}
			}

			origDirector(req)

			// Align outbound Host header with the upstream target host so Cloudflare,
			// AWS API Gateway, Vercel, and multi-tenant TLS SNI upstreams do not reject
			// requests with 403/421, while preserving the client Host in X-Forwarded-Host.
			req.Host = targetURL.Host

			if stripPrefix {
				stripped := stripMatchedPrefix(origReqPath, prefix)
				req.URL.Path = joinUpstreamBaseAndRest(targetURL.Path, stripped)
				req.URL.RawPath = ""
			}

			if peerTrusted && priorRealIP != "" {
				req.Header.Set("X-Real-IP", priorRealIP)
			} else if peerIP := peerHostFromRemoteAddr(req.RemoteAddr); peerIP != "" {
				req.Header.Set("X-Real-IP", peerIP)
			}

			if peerTrusted && priorFwdHost != "" {
				req.Header.Set("X-Forwarded-Host", priorFwdHost)
			} else if incomingHost != "" {
				req.Header.Set("X-Forwarded-Host", incomingHost)
			}
			if peerTrusted && priorFwdProto != "" {
				req.Header.Set("X-Forwarded-Proto", priorFwdProto)
			} else if incomingTLS {
				req.Header.Set("X-Forwarded-Proto", "https")
			} else {
				req.Header.Set("X-Forwarded-Proto", "http")
			}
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
	if p.Strategy == "least-conn" {
		var best *upstreamNode
		var bestLoad int64
		for _, n := range p.nodes {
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

	start := int(p.rrCounter.Add(1)-1) % total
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

func (p *UpstreamPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.MaxBodyBytes > 0 {
		if r.ContentLength > p.MaxBodyBytes {
			setNote(w, "413-max-body")
			http.Error(w, "413 request entity too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, p.MaxBodyBytes)
		}
	}

	upgrade := isUpgradeRequest(r)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	if upgrade {
		_ = rc.SetReadDeadline(time.Time{})
	}

	// Safe passive failover applies strictly to bodyless idempotent requests (excluding chunked/unknown-length bodies) before any response byte is written.
	bodyless := r.ContentLength == 0 && (r.Body == nil || r.Body == http.NoBody) && len(r.TransferEncoding) == 0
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
			rst := &responseStartedTracker{ResponseWriter: w}
			ctx := context.WithValue(r.Context(), retrySignalKey{}, &dialFailed)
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
		node.proxy.ServeHTTP(w, r.Clone(r.Context()))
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
	return pools, nil
}
