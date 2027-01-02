package ingress

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	connCapShardCount      = 64
	connCapShardMask       = connCapShardCount - 1
	maxEntriesPerConnShard = 2048 // 64 * 2048 = 131,072 distinct concurrently active /64 client keys
)

type connCapShard struct {
	mu     sync.Mutex
	active map[string]int
}

// ConcurrencyLimiter enforces active in-flight stream/request caps (`-max-conns` site-wide
// and `-max-conns-per-ip` per IPv4 / IPv6 `/64` client) across HTTP downloads, SSE streams,
// and hijacked WebSocket connections.
type ConcurrencyLimiter struct {
	maxTotal    int64
	maxPerIP    int
	totalActive atomic.Int64
	rejections  atomic.Uint64
	shards      [connCapShardCount]connCapShard
}

// NewConcurrencyLimiter returns a ConcurrencyLimiter when maxTotal > 0 or maxPerIP > 0, or nil otherwise.
func NewConcurrencyLimiter(maxTotal, maxPerIP int) *ConcurrencyLimiter {
	if maxTotal <= 0 && maxPerIP <= 0 {
		return nil
	}
	cl := &ConcurrencyLimiter{
		maxTotal: int64(maxTotal),
		maxPerIP: maxPerIP,
	}
	if maxPerIP > 0 {
		for i := range cl.shards {
			cl.shards[i].active = make(map[string]int)
		}
	}
	return cl
}

// ActiveTotal returns the current number of active in-flight streams admitted by cl.
func (cl *ConcurrencyLimiter) ActiveTotal() int64 {
	if cl == nil {
		return 0
	}
	return cl.totalActive.Load()
}

// RejectionsTotal returns the monotonic count of requests rejected due to concurrency caps.
func (cl *ConcurrencyLimiter) RejectionsTotal() uint64 {
	if cl == nil {
		return 0
	}
	return cl.rejections.Load()
}

func (cl *ConcurrencyLimiter) releasePerIP(sh *connCapShard, key string) {
	sh.mu.Lock()
	cur := sh.active[key]
	if cur <= 1 {
		delete(sh.active, key)
	} else {
		sh.active[key] = cur - 1
	}
	sh.mu.Unlock()
}

// Acquire attempts to reserve 1 concurrent stream slot for clientIP. On success it returns
// (releaseFn, 0, ""); releaseFn is idempotent and must be deferred for the full stream lifetime.
// When rejected, it returns (nil, httpStatus, logNote).
func (cl *ConcurrencyLimiter) Acquire(clientIP string) (release func(), denyStatus int, denyNote string) {
	if cl == nil {
		return nil, 0, ""
	}

	var sh *connCapShard
	var key string
	if cl.maxPerIP > 0 {
		key = NormalizeClientBucketKey(clientIP)
		if key == "" {
			key = "unknown"
		}
		sh = &cl.shards[FNV1a64String(key)&connCapShardMask]
		sh.mu.Lock()
		cur := sh.active[key]
		if cur >= cl.maxPerIP || (cur == 0 && len(sh.active) >= maxEntriesPerConnShard) {
			sh.mu.Unlock()
			cl.rejections.Add(1)
			return nil, http.StatusTooManyRequests, "429-conn-limit-ip"
		}
		sh.active[key] = cur + 1
		sh.mu.Unlock()
	}

	if cl.maxTotal > 0 {
		for {
			cur := cl.totalActive.Load()
			if cur >= cl.maxTotal {
				if sh != nil {
					cl.releasePerIP(sh, key)
				}
				cl.rejections.Add(1)
				return nil, http.StatusServiceUnavailable, "503-conn-limit"
			}
			if cl.totalActive.CompareAndSwap(cur, cur+1) {
				break
			}
		}
	} else {
		cl.totalActive.Add(1)
	}

	var released atomic.Bool
	return func() {
		if !released.CompareAndSwap(false, true) {
			return
		}
		cl.totalActive.Add(-1)
		if sh != nil {
			cl.releasePerIP(sh, key)
		}
	}, 0, ""
}

// IsLoopbackIP reports whether rawIP parses as an IPv4 or IPv6 loopback address (127.0.0.0/8 or ::1).
func IsLoopbackIP(rawIP string) bool {
	s := strings.Trim(strings.TrimSpace(rawIP), "[]")
	if s == "" {
		return false
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackRemoteAddr reports whether r.RemoteAddr (host:port or bare IP) is a loopback socket peer.
func IsLoopbackRemoteAddr(remoteAddr string) bool {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return IsLoopbackIP(host)
	}
	return IsLoopbackIP(s)
}
