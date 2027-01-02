package ingress

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rateLimitShardCount      = 64
	rateLimitShardMask       = rateLimitShardCount - 1
	maxBucketsPerRateShard   = 1024 // 64 * 1024 = 65,536 total tracked client buckets
	rateShardEvictBatchLimit = 16
)

var ipv6Slash64Mask = net.CIDRMask(64, 128)

// NormalizeClientBucketKey keys IPv4 clients by their exact address (including
// IPv4-mapped IPv6 spellings such as `::ffff:203.0.113.42`) and IPv6 clients by
// their `/64` subnet prefix so rotating SLAAC / privacy-extension interface IDs
// within one `/64` allocation cannot multiply rate-limit quotas, bypass per-IP
// concurrency caps, or churn `ip-hash` upstream affinity.
func NormalizeClientBucketKey(rawIP string) string {
	s := strings.TrimSpace(rawIP)
	if s == "" || !strings.Contains(s, ":") {
		return s
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(ipv6Slash64Mask).String()
}

func normalizeRateLimitIPKey(rawIP string) string {
	return NormalizeClientBucketKey(rawIP)
}

// FNV1a64String computes a zero-allocation 64-bit FNV-1a hash over s.
func FNV1a64String(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

type ipBucket struct {
	tokens   float64
	lastSeen time.Time
}

type rateLimitShard struct {
	mu      sync.Mutex
	buckets map[string]*ipBucket
}

// RateLimiter implements a pure-Go 64-way sharded per-IP token-bucket rate limiter
// with bounded per-shard memory (`64 * 1024 = 65,536` buckets) and automatic stale eviction.
type RateLimiter struct {
	rate        float64
	burst       float64
	trustProxy  bool
	trustedNets []*net.IPNet
	rejections  atomic.Uint64
	shards      [rateLimitShardCount]rateLimitShard
	stopCh      chan struct{}
}

func NewRateLimiter(ratePerSec float64, burst int, trustProxy bool, trustedNets ...*net.IPNet) *RateLimiter {
	if ratePerSec <= 0 {
		return nil
	}
	if burst < 1 {
		burst = int(math.Ceil(ratePerSec))
		if burst < 1 {
			burst = 1
		}
	}
	rl := &RateLimiter{
		rate:        ratePerSec,
		burst:       float64(burst),
		trustProxy:  trustProxy,
		trustedNets: trustedNets,
		stopCh:      make(chan struct{}),
	}
	for i := range rl.shards {
		rl.shards[i].buckets = make(map[string]*ipBucket)
	}
	go rl.cleanupLoop()
	return rl
}

func (rl *RateLimiter) Close() {
	if rl == nil {
		return
	}
	select {
	case <-rl.stopCh:
	default:
		close(rl.stopCh)
	}
}

// RejectionsTotal returns the monotonic count of requests rejected by this limiter.
func (rl *RateLimiter) RejectionsTotal() uint64 {
	if rl == nil {
		return 0
	}
	return rl.rejections.Load()
}

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-rl.stopCh:
			return
		case now := <-ticker.C:
			for i := range rl.shards {
				sh := &rl.shards[i]
				sh.mu.Lock()
				for ip, b := range sh.buckets {
					if now.Sub(b.lastSeen) > 3*time.Minute {
						delete(sh.buckets, ip)
					}
				}
				sh.mu.Unlock()
			}
		}
	}
}

// Allow resolves ClientIdentity from `r` and delegates to AllowIP.
func (rl *RateLimiter) Allow(r *http.Request) (bool, int, int) {
	if rl == nil {
		return true, 0, 0
	}
	id := ResolveClientIdentity(r, rl.trustProxy, rl.trustedNets)
	return rl.AllowIP(id.ClientIP)
}

// AllowIP consumes 1 token for the canonical caller IP resolved by IngressGate
// (bucketing IPv6 addresses by their `/64` prefix), locking only the target's 1/64th shard.
func (rl *RateLimiter) AllowIP(ip string) (bool, int, int) {
	if rl == nil {
		return true, 0, 0
	}
	key := NormalizeClientBucketKey(ip)
	now := time.Now()
	sh := &rl.shards[FNV1a64String(key)&rateLimitShardMask]

	sh.mu.Lock()
	b, exists := sh.buckets[key]
	if !exists {
		if len(sh.buckets) >= maxBucketsPerRateShard {
			var oldestKey string
			var oldestTime time.Time
			evicted := 0
			for k, v := range sh.buckets {
				if now.Sub(v.lastSeen) > 30*time.Second {
					delete(sh.buckets, k)
					evicted++
					if evicted >= rateShardEvictBatchLimit {
						break
					}
				} else if oldestKey == "" || v.lastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.lastSeen
				}
			}
			if len(sh.buckets) >= maxBucketsPerRateShard && oldestKey != "" {
				delete(sh.buckets, oldestKey)
			}
		}
		b = &ipBucket{
			tokens:   rl.burst - 1,
			lastSeen: now,
		}
		sh.buckets[key] = b
		rem := int(math.Floor(b.tokens))
		sh.mu.Unlock()
		return true, rem, 0
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(rl.burst, b.tokens+elapsed*rl.rate)
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		rem := int(math.Floor(b.tokens))
		sh.mu.Unlock()
		return true, rem, 0
	}

	needed := 1.0 - b.tokens
	sh.mu.Unlock()

	rl.rejections.Add(1)
	retrySecs := int(math.Ceil(needed / rl.rate))
	if retrySecs < 1 {
		retrySecs = 1
	}
	return false, 0, retrySecs
}

func (rl *RateLimiter) WriteRateHeaders(h http.Header, remaining int) {
	if rl == nil {
		return
	}
	h.Set("X-RateLimit-Limit", strconv.Itoa(int(rl.burst)))
	h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
}
