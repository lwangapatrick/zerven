package ingress

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRateLimitBuckets = 65536

var ipv6Slash64Mask = net.CIDRMask(64, 128)

// normalizeRateLimitIPKey keys IPv4 clients by their exact address (including
// IPv4-mapped IPv6 spellings such as `::ffff:203.0.113.42`) and IPv6 clients by
// their `/64` subnet prefix so rotating SLAAC / privacy-extension interface IDs
// within one `/64` allocation cannot multiply rate-limit quotas or evict buckets.
func normalizeRateLimitIPKey(rawIP string) string {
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

type ipBucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter implements a pure-Go per-IP token-bucket rate limiter with a hard
// state cap (`maxRateLimitBuckets`) and automatic stale-IP eviction.
type RateLimiter struct {
	rate        float64
	burst       float64
	trustProxy  bool
	trustedNets []*net.IPNet
	mu          sync.Mutex
	buckets     map[string]*ipBucket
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
		buckets:     make(map[string]*ipBucket),
		stopCh:      make(chan struct{}),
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

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-rl.stopCh:
			return
		case now := <-ticker.C:
			rl.mu.Lock()
			for ip, b := range rl.buckets {
				if now.Sub(b.lastSeen) > 3*time.Minute {
					delete(rl.buckets, ip)
				}
			}
			rl.mu.Unlock()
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
// (bucketing IPv6 addresses by their `/64` prefix), returning (allowed, remainingTokens, retryAfterSeconds).
// Note: one global mutex guards bucket updates and linear stale-bucket eviction at capacity (`65,536`).
func (rl *RateLimiter) AllowIP(ip string) (bool, int, int) {
	if rl == nil {
		return true, 0, 0
	}
	key := normalizeRateLimitIPKey(ip)
	now := time.Now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, exists := rl.buckets[key]
	if !exists {
		if len(rl.buckets) >= maxRateLimitBuckets {
			var oldestKey string
			var oldestTime time.Time
			evicted := 0
			for k, v := range rl.buckets {
				if now.Sub(v.lastSeen) > 30*time.Second {
					delete(rl.buckets, k)
					evicted++
					if evicted >= 256 {
						break
					}
				} else if oldestKey == "" || v.lastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.lastSeen
				}
			}
			if len(rl.buckets) >= maxRateLimitBuckets && oldestKey != "" {
				delete(rl.buckets, oldestKey)
			}
		}
		b = &ipBucket{
			tokens:   rl.burst - 1,
			lastSeen: now,
		}
		rl.buckets[key] = b
		return true, int(math.Floor(b.tokens)), 0
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(rl.burst, b.tokens+elapsed*rl.rate)
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, int(math.Floor(b.tokens)), 0
	}

	needed := 1.0 - b.tokens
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
