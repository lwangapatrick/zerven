package main

import (
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRateLimitBuckets = 65536

type ipBucket struct {
	tokens   float64
	lastSeen time.Time
}

// ParseTrustedProxyNets parses a list of CIDR ranges or individual IP addresses
// (such as `127.0.0.1`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`) that are permitted
// to supply `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, and `X-Forwarded-Host`.
func ParseTrustedProxyNets(specs []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, raw := range specs {
		for _, tok := range strings.Split(raw, ",") {
			s := strings.TrimSpace(tok)
			if s == "" {
				continue
			}
			if strings.Contains(s, "/") {
				origIP, ipNet, err := net.ParseCIDR(s)
				if err != nil {
					return nil, fmt.Errorf("invalid trusted-proxies CIDR %q: %w", s, err)
				}
				if origIP != nil && !origIP.Equal(ipNet.IP) {
					log.Printf("security notice: trusted-proxies CIDR %q has non-zero host bits; masked to network %q", s, ipNet.String())
				}
				ones, _ := ipNet.Mask.Size()
				if ones == 0 {
					log.Printf("security warning: trusted-proxies includes %q (matches all peers); X-Forwarded-* headers can be spoofed if zerven is directly internet-reachable", ipNet.String())
				}
				nets = append(nets, ipNet)
				continue
			}
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("invalid trusted-proxies IP or CIDR %q", s)
			}
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				bits = 32
			}
			nets = append(nets, &net.IPNet{
				IP:   ip,
				Mask: net.CIDRMask(bits, bits),
			})
		}
	}
	return nets, nil
}

func peerHostFromRemoteAddr(remoteAddr string) string {
	ra := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(ra); err == nil && host != "" {
		return host
	}
	return strings.Trim(ra, "[]")
}

func isTrustedProxyPeer(remoteAddr string, trustAll bool, nets []*net.IPNet) bool {
	if len(nets) > 0 {
		ip := net.ParseIP(peerHostFromRemoteAddr(remoteAddr))
		if ip == nil {
			return false
		}
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	return trustAll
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

func (rl *RateLimiter) clientIP(r *http.Request) string {
	if isTrustedProxyPeer(r.RemoteAddr, rl.trustProxy, rl.trustedNets) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			// Walk rightmost-untrusted when CIDRs are configured so client-prepended spoofed XFF hops are ignored.
			parts := strings.Split(xff, ",")
			if len(rl.trustedNets) > 0 {
				for i := len(parts) - 1; i >= 0; i-- {
					hop := strings.TrimSpace(parts[i])
					if hop == "" {
						continue
					}
					if !isTrustedProxyPeer(hop, false, rl.trustedNets) {
						if ip := net.ParseIP(hop); ip != nil {
							return ip.String()
						}
					}
				}
			}
			first := strings.TrimSpace(parts[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	peer := peerHostFromRemoteAddr(r.RemoteAddr)
	if ip := net.ParseIP(peer); ip != nil {
		return ip.String()
	}
	return peer
}

// Allow consumes 1 token for the caller IP, returning (allowed, remainingTokens, retryAfterSeconds).
func (rl *RateLimiter) Allow(r *http.Request) (bool, int, int) {
	if rl == nil {
		return true, 0, 0
	}
	ip := rl.clientIP(r)
	now := time.Now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, exists := rl.buckets[ip]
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
		rl.buckets[ip] = b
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
