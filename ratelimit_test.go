package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRateLimiterIPv6Slash64SubnetBucketing(t *testing.T) {
	rl := NewRateLimiter(1, 2, false)
	defer rl.Close()

	// Three distinct 128-bit hosts inside the same 2001:db8:abcd:12::/64 allocation
	// must share one token bucket (burst = 2).
	if ok, _, _ := rl.AllowIP("2001:db8:abcd:0012::1"); !ok {
		t.Fatal("first request in /64 should be allowed")
	}
	if ok, _, _ := rl.AllowIP("2001:db8:abcd:12:dead:beef:cafe:9999"); !ok {
		t.Fatal("second request in /64 (different IID) should consume second burst token")
	}
	if ok, _, retry := rl.AllowIP("2001:db8:abcd:0012:1111:2222:3333:4444"); ok || retry < 1 {
		t.Fatalf("third request in same /64 should be rate-limited; got ok=%v retry=%d", ok, retry)
	}

	// Neighboring /64 allocation gets an independent bucket.
	if ok, _, _ := rl.AllowIP("2001:db8:abcd:0013::1"); !ok {
		t.Fatal("distinct /64 subnet should have its own bucket")
	}

	// IPv4-mapped IPv6 shares the canonical IPv4 bucket rather than a shared ::ffff:0:0/64 bucket.
	if ok, _, _ := rl.AllowIP("203.0.113.42"); !ok {
		t.Fatal("first IPv4 request should be allowed")
	}
	if ok, _, _ := rl.AllowIP("::ffff:203.0.113.42"); !ok {
		t.Fatal("second IPv4-mapped request for same IPv4 should consume second burst token")
	}
	if ok, _, _ := rl.AllowIP("203.0.113.42"); ok {
		t.Fatal("third request across IPv4 / IPv4-mapped spellings should share exhausted bucket")
	}
	if ok, _, _ := rl.AllowIP("::ffff:198.51.100.7"); !ok {
		t.Fatal("distinct IPv4-mapped IPv6 host must not share bucket with ::ffff:203.0.113.42")
	}
}

func BenchmarkRateLimiterParallelIPv6(b *testing.B) {
	rl := NewRateLimiter(1_000_000, 1_000_000, false)
	defer rl.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[2001:db8:abcd:12:dead:beef:cafe:1]:54321"

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rl.Allow(req)
		}
	})
}
