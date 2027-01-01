package ingress

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// ParseTrustedProxyNets parses a list of CIDR ranges or individual IP addresses
// permitted to supply X-Forwarded-For, X-Real-IP, X-Forwarded-Proto, and X-Forwarded-Host.
// Fail-closed validation rejects non-zero host bits and `/0` catch-all CIDRs.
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
				ones, _ := ipNet.Mask.Size()
				if ones == 0 {
					return nil, fmt.Errorf("invalid trusted-proxies CIDR %q: /0 wildcard trusts every internet peer; list explicit proxy CIDRs instead", s)
				}
				if origIP != nil && !origIP.Equal(ipNet.IP) {
					return nil, fmt.Errorf("invalid trusted-proxies CIDR %q: non-zero host bits (did you mean %q or %s/32?)", s, ipNet.String(), origIP.String())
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

// PeerHostFromRemoteAddr extracts the bare IP/host from a net/http RemoteAddr string.
func PeerHostFromRemoteAddr(remoteAddr string) string {
	ra := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(ra); err == nil && host != "" {
		return host
	}
	return strings.Trim(ra, "[]")
}

// IsTrustedProxyPeer reports whether remoteAddr belongs to a trusted proxy peer.
func IsTrustedProxyPeer(remoteAddr string, trustAll bool, nets []*net.IPNet) bool {
	if len(nets) > 0 {
		ip := net.ParseIP(PeerHostFromRemoteAddr(remoteAddr))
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

// ClientIdentity holds the single canonical client IP and sanitized forwarding metadata
// resolved once at ingress and shared identically between RateLimiter and ReverseProxy.
type ClientIdentity struct {
	ClientIP       string
	PeerIP         string
	PeerTrusted    bool
	ForwardedFor   string
	ForwardedHost  string
	ForwardedProto string
}

func parseIPTokenStripPort(raw string) (net.IP, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	host := PeerHostFromRemoteAddr(s)
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, false
	}
	return ip, true
}

func sanitizeSingleForwardedToken(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return ""
		}
	}
	return s
}

// ResolveClientIdentity derives ClientIP, X-Forwarded-For, X-Forwarded-Host, and
// X-Forwarded-Proto once at the front door, folding all X-Forwarded-For header lines
// identically to net/http/httputil so multi-header XFF smuggling cannot desynchronize
// rate limiting from upstream reverse proxying.
func ResolveClientIdentity(r *http.Request, trustAll bool, trustedNets []*net.IPNet) ClientIdentity {
	peerHost := PeerHostFromRemoteAddr(r.RemoteAddr)
	if parsedPeer, ok := parseIPTokenStripPort(peerHost); ok {
		peerHost = parsedPeer.String()
	}
	peerTrusted := IsTrustedProxyPeer(r.RemoteAddr, trustAll, trustedNets)

	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	host := sanitizeSingleForwardedToken(r.Host)

	id := ClientIdentity{
		ClientIP:       peerHost,
		PeerIP:         peerHost,
		PeerTrusted:    peerTrusted,
		ForwardedFor:   peerHost,
		ForwardedHost:  host,
		ForwardedProto: proto,
	}
	if !peerTrusted {
		return id
	}

	var validHops []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(line, ",") {
			if ip, ok := parseIPTokenStripPort(part); ok {
				validHops = append(validHops, ip.String())
			}
		}
	}

	resolvedFromHeader := false
	if len(validHops) > 0 {
		if len(trustedNets) > 0 {
			for i := len(validHops) - 1; i >= 0; i-- {
				if !IsTrustedProxyPeer(validHops[i], false, trustedNets) {
					id.ClientIP = validHops[i]
					resolvedFromHeader = true
					break
				}
			}
			if !resolvedFromHeader {
				id.ClientIP = validHops[0]
				resolvedFromHeader = true
			}
		} else {
			id.ClientIP = validHops[0]
			resolvedFromHeader = true
		}
	}
	if !resolvedFromHeader {
		if xriIP, ok := parseIPTokenStripPort(r.Header.Get("X-Real-IP")); ok {
			id.ClientIP = xriIP.String()
		}
	}

	chain := append([]string(nil), validHops...)
	if len(chain) == 0 && id.ClientIP != "" && id.ClientIP != peerHost {
		chain = append(chain, id.ClientIP)
	}
	if peerHost != "" {
		chain = append(chain, peerHost)
	}
	id.ForwardedFor = strings.Join(chain, ", ")

	if priorHost := sanitizeSingleForwardedToken(r.Header.Get("X-Forwarded-Host")); priorHost != "" {
		id.ForwardedHost = priorHost
	}
	if priorProto := strings.ToLower(sanitizeSingleForwardedToken(r.Header.Get("X-Forwarded-Proto"))); priorProto == "http" || priorProto == "https" {
		id.ForwardedProto = priorProto
	}
	return id
}
