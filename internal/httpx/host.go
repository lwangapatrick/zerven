package httpx

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// IsValidSANHostname reports whether h is a valid DNS hostname label sequence.
func IsValidSANHostname(h string) bool {
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil {
		return false
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// NormalizeHostHeader strips an optional `:port` and trailing FQDN dot from an
// HTTP `Host` header or TLS SNI server name and lowercases it for lookup.
func NormalizeHostHeader(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") {
		if splitHost, _, err := net.SplitHostPort(h); err == nil {
			h = splitHost
		} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		}
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// NormalizeSitePattern validates a `"sites"` key from `zerven.json`, allowing
// exact hostnames (`app.example.com`, `localhost`) or single-label leading
// wildcards (`*.example.com`).
func NormalizeSitePattern(pattern string) (string, error) {
	p := strings.TrimSpace(strings.ToLower(pattern))
	p = strings.TrimSuffix(p, ".")
	if p == "" {
		return "", errors.New("empty site hostname in sites configuration")
	}
	if strings.Contains(p, "/") || strings.Contains(p, ":") || strings.ContainsAny(p, " \t\r\n") {
		return "", fmt.Errorf("invalid site hostname %q (must not contain scheme, path, port, or spaces)", pattern)
	}
	if strings.HasPrefix(p, "*.") {
		rest := p[2:]
		if rest == "" || strings.Contains(rest, "*") || !strings.Contains(rest, ".") || !IsValidSANHostname(rest) {
			return "", fmt.Errorf("invalid wildcard site hostname %q (expected '*.domain.tld')", pattern)
		}
		return p, nil
	}
	if strings.Contains(p, "*") {
		return "", fmt.Errorf("invalid wildcard placement in site hostname %q (only leading '*.domain.tld' is supported)", pattern)
	}
	if p != "localhost" && net.ParseIP(p) == nil && !IsValidSANHostname(p) {
		return "", fmt.Errorf("invalid site hostname %q", pattern)
	}
	return p, nil
}

// IsLoopbackOrIPHost reports whether rawHost is empty, localhost, *.localhost, or an IP literal.
func IsLoopbackOrIPHost(rawHost string) bool {
	h := NormalizeHostHeader(rawHost)
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	return net.ParseIP(h) != nil
}

// ResolveListenAddr formats the TCP listen address from -addr and -port.
func ResolveListenAddr(addrFlag string, portFlag int) string {
	addr := strings.TrimSpace(addrFlag)
	if addr == "" {
		return fmt.Sprintf(":%d", portFlag)
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(portFlag))
}

// ParseListenAddr validates and normalizes an explicit TCP listen address (such as ":80",
// "80", "127.0.0.1:8080", or "[::]:80") into host:port form with port in 1..65535.
func ParseListenAddr(raw string) (normalized string, port int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("empty listen address")
	}
	if p, pErr := strconv.Atoi(s); pErr == nil {
		if p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("listen port %d out of range (1..65535)", p)
		}
		return fmt.Sprintf(":%d", p), p, nil
	}
	host, portStr, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		return "", 0, fmt.Errorf("invalid listen address %q: %w", raw, splitErr)
	}
	p, pErr := strconv.Atoi(portStr)
	if pErr != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("invalid listen port %q in %q (expected 1..65535)", portStr, raw)
	}
	if host == "" {
		return fmt.Sprintf(":%d", p), p, nil
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), p, nil
}
