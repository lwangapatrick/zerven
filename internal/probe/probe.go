package probe

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// RunHealthProbe performs a lightweight HTTP(S) health probe so `zerven -probe`
// can act as its own `HEALTHCHECK CMD ["/zerven", "-probe"]` inside `FROM scratch`
// containers where `curl` and `wget` do not exist.
//
// Loopback HTTPS targets (`127.0.0.1`, `::1`, `localhost`) accept self-signed
// certificates so container self-probes work out-of-the-box with `-https` and
// internal pod TLS, while refusing off-loopback redirects and enforcing strict
// CA verification for all non-loopback hosts.
func RunHealthProbe(target string, timeout time.Duration) error {
	target = strings.TrimSpace(target)
	if target == "" {
		target = "http://127.0.0.1:8080/healthz"
	} else if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		if strings.HasPrefix(target, ":") {
			target = "http://127.0.0.1" + target + "/healthz"
		} else {
			target = "http://" + target
		}
	}

	client := &http.Client{Timeout: timeout}
	if u, err := url.Parse(target); err == nil && strings.EqualFold(u.Scheme, "https") && isLoopbackHost(u.Hostname()) {
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
			},
		}
		client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
			if !isLoopbackHost(req.URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}

	resp, err := client.Get(target)
	if err != nil {
		return fmt.Errorf("probe %s failed: %w", target, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("probe %s returned non-2xx status %d", target, resp.StatusCode)
	}
	return nil
}
