package main

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// RunHealthProbe performs a lightweight HTTP health probe so `zerven -probe`
// can act as its own `HEALTHCHECK CMD ["/zerven", "-probe"]` inside `FROM scratch`
// containers where `curl` and `wget` do not exist.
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
