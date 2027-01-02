package httpx

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// UpstreamMetricPoint represents one upstream backend's point-in-time health and counters.
type UpstreamMetricPoint struct {
	Site          string
	Prefix        string
	Backend       string
	Healthy       bool
	InFlight      int64
	RequestsTotal uint64
	FailuresTotal uint64
}

// TLSCertMetricPoint reports X.509 leaf expiry telemetry for one configured TLS certificate.
type TLSCertMetricPoint struct {
	Site          string
	NotAfterUnix  int64
	DaysRemaining float64
}

// RuntimeMetricsSnapshot aggregates live runtime gauges and per-component counters at scrape time.
type RuntimeMetricsSnapshot struct {
	RequestsInFlight    int64
	RateLimitRejections uint64
	ConnLimitRejections uint64
	StaticCacheHits     uint64
	StaticCacheMisses   uint64
	Upstreams           []UpstreamMetricPoint
	TLSCertificates     []TLSCertMetricPoint
}

// MetricsCollector records zero-dependency, bounded-cardinality Prometheus server metrics
// across HTTP status classes, response bytes, reloads, and active runtime snapshots.
type MetricsCollector struct {
	startTimeUnix      int64
	reloadsTotal       atomic.Uint64
	requestsByClass    [5]atomic.Uint64 // 0=1xx, 1=2xx, 2=3xx, 3=4xx, 4=5xx
	responseBytesTotal atomic.Uint64
}

// NewMetricsCollector creates a new lock-free MetricsCollector anchored at time.Now().
func NewMetricsCollector() *MetricsCollector {
	return &MetricsCollector{
		startTimeUnix: time.Now().UTC().Unix(),
	}
}

// RecordReload increments zerven_config_reloads_total after a successful SIGHUP reload.
func (m *MetricsCollector) RecordReload() {
	if m != nil {
		m.reloadsTotal.Add(1)
	}
}

// RecordResponse increments HTTP status-class and response-byte counters in O(1) lock-free atomics.
func (m *MetricsCollector) RecordResponse(status int, bytes int64) {
	if m == nil {
		return
	}
	idx := (status / 100) - 1
	if idx < 0 || idx >= len(m.requestsByClass) {
		idx = 4
	}
	m.requestsByClass[idx].Add(1)
	if bytes > 0 {
		m.responseBytesTotal.Add(uint64(bytes))
	}
}

func escapePromLabelValue(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '\n':
			sb.WriteString(`\n`)
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

var promStatusClasses = [5]string{"1xx", "2xx", "3xx", "4xx", "5xx"}

// WritePrometheus renders standard Prometheus text exposition format (version 0.0.4).
func (m *MetricsCollector) WritePrometheus(w http.ResponseWriter, r *http.Request, policy *HeaderPolicy, snap RuntimeMetricsSnapshot) {
	policy.Effective().Apply(w.Header(), r, "/metrics", false)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	SetNote(w, "metrics")

	var sb strings.Builder
	sb.Grow(2048)

	sb.WriteString("# HELP zerven_up Whether the zerven HTTP server is up (always 1).\n")
	sb.WriteString("# TYPE zerven_up gauge\n")
	sb.WriteString("zerven_up 1\n")

	startUnix := time.Now().UTC().Unix()
	var reloads uint64
	var classes [5]uint64
	var respBytes uint64
	if m != nil {
		startUnix = m.startTimeUnix
		reloads = m.reloadsTotal.Load()
		for i := range classes {
			classes[i] = m.requestsByClass[i].Load()
		}
		respBytes = m.responseBytesTotal.Load()
	}

	_, _ = fmt.Fprintf(&sb, "# HELP zerven_start_time_seconds Unix epoch timestamp when zerven started.\n# TYPE zerven_start_time_seconds gauge\nzerven_start_time_seconds %d\n", startUnix)
	_, _ = fmt.Fprintf(&sb, "# HELP zerven_config_reloads_total Successful SIGHUP configuration reloads.\n# TYPE zerven_config_reloads_total counter\nzerven_config_reloads_total %d\n", reloads)

	sb.WriteString("# HELP zerven_http_requests_total Completed HTTP requests partitioned by status class.\n")
	sb.WriteString("# TYPE zerven_http_requests_total counter\n")
	for i, cls := range promStatusClasses {
		_, _ = fmt.Fprintf(&sb, "zerven_http_requests_total{status_class=%q} %d\n", cls, classes[i])
	}

	_, _ = fmt.Fprintf(&sb, "# HELP zerven_http_response_bytes_total Total HTTP response body bytes written.\n# TYPE zerven_http_response_bytes_total counter\nzerven_http_response_bytes_total %d\n", respBytes)
	_, _ = fmt.Fprintf(&sb, "# HELP zerven_http_requests_in_flight Currently active in-flight HTTP, SSE, and WebSocket requests.\n# TYPE zerven_http_requests_in_flight gauge\nzerven_http_requests_in_flight %d\n", snap.RequestsInFlight)
	_, _ = fmt.Fprintf(&sb, "# HELP zerven_rate_limit_rejections_total Requests rejected by per-IP token-bucket rate limiting (429).\n# TYPE zerven_rate_limit_rejections_total counter\nzerven_rate_limit_rejections_total %d\n", snap.RateLimitRejections)
	_, _ = fmt.Fprintf(&sb, "# HELP zerven_conn_limit_rejections_total Requests rejected by active stream concurrency caps (-max-conns / -max-conns-per-ip).\n# TYPE zerven_conn_limit_rejections_total counter\nzerven_conn_limit_rejections_total %d\n", snap.ConnLimitRejections)
	_, _ = fmt.Fprintf(&sb, "# HELP zerven_static_cache_hits_total Static asset metadata/RAM cache hits.\n# TYPE zerven_static_cache_hits_total counter\nzerven_static_cache_hits_total %d\n", snap.StaticCacheHits)
	_, _ = fmt.Fprintf(&sb, "# HELP zerven_static_cache_misses_total Static asset metadata/RAM cache misses.\n# TYPE zerven_static_cache_misses_total counter\nzerven_static_cache_misses_total %d\n", snap.StaticCacheMisses)

	if len(snap.Upstreams) > 0 {
		sb.WriteString("# HELP zerven_upstream_healthy Whether the upstream backend is currently healthy (1 = healthy, 0 = dead/cooldown).\n")
		sb.WriteString("# TYPE zerven_upstream_healthy gauge\n")
		for _, u := range snap.Upstreams {
			val := 0
			if u.Healthy {
				val = 1
			}
			_, _ = fmt.Fprintf(&sb, "zerven_upstream_healthy{site=\"%s\",prefix=\"%s\",backend=\"%s\"} %d\n",
				escapePromLabelValue(u.Site), escapePromLabelValue(u.Prefix), escapePromLabelValue(u.Backend), val)
		}

		sb.WriteString("# HELP zerven_upstream_requests_in_flight Active in-flight requests currently routed to this upstream backend.\n")
		sb.WriteString("# TYPE zerven_upstream_requests_in_flight gauge\n")
		for _, u := range snap.Upstreams {
			_, _ = fmt.Fprintf(&sb, "zerven_upstream_requests_in_flight{site=\"%s\",prefix=\"%s\",backend=\"%s\"} %d\n",
				escapePromLabelValue(u.Site), escapePromLabelValue(u.Prefix), escapePromLabelValue(u.Backend), u.InFlight)
		}

		sb.WriteString("# HELP zerven_upstream_requests_total Total requests dispatched to this upstream backend.\n")
		sb.WriteString("# TYPE zerven_upstream_requests_total counter\n")
		for _, u := range snap.Upstreams {
			_, _ = fmt.Fprintf(&sb, "zerven_upstream_requests_total{site=\"%s\",prefix=\"%s\",backend=\"%s\"} %d\n",
				escapePromLabelValue(u.Site), escapePromLabelValue(u.Prefix), escapePromLabelValue(u.Backend), u.RequestsTotal)
		}

		sb.WriteString("# HELP zerven_upstream_failures_total Transport and 502/503/504 gateway failures observed on this upstream backend.\n")
		sb.WriteString("# TYPE zerven_upstream_failures_total counter\n")
		for _, u := range snap.Upstreams {
			_, _ = fmt.Fprintf(&sb, "zerven_upstream_failures_total{site=\"%s\",prefix=\"%s\",backend=\"%s\"} %d\n",
				escapePromLabelValue(u.Site), escapePromLabelValue(u.Prefix), escapePromLabelValue(u.Backend), u.FailuresTotal)
		}
	}

	if len(snap.TLSCertificates) > 0 {
		sb.WriteString("# HELP zerven_tls_certificate_not_after_seconds Unix epoch timestamp when the configured TLS leaf certificate expires.\n")
		sb.WriteString("# TYPE zerven_tls_certificate_not_after_seconds gauge\n")
		for _, c := range snap.TLSCertificates {
			_, _ = fmt.Fprintf(&sb, "zerven_tls_certificate_not_after_seconds{site=\"%s\"} %d\n",
				escapePromLabelValue(c.Site), c.NotAfterUnix)
		}

		sb.WriteString("# HELP zerven_tls_certificate_days_remaining Days remaining before the configured TLS leaf certificate expires.\n")
		sb.WriteString("# TYPE zerven_tls_certificate_days_remaining gauge\n")
		for _, c := range snap.TLSCertificates {
			_, _ = fmt.Fprintf(&sb, "zerven_tls_certificate_days_remaining{site=\"%s\"} %.2f\n",
				escapePromLabelValue(c.Site), c.DaysRemaining)
		}
	}

	out := sb.String()
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(out)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, out)
	}
}
