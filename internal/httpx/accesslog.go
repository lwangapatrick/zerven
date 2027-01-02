package httpx

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

type statusRecorder struct {
	http.ResponseWriter
	status    int
	bytes     int64
	note      string
	clientIP  string
	host      string
	user      string
	requestID string
}

// AccessLogEntry is the single-line JSON access log record emitted when -log-format json is active.
type AccessLogEntry struct {
	Timestamp  time.Time `json:"ts"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	Bytes      int64     `json:"bytes"`
	DurationUS int64     `json:"duration_us"`
	ClientIP   string    `json:"client_ip"`
	Host       string    `json:"host"`
	User       string    `json:"user,omitempty"`
	RequestID  string    `json:"request_id,omitempty"`
	Note       string    `json:"note"`
}

func (sr *statusRecorder) WriteHeader(code int) {
	if code < 100 || code >= 200 || code == http.StatusSwitchingProtocols {
		sr.status = code
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(b)
	sr.bytes += int64(n)
	return n, err
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support http.Hijacker")
	}
	if sr.status == 0 {
		sr.status = http.StatusSwitchingProtocols
	}
	return h.Hijack()
}

// SetNote appends a diagnostic note (such as "br-sidecar", "spa-fallback", or "lb->...") to the active access log entry.
func SetNote(w http.ResponseWriter, note string) {
	for cur := w; cur != nil; {
		if sr, ok := cur.(*statusRecorder); ok {
			if sr.note == "" {
				sr.note = note
			} else {
				sr.note = sr.note + "," + note
			}
			return
		}
		u, ok := cur.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		cur = u.Unwrap()
	}
}

// SetAccessIdentity records resolved client IP, forwarded host, and authenticated Basic Auth user on the access log entry.
func SetAccessIdentity(w http.ResponseWriter, clientIP, host, user string) {
	for cur := w; cur != nil; {
		if sr, ok := cur.(*statusRecorder); ok {
			if clientIP != "" {
				sr.clientIP = clientIP
			}
			if host != "" {
				sr.host = host
			}
			if user != "" {
				sr.user = user
			}
			return
		}
		u, ok := cur.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		cur = u.Unwrap()
	}
}

// SetAccessRequestID attaches the active request correlation ID to the access log entry.
func SetAccessRequestID(w http.ResponseWriter, reqID string) {
	if reqID == "" {
		return
	}
	for cur := w; cur != nil; {
		if sr, ok := cur.(*statusRecorder); ok {
			sr.requestID = reqID
			return
		}
		u, ok := cur.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		cur = u.Unwrap()
	}
}

// SanitizeTextLogField escapes control bytes (< 0x20 and 0x7f), backslashes, and
// whitespace in text-mode log tokens so untrusted URLs, Host headers, or usernames
// can never forge extra log lines or inject terminal escape sequences.
func SanitizeTextLogField(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			sb.WriteString(`\\`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			_, _ = fmt.Fprintf(&sb, `\x%02x`, c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// IdentityResolver extracts (clientIP, forwardedHost) for access logging before handler dispatch.
type IdentityResolver func(r *http.Request) (clientIP, host string)

// WrapAccessLogger wraps inner with text or single-line JSON access logging (omitting raw query strings).
func WrapAccessLogger(inner http.Handler, quiet bool, logFormat string, resolveID IdentityResolver) http.Handler {
	return WrapAccessLoggerWithMetrics(inner, quiet, logFormat, resolveID, nil)
}

// WrapAccessLoggerWithMetrics wraps inner with access logging and optional lock-free Prometheus status/byte accounting.
func WrapAccessLoggerWithMetrics(inner http.Handler, quiet bool, logFormat string, resolveID IdentityResolver, metrics *MetricsCollector) http.Handler {
	if quiet && metrics == nil {
		return inner
	}
	if quiet {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &statusRecorder{ResponseWriter: w}
			inner.ServeHTTP(rec, r)
			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			metrics.RecordResponse(rec.status, rec.bytes)
		})
	}
	var jsonLog *log.Logger
	if logFormat == "json" {
		// Serialize writes without adding the default logger's text prefix.
		jsonLog = log.New(log.Writer(), "", 0)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestPath := r.URL.Path // snapshot original wire path before rewrites; excludes RawQuery
		var clientIP, host string
		if resolveID != nil {
			clientIP, host = resolveID(r)
		}
		rec := &statusRecorder{
			ResponseWriter: w,
			clientIP:       clientIP,
			host:           host,
		}
		inner.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		metrics.RecordResponse(rec.status, rec.bytes)
		if rec.requestID == "" {
			rec.requestID = rec.Header().Get("X-Request-Id")
		}
		if jsonLog != nil {
			line, err := json.Marshal(AccessLogEntry{
				Timestamp:  start.UTC(),
				Method:     r.Method,
				Path:       requestPath,
				Status:     rec.status,
				Bytes:      rec.bytes,
				DurationUS: time.Since(start).Microseconds(),
				ClientIP:   rec.clientIP,
				Host:       rec.host,
				User:       rec.user,
				RequestID:  rec.requestID,
				Note:       rec.note,
			})
			if err != nil {
				log.Printf("encoding access log: %v", err)
				return
			}
			jsonLog.Printf("%s", line)
			return
		}
		note := ""
		if rec.note != "" {
			note = " [" + SanitizeTextLogField(rec.note) + "]"
		}
		safeMethod := SanitizeTextLogField(r.Method)
		safePath := SanitizeTextLogField(requestPath)
		safeIP := SanitizeTextLogField(rec.clientIP)
		if safeIP == "" {
			safeIP = "-"
		}
		safeHost := SanitizeTextLogField(rec.host)
		if safeHost == "" {
			safeHost = "-"
		}
		userSuffix := ""
		if rec.user != "" {
			userSuffix = " user=" + SanitizeTextLogField(rec.user)
		}
		reqIDSuffix := ""
		if rec.requestID != "" {
			reqIDSuffix = " req_id=" + SanitizeTextLogField(rec.requestID)
		}
		// Omit raw query strings in both text and JSON access logs so query tokens/codes never leak to stderr.
		log.Printf("%s %d %s (%d B)%s %s client=%s host=%s%s%s",
			safeMethod, rec.status, safePath, rec.bytes, note, time.Since(start).Round(time.Microsecond),
			safeIP, safeHost, userSuffix, reqIDSuffix)
	})
}
