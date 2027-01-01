package httpx

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	// DefaultWriteIdleTimeout is the per-write sliding socket deadline for responses.
	DefaultWriteIdleTimeout = 60 * time.Second
	// DefaultReadIdleTimeout is the per-read sliding socket deadline for proxied request bodies.
	DefaultReadIdleTimeout = 30 * time.Second
)

// SlidingWriteDeadlineWriter refreshes a socket write deadline immediately before each
// response write rather than clearing the socket write deadline to infinity.
// Quiet SSE streams can remain idle between events indefinitely without timing out,
// while stalled zero-window TCP clients fail cleanly within `timeout` instead of leaking goroutines.
type SlidingWriteDeadlineWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
}

// NewSlidingWriteDeadlineWriter wraps w so every write refreshes the socket write deadline by timeout.
func NewSlidingWriteDeadlineWriter(w http.ResponseWriter, timeout time.Duration) http.ResponseWriter {
	if timeout <= 0 {
		return w
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(timeout))
	return &SlidingWriteDeadlineWriter{
		ResponseWriter: w,
		rc:             rc,
		timeout:        timeout,
	}
}

func (sw *SlidingWriteDeadlineWriter) WriteHeader(code int) {
	if sw.rc != nil && sw.timeout > 0 {
		_ = sw.rc.SetWriteDeadline(time.Now().Add(sw.timeout))
	}
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *SlidingWriteDeadlineWriter) Write(b []byte) (int, error) {
	if sw.rc != nil && sw.timeout > 0 {
		_ = sw.rc.SetWriteDeadline(time.Now().Add(sw.timeout))
	}
	return sw.ResponseWriter.Write(b)
}

func (sw *SlidingWriteDeadlineWriter) Flush() {
	if sw.rc != nil && sw.timeout > 0 {
		_ = sw.rc.SetWriteDeadline(time.Now().Add(sw.timeout))
	}
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sw *SlidingWriteDeadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support http.Hijacker")
	}
	return h.Hijack()
}

func (sw *SlidingWriteDeadlineWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

// SlidingReadDeadlineBody extends the client connection's read deadline (and optional
// write deadline so HTTP/2 WINDOW_UPDATE and 100-Continue frames never expire mid-upload)
// whenever an incoming request body makes progress, while still timing out stalled uploads.
type SlidingReadDeadlineBody struct {
	io.ReadCloser
	RC           *http.ResponseController
	Timeout      time.Duration
	WriteTimeout time.Duration
}

func (sr *SlidingReadDeadlineBody) Read(p []byte) (int, error) {
	if sr.RC != nil && sr.Timeout > 0 {
		now := time.Now()
		_ = sr.RC.SetReadDeadline(now.Add(sr.Timeout))
		if sr.WriteTimeout > 0 {
			_ = sr.RC.SetWriteDeadline(now.Add(sr.WriteTimeout))
		}
	}
	n, err := sr.ReadCloser.Read(p)
	if n > 0 && sr.RC != nil && sr.Timeout > 0 {
		now := time.Now()
		_ = sr.RC.SetReadDeadline(now.Add(sr.Timeout))
		if sr.WriteTimeout > 0 {
			_ = sr.RC.SetWriteDeadline(now.Add(sr.WriteTimeout))
		}
	}
	return n, err
}
