package httpx

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	// DefaultWriteIdleTimeout is the per-write sliding socket deadline for responses.
	DefaultWriteIdleTimeout = 60 * time.Second
	// DefaultReadIdleTimeout is the per-read sliding socket deadline for proxied request bodies.
	DefaultReadIdleTimeout = 30 * time.Second

	maxDeadlineRefreshCoalesce = 250 * time.Millisecond
	prodSendfileSliceBytes     = 1 << 20  // 1 MiB zero-copy sendfile slice for >= 2s timeouts
	shortSendfileSliceBytes    = 64 << 10 // 64 KiB zero-copy sendfile slice for sub-2s timeouts
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func deadlineRefreshStep(timeout time.Duration) time.Duration {
	step := timeout / 4
	if step > maxDeadlineRefreshCoalesce {
		return maxDeadlineRefreshCoalesce
	}
	return step
}

// SlidingWriteDeadlineWriter refreshes a socket write deadline as response bytes make
// progress rather than clearing the socket write deadline to infinity, while implementing
// io.ReaderFrom so static assets and precompressed sidecars retain kernel zero-copy sendfile(2).
type SlidingWriteDeadlineWriter struct {
	http.ResponseWriter
	rc          *http.ResponseController
	timeout     time.Duration
	refreshStep time.Duration
	nextRefresh time.Time
}

// NewSlidingWriteDeadlineWriter wraps w so response progress refreshes the socket write deadline by timeout.
func NewSlidingWriteDeadlineWriter(w http.ResponseWriter, timeout time.Duration) http.ResponseWriter {
	return NewSlidingWriteDeadlineWriterWithInitial(w, timeout, timeout)
}

// NewSlidingWriteDeadlineWriterWithInitial sets an initial pre-header socket write deadline
// (e.g. accommodating a longer upstream `proxy-timeout` while waiting for first response headers)
// and switches to streamTimeout sliding refreshes once response headers/bytes begin streaming.
func NewSlidingWriteDeadlineWriterWithInitial(w http.ResponseWriter, initialTimeout, streamTimeout time.Duration) http.ResponseWriter {
	if streamTimeout <= 0 && initialTimeout <= 0 {
		return w
	}
	if streamTimeout <= 0 {
		streamTimeout = initialTimeout
	}
	if initialTimeout < streamTimeout {
		initialTimeout = streamTimeout
	}
	rc := http.NewResponseController(w)
	now := time.Now()
	_ = rc.SetWriteDeadline(now.Add(initialTimeout))
	step := deadlineRefreshStep(streamTimeout)
	nextRef := now.Add(step)
	if initialTimeout > streamTimeout {
		// Force the first WriteHeader/Write call to tighten the socket write deadline down to streamTimeout.
		nextRef = now
	}
	return &SlidingWriteDeadlineWriter{
		ResponseWriter: w,
		rc:             rc,
		timeout:        streamTimeout,
		refreshStep:    step,
		nextRefresh:    nextRef,
	}
}

func (sw *SlidingWriteDeadlineWriter) maybeRefresh() {
	if sw.rc == nil || sw.timeout <= 0 {
		return
	}
	now := time.Now()
	if sw.refreshStep > 0 && now.Before(sw.nextRefresh) {
		return
	}
	_ = sw.rc.SetWriteDeadline(now.Add(sw.timeout))
	sw.nextRefresh = now.Add(sw.refreshStep)
}

func (sw *SlidingWriteDeadlineWriter) sliceBytes() int64 {
	if sw.timeout > 0 && sw.timeout < 2*time.Second {
		return shortSendfileSliceBytes
	}
	return prodSendfileSliceBytes
}

func (sw *SlidingWriteDeadlineWriter) WriteHeader(code int) {
	sw.maybeRefresh()
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *SlidingWriteDeadlineWriter) Write(b []byte) (int, error) {
	sw.maybeRefresh()
	return sw.ResponseWriter.Write(b)
}

type swWriterOnly struct {
	io.Writer
}

// ReadFrom preserves zero-copy sendfile(2) on the underlying http.ResponseWriter while
// slicing large transfers so each slice refreshes the sliding socket write deadline.
func (sw *SlidingWriteDeadlineWriter) ReadFrom(src io.Reader) (int64, error) {
	if rf, ok := sw.ResponseWriter.(io.ReaderFrom); ok {
		step := sw.sliceBytes()
		if lr, isLR := src.(*io.LimitedReader); isLR {
			if lr.N <= step {
				sw.maybeRefresh()
				return rf.ReadFrom(lr)
			}
			var total int64
			for lr.N > 0 {
				sw.maybeRefresh()
				want := lr.N
				if want > step {
					want = step
				}
				chunkLR := io.LimitedReader{R: lr.R, N: want}
				n, err := rf.ReadFrom(&chunkLR)
				lr.N -= n
				total += n
				if err != nil || n == 0 {
					return total, err
				}
			}
			return total, nil
		}

		var total int64
		for {
			sw.maybeRefresh()
			chunkLR := io.LimitedReader{R: src, N: step}
			n, err := rf.ReadFrom(&chunkLR)
			total += n
			if err != nil || n < step {
				return total, err
			}
		}
	}

	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(swWriterOnly{sw}, src, *bufPtr)
}

func (sw *SlidingWriteDeadlineWriter) Flush() {
	sw.maybeRefresh()
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sw *SlidingWriteDeadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support http.Hijacker")
	}
	conn, brw, err := h.Hijack()
	if err == nil && conn != nil {
		// Clear HTTP request/response deadlines only once an actual 101 Switching Protocols upgrade hijacks the socket.
		_ = conn.SetDeadline(time.Time{})
	}
	return conn, brw, err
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
	nextRefresh  time.Time
}

func (sr *SlidingReadDeadlineBody) maybeRefresh(force bool) {
	if sr.RC == nil || sr.Timeout <= 0 {
		return
	}
	now := time.Now()
	if !force && !sr.nextRefresh.IsZero() && now.Before(sr.nextRefresh) {
		return
	}
	_ = sr.RC.SetReadDeadline(now.Add(sr.Timeout))
	if sr.WriteTimeout > 0 {
		_ = sr.RC.SetWriteDeadline(now.Add(sr.WriteTimeout))
	}
	sr.nextRefresh = now.Add(deadlineRefreshStep(sr.Timeout))
}

func (sr *SlidingReadDeadlineBody) Read(p []byte) (int, error) {
	sr.maybeRefresh(sr.nextRefresh.IsZero())
	n, err := sr.ReadCloser.Read(p)
	if n > 0 {
		sr.maybeRefresh(false)
	}
	return n, err
}
