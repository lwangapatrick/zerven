package proxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

const minProxyGzipBytes = 1024

var proxyGzipPool = sync.Pool{
	New: func() any {
		// Level 4 balances fast streaming API latency with ~93% of level-6 JSON compression ratio.
		w, _ := gzip.NewWriterLevel(io.Discard, 4)
		return w
	},
}

type proxyGzipMode uint8

const (
	gzipModeUndecided proxyGzipMode = iota
	gzipModePassthrough
	gzipModeBuffered
	gzipModeActive
)

func headerHasNoTransform(h http.Header) bool {
	for _, line := range h.Values("Cache-Control") {
		rem := line
		for rem != "" {
			var part string
			if idx := strings.IndexByte(rem, ','); idx >= 0 {
				part = rem[:idx]
				rem = rem[idx+1:]
			} else {
				part = rem
				rem = ""
			}
			tok, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if strings.EqualFold(strings.TrimSpace(tok), "no-transform") {
				return true
			}
		}
	}
	return false
}

// proxyGzipResponseWriter transparently gzip-compresses eligible reverse-proxied upstream
// responses (such as large `application/json` payloads) when `-gzip` is enabled and the
// client accepts `gzip`, while leaving `text/event-stream` (SSE), WebSockets, pre-encoded
// upstream payloads, `Cache-Control: no-transform`, and `< 1 KiB` responses uncompressed.
type proxyGzipResponseWriter struct {
	http.ResponseWriter
	statusCode int
	headerSeen bool
	mode       proxyGzipMode
	gw         *gzip.Writer
	lookahead  []byte
}

func shouldWrapProxyGzip(enableComp, isUpgrade bool, r *http.Request) bool {
	if !enableComp || isUpgrade || r == nil {
		return false
	}
	if r.Method == http.MethodHead {
		return false
	}
	return httpx.AcceptsGzip(r)
}

func (pw *proxyGzipResponseWriter) startGzip() {
	h := pw.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	if etag := h.Get("ETag"); etag != "" {
		h.Set("ETag", httpx.WeakenETag(etag))
	}
	httpx.SetNote(pw.ResponseWriter, "proxy-gzip")
	gw := proxyGzipPool.Get().(*gzip.Writer)
	gw.Reset(pw.ResponseWriter)
	pw.gw = gw
	pw.mode = gzipModeActive
	pw.ResponseWriter.WriteHeader(pw.statusCode)
}

func (pw *proxyGzipResponseWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		pw.ResponseWriter.WriteHeader(code)
		return
	}
	if pw.headerSeen {
		return
	}
	pw.headerSeen = true
	pw.statusCode = code

	h := pw.Header()
	ineligibleStatus := code < 200 ||
		code == http.StatusNoContent ||
		code == http.StatusPartialContent ||
		code == http.StatusNotModified

	if ineligibleStatus ||
		h.Get("Content-Encoding") != "" ||
		h.Get("Content-Range") != "" ||
		headerHasNoTransform(h) ||
		!httpx.IsCompressibleContentType(h.Get("Content-Type")) {
		pw.mode = gzipModePassthrough
		pw.ResponseWriter.WriteHeader(code)
		return
	}

	httpx.AddVaryToken(h, "Accept-Encoding")

	if clStr := strings.TrimSpace(h.Get("Content-Length")); clStr != "" {
		if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil {
			if cl < minProxyGzipBytes {
				pw.mode = gzipModePassthrough
				pw.ResponseWriter.WriteHeader(code)
				return
			}
			pw.startGzip()
			return
		}
	}

	pw.mode = gzipModeBuffered
}

func (pw *proxyGzipResponseWriter) Write(p []byte) (int, error) {
	if !pw.headerSeen {
		pw.WriteHeader(http.StatusOK)
	}
	switch pw.mode {
	case gzipModePassthrough:
		return pw.ResponseWriter.Write(p)
	case gzipModeActive:
		return pw.gw.Write(p)
	case gzipModeBuffered:
		if len(pw.lookahead)+len(p) >= minProxyGzipBytes {
			pw.startGzip()
			if len(pw.lookahead) > 0 {
				if _, err := pw.gw.Write(pw.lookahead); err != nil {
					return 0, err
				}
				pw.lookahead = pw.lookahead[:0]
			}
			return pw.gw.Write(p)
		}
		if pw.lookahead == nil {
			pw.lookahead = make([]byte, 0, minProxyGzipBytes)
		}
		pw.lookahead = append(pw.lookahead, p...)
		return len(p), nil
	default:
		return pw.ResponseWriter.Write(p)
	}
}

func (pw *proxyGzipResponseWriter) Flush() {
	switch pw.mode {
	case gzipModeBuffered:
		if len(pw.lookahead) == 0 {
			// ReverseProxy (FlushInterval = -1) flushes immediately after WriteHeader before reading body bytes;
			// wait for the first body read before committing between gzip and passthrough.
			return
		}
		// Small streaming chunk (< 1 KiB) flushed after body write: emit immediately without gzip delay.
		pw.mode = gzipModePassthrough
		pw.ResponseWriter.WriteHeader(pw.statusCode)
		_, _ = pw.ResponseWriter.Write(pw.lookahead)
		pw.lookahead = pw.lookahead[:0]
	case gzipModeActive:
		if pw.gw != nil {
			_ = pw.gw.Flush()
		}
	}
	if f, ok := pw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (pw *proxyGzipResponseWriter) Close() {
	switch pw.mode {
	case gzipModeBuffered:
		h := pw.Header()
		h.Set("Content-Length", strconv.Itoa(len(pw.lookahead)))
		pw.mode = gzipModePassthrough
		pw.ResponseWriter.WriteHeader(pw.statusCode)
		if len(pw.lookahead) > 0 {
			_, _ = pw.ResponseWriter.Write(pw.lookahead)
			pw.lookahead = pw.lookahead[:0]
		}
	case gzipModeActive:
		if pw.gw != nil {
			_ = pw.gw.Close()
			pw.gw.Reset(io.Discard)
			proxyGzipPool.Put(pw.gw)
			pw.gw = nil
		}
	}
}

func (pw *proxyGzipResponseWriter) Unwrap() http.ResponseWriter {
	return pw.ResponseWriter
}
