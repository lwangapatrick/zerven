package server

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type smallBufferListener struct {
	net.Listener
}

func (l smallBufferListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetWriteBuffer(4096)
			_ = tc.SetReadBuffer(4096)
		}
	}
	return c, err
}

type throttledReader struct {
	src       io.Reader
	chunkSize int
	delay     time.Duration
}

func (tr *throttledReader) Read(p []byte) (int, error) {
	if len(p) > tr.chunkSize {
		p = p[:tr.chunkSize]
	}
	time.Sleep(tr.delay)
	return tr.src.Read(p)
}

func TestSlidingTransferDeadlinesOutlastFixedServerTimeouts(t *testing.T) {
	root := t.TempDir()
	blob := make([]byte, 512<<10) // 512 KiB pseudo-random binary asset
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "archive.bin"), blob, 0o600); err != nil {
		t.Fatal(err)
	}

	var uploadedBytes atomic.Int64
	var backendHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		if r.URL.Path == "/api/ping" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "pong")
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, "upstream read failed", http.StatusBadRequest)
			return
		}
		uploadedBytes.Store(n)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "received=%d", n)
	}))
	defer upstream.Close()

	rt, err := NewServerRuntime(config.Config{
		RootDir:                root,
		Quiet:                  true,
		ProxyRules:             []string{"/api/=" + upstream.URL},
		StreamWriteIdleTimeout: 300 * time.Millisecond,
		StreamReadIdleTimeout:  300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           rt.Handler,
		ReadHeaderTimeout: 120 * time.Millisecond,
		ReadTimeout:       120 * time.Millisecond,
		WriteTimeout:      120 * time.Millisecond,
	}
	go func() {
		_ = srv.Serve(smallBufferListener{Listener: rawLn})
	}()
	defer func() { _ = srv.Close() }()

	baseURL := "http://" + rawLn.Addr().String()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Control: nil,
			}).DialContext,
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}
	defer client.CloseIdleConnections()

	// 1. Throttled static download lasting ~500ms (> 4x the fixed 120ms Server.WriteTimeout)
	// must succeed via sliding per-write deadlines in serveStaticFile.
	dlStart := time.Now()
	resp, err := client.Get(baseURL + "/archive.bin")
	if err != nil {
		t.Fatalf("GET /archive.bin: %v", err)
	}
	var got bytes.Buffer
	buf := make([]byte, 16<<10)
	for {
		time.Sleep(16 * time.Millisecond)
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = resp.Body.Close()
			t.Fatalf("throttled static download failed after %v (%d/%d bytes): %v",
				time.Since(dlStart), got.Len(), len(blob), rErr)
		}
	}
	_ = resp.Body.Close()
	if time.Since(dlStart) <= 250*time.Millisecond {
		t.Fatalf("expected throttled download to exceed 120ms WriteTimeout, took %v", time.Since(dlStart))
	}
	if !bytes.Equal(got.Bytes(), blob) {
		t.Fatalf("downloaded payload mismatch: got %d bytes, want %d", got.Len(), len(blob))
	}

	// 2. Throttled proxied upload lasting ~480ms (4x the fixed 120ms Server.ReadTimeout)
	// must succeed because SlidingReadDeadlineBody extends ReadDeadline on progress.
	uploadPayload := bytes.Repeat([]byte("UPLOAD64"), 12<<10) // 96 KiB
	slowBody := &throttledReader{
		src:       bytes.NewReader(uploadPayload),
		chunkSize: 4 << 10,
		delay:     20 * time.Millisecond,
	}
	upReq, err := http.NewRequest(http.MethodPost, baseURL+"/api/upload", io.NopCloser(slowBody))
	if err != nil {
		t.Fatal(err)
	}
	upReq.ContentLength = int64(len(uploadPayload))
	upStart := time.Now()
	upResp, err := client.Do(upReq)
	if err != nil {
		t.Fatalf("throttled POST /api/upload failed after %v: %v", time.Since(upStart), err)
	}
	upRespBody, _ := io.ReadAll(upResp.Body)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK || uploadedBytes.Load() != int64(len(uploadPayload)) {
		t.Fatalf("throttled upload status=%d uploaded=%d want=%d body=%q",
			upResp.StatusCode, uploadedBytes.Load(), len(uploadPayload), string(upRespBody))
	}
	if time.Since(upStart) <= 250*time.Millisecond {
		t.Fatalf("expected throttled upload to exceed 120ms ReadTimeout, took %v", time.Since(upStart))
	}

	// 3. A genuinely stalled upload (pausing 450ms > 300ms StreamReadIdleTimeout mid-body)
	// must still time out cleanly without marking the upstream backend unhealthy.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("initial-chunk"))
		time.Sleep(450 * time.Millisecond)
		_ = pw.Close()
	}()
	stallReq, err := http.NewRequest(http.MethodPost, baseURL+"/api/upload", pr)
	if err != nil {
		t.Fatal(err)
	}
	stallResp, stallErr := client.Do(stallReq)
	if stallErr == nil {
		_ = stallResp.Body.Close()
		if stallResp.StatusCode == http.StatusOK {
			t.Fatalf("expected stalled upload exceeding StreamReadIdleTimeout to fail, got 200 OK")
		}
	}

	// Backend must remain healthy after the client-stalled upload timeout.
	pingResp, err := client.Get(baseURL + "/api/ping")
	if err != nil {
		t.Fatalf("GET /api/ping after stalled upload: %v", err)
	}
	_ = pingResp.Body.Close()
	if pingResp.StatusCode != http.StatusOK {
		t.Fatalf("expected upstream to remain healthy (200) after stalled client upload, got %d", pingResp.StatusCode)
	}
}

type spyReaderFromResponseWriter struct {
	http.ResponseWriter
	buf           bytes.Buffer
	readFromCalls int
	unwrappedFile bool
}

func (s *spyReaderFromResponseWriter) ReadFrom(src io.Reader) (int64, error) {
	s.readFromCalls++
	r := src
	if lr, ok := r.(*io.LimitedReader); ok {
		r = lr.R
	}
	if _, ok := r.(*os.File); ok {
		s.unwrappedFile = true
	}
	return s.buf.ReadFrom(src)
}

func TestSlidingWriteDeadlineWriterPreservesSendfileReaderFrom(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "asset.bin")
	want := bytes.Repeat([]byte("SENDFILE"), 20<<10) // 160 KiB (> 64 KiB short-timeout slice)
	if err := os.WriteFile(tmp, want, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	spy := &spyReaderFromResponseWriter{ResponseWriter: httptest.NewRecorder()}
	sw := httpx.NewSlidingWriteDeadlineWriter(spy, 300*time.Millisecond)
	if _, ok := sw.(io.ReaderFrom); !ok {
		t.Fatal("SlidingWriteDeadlineWriter must implement io.ReaderFrom")
	}

	n, err := io.CopyN(sw, f, int64(len(want)))
	if err != nil || n != int64(len(want)) {
		t.Fatalf("io.CopyN = (%d, %v), want (%d, nil)", n, err, len(want))
	}
	if !spy.unwrappedFile || spy.readFromCalls < 3 {
		t.Fatalf("expected sliced un-nested *os.File ReadFrom (>=3 calls), got calls=%d unwrappedFile=%v",
			spy.readFromCalls, spy.unwrappedFile)
	}
	if !bytes.Equal(spy.buf.Bytes(), want) {
		t.Fatal("payload mismatch after sliced ReadFrom")
	}
}
