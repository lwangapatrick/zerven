package static

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

const (
	defaultWatchInterval = 350 * time.Millisecond
	// LiveReloadEndpoint is the built-in SSE endpoint served when `-watch` is enabled.
	LiveReloadEndpoint = "/__zerven_reload"
	// LiveReloadScriptTag is injected into HTML responses in `-watch` mode.
	LiveReloadScriptTag = `<script>(function(){if(typeof EventSource==="undefined")return;var es=new EventSource("/__zerven_reload");es.onmessage=function(){es.close();window.location.reload();};})();</script>`
)

// FileWatcher polls `rootDir` using pure Go stdlib mtime/size fingerprinting
// and broadcasts live-reload events over Server-Sent Events (`/__zerven_reload`).
type FileWatcher struct {
	rootDir  string
	interval time.Duration
	seq      atomic.Uint64
	mu       sync.Mutex
	subs     map[chan uint64]struct{}
	stopOnce sync.Once
	stopCh   chan struct{}
}

func NewFileWatcher(rootDir string, interval time.Duration) *FileWatcher {
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	fw := &FileWatcher{
		rootDir:  rootDir,
		interval: interval,
		subs:     make(map[chan uint64]struct{}),
		stopCh:   make(chan struct{}),
	}
	baseline := fw.snapshotTree()
	go fw.loop(baseline)
	return fw
}

func (fw *FileWatcher) snapshotTree() uint64 {
	h := fnv.New64a()
	var numBuf [16]byte
	_ = filepath.WalkDir(fw.rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name != "." && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || IsSidecarPath("/"+name) {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(fw.rootDir, p)
		if relErr != nil {
			rel = p
		}
		_, _ = io.WriteString(h, rel)
		binary.LittleEndian.PutUint64(numBuf[:8], uint64(fi.Size()))
		binary.LittleEndian.PutUint64(numBuf[8:], uint64(fi.ModTime().UnixNano()))
		_, _ = h.Write(numBuf[:])
		return nil
	})
	return h.Sum64()
}

func (fw *FileWatcher) loop(prev uint64) {
	ticker := time.NewTicker(fw.interval)
	defer ticker.Stop()

	for {
		select {
		case <-fw.stopCh:
			return
		case <-ticker.C:
			curr := fw.snapshotTree()
			if curr != prev {
				prev = curr
				ver := fw.seq.Add(1)
				fw.broadcast(ver)
			}
		}
	}
}

func (fw *FileWatcher) broadcast(ver uint64) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	for ch := range fw.subs {
		select {
		case ch <- ver:
		default:
		}
	}
}

func (fw *FileWatcher) subscribe() (chan uint64, func()) {
	ch := make(chan uint64, 4)
	fw.mu.Lock()
	fw.subs[ch] = struct{}{}
	fw.mu.Unlock()
	unsub := func() {
		fw.mu.Lock()
		delete(fw.subs, ch)
		fw.mu.Unlock()
	}
	return ch, unsub
}

func (fw *FileWatcher) Close() {
	if fw == nil {
		return
	}
	fw.stopOnce.Do(func() {
		close(fw.stopCh)
	})
}

// ServeSSEWithPolicy streams SSE live-reload notifications applying policy.
func (fw *FileWatcher) ServeSSEWithPolicy(w http.ResponseWriter, r *http.Request, policy *httpx.HeaderPolicy) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	policy.Effective().Apply(w.Header(), r, LiveReloadEndpoint, false)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	httpx.SetNote(w, "watch-sse")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}

	flusher, _ := w.(http.Flusher)
	_, _ = io.WriteString(w, ": connected\n\n")
	if flusher != nil {
		flusher.Flush()
	}

	ch, unsub := fw.subscribe()
	defer unsub()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-fw.stopCh:
			return
		case ver := <-ch:
			_, _ = fmt.Fprintf(w, "data: reload-%d\n\n", ver)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (fw *FileWatcher) ServeSSE(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	fw.ServeSSEWithPolicy(w, r, &httpx.HeaderPolicy{EnableCORS: enableCORS})
}

// InjectReloadScript inserts the live-reload SSE listener right before `</body>` (or `</head>`).
func InjectReloadScript(rawHTML []byte, snippet string) []byte {
	htmlStr := string(rawHTML)
	lower := strings.ToLower(htmlStr)
	if idx := strings.Index(lower, "</body>"); idx >= 0 {
		return []byte(htmlStr[:idx] + snippet + htmlStr[idx:])
	}
	if idx := strings.Index(lower, "</head>"); idx >= 0 {
		return []byte(htmlStr[:idx] + snippet + htmlStr[idx:])
	}
	return []byte(htmlStr + snippet)
}
