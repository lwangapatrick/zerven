// zerven — Zero-Dependency, Zero-OS (`FROM scratch`) Static & SPA HTTP Server.
//
// Built with 100% pure Go standard library (`0` external modules in `go.mod`,
// `CGO_ENABLED=0`) for `FROM scratch` containers (`USER 65532:65532`,
// `readOnlyRootFilesystem: true`) and fast local developer workflows:
//  1. Pre-compressed `.br` (Brotli) + `.zst` (Zstandard) + `.gz` (Gzip) sidecar
//     negotiation + pooled stdlib live gzip + `-precompress` build-time generator
//  2. Chunk-safe SPA routing (`-spa`: immutable `/assets/*`, strict 404 on missing chunks)
//  3. Build-Once-Deploy-Anywhere RAM-only `PUBLIC_*` ENV injection (`window.__ENV__` + `/__env.js`)
//  4. Per-IP token-bucket rate limiting, RE2 regex rewrites, and multi-backend LB pools
//  5. Built-in `-probe` Docker HEALTHCHECK client for `FROM scratch` (no curl/wget needed)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	version           = "2.0.1"
	minGzipBytes      = 1024
	maxRangeHeaderLen = 512
	maxRangeSpecCount = 16
)

var builtinMIMETypes = map[string]string{
	".avif":        "image/avif",
	".css":         "text/css; charset=utf-8",
	".csv":         "text/csv; charset=utf-8",
	".gif":         "image/gif",
	".htm":         "text/html; charset=utf-8",
	".html":        "text/html; charset=utf-8",
	".ico":         "image/x-icon",
	".jpeg":        "image/jpeg",
	".jpg":         "image/jpeg",
	".js":          "text/javascript; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".md":          "text/markdown; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".mp4":         "video/mp4",
	".otf":         "font/otf",
	".pdf":         "application/pdf",
	".png":         "image/png",
	".svg":         "image/svg+xml",
	".ttf":         "font/ttf",
	".txt":         "text/plain; charset=utf-8",
	".wasm":        "application/wasm",
	".webm":        "video/webm",
	".webmanifest": "application/manifest+json; charset=utf-8",
	".webp":        "image/webp",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".xml":         "application/xml; charset=utf-8",
}

var compressibleExts = map[string]bool{
	".css":         true,
	".csv":         true,
	".htm":         true,
	".html":        true,
	".js":          true,
	".json":        true,
	".map":         true,
	".md":          true,
	".mjs":         true,
	".svg":         true,
	".txt":         true,
	".webmanifest": true,
	".xml":         true,
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, "; ") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type Config struct {
	RootDir                string
	SPAMode                bool
	DirListing             bool
	AllowDotfiles          bool
	EnableCompression      bool
	EnableCORS             bool
	Quiet                  bool
	LogFormat              string
	ImmutablePrefixes      []string
	ProxyRules             []string
	ProxyStrip             bool
	LBStrategy             string
	LBHealthPath           string
	LBHealthInterval       time.Duration
	RewriteSpecs           []string
	RatePerSec             float64
	RateBurst              int
	TrustProxy             bool
	TrustedProxies         []string
	MaxBodyBytes           int64
	MaxBodyBytesUnlimited  bool // True only when -max-body-bytes 0 or "max-body-bytes": 0 is explicitly set
	EnvPrefix              string
	EnvGlobal              string
	Environ                []string
	DebugHeaders           bool              // Opt-in X-Upstream-Backend diagnostic header (off by default to avoid leaking internal IPs)
	Watch                  bool              // Opt-in live browser auto-reload via SSE (/__zerven_reload)
	WatchInterval          time.Duration     // Optional poll interval override for tests (defaults to 350ms)
	StreamWriteIdleTimeout time.Duration     // Optional per-write sliding deadline override for tests (defaults to 60s)
	StreamReadIdleTimeout  time.Duration     // Optional per-read sliding deadline override for tests (defaults to 30s)
	HTTPS                  bool              // Opt-in ephemeral in-memory ECDSA P-256 self-signed HTTPS
	TLSCert                string            // Optional TLS certificate PEM path (hot-reloaded on mtime change)
	TLSKey                 string            // Optional TLS private key PEM path (hot-reloaded on mtime change)
	BasicAuthSpecs         []string          // Optional constant-time HTTP Basic Auth rules (`[/prefix/=]user:<hash>`)
	Sites                  map[string]Config // Optional Host-based virtual hosts (`"sites"` in zerven.json)
}

type ServerRuntime struct {
	Handler    http.Handler
	drainMu    sync.Mutex
	draining   bool
	inflight   int64
	drainCond  *sync.Cond
	limiter    *RateLimiter
	pools      []*UpstreamPool
	watcher    *FileWatcher
	staticRoot *os.Root
	children   []*ServerRuntime
}

func (sr *ServerRuntime) tryAcquireRequest() bool {
	if sr == nil {
		return false
	}
	sr.drainMu.Lock()
	if sr.draining {
		sr.drainMu.Unlock()
		return false
	}
	sr.inflight++
	sr.drainMu.Unlock()
	return true
}

func (sr *ServerRuntime) releaseRequest() {
	if sr == nil {
		return
	}
	sr.drainMu.Lock()
	sr.inflight--
	if sr.inflight <= 0 && sr.drainCond != nil {
		sr.drainCond.Broadcast()
	}
	sr.drainMu.Unlock()
}

func (sr *ServerRuntime) waitAndClose(maxWait time.Duration) {
	if sr == nil {
		return
	}
	sr.drainMu.Lock()
	sr.draining = true
	if sr.drainCond == nil {
		sr.drainCond = sync.NewCond(&sr.drainMu)
	}
	if maxWait > 0 && sr.inflight > 0 {
		timer := time.AfterFunc(maxWait, func() {
			sr.drainMu.Lock()
			sr.drainCond.Broadcast()
			sr.drainMu.Unlock()
		})
		defer timer.Stop()
		deadline := time.Now().Add(maxWait)
		for sr.inflight > 0 && time.Now().Before(deadline) {
			sr.drainCond.Wait()
		}
	}
	sr.drainMu.Unlock()
	sr.closeResources()
}

func (sr *ServerRuntime) Close() {
	if sr == nil {
		return
	}
	sr.drainMu.Lock()
	sr.draining = true
	sr.drainMu.Unlock()
	sr.closeResources()
}

func (sr *ServerRuntime) closeResources() {
	sr.limiter.Close()
	sr.watcher.Close()
	if sr.staticRoot != nil {
		_ = sr.staticRoot.Close()
	}
	for _, p := range sr.pools {
		p.Close()
	}
	for _, ch := range sr.children {
		ch.Close()
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status   int
	bytes    int64
	note     string
	clientIP string
	host     string
	user     string
}

type accessLogEntry struct {
	Timestamp  time.Time `json:"ts"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	Bytes      int64     `json:"bytes"`
	DurationUS int64     `json:"duration_us"`
	ClientIP   string    `json:"client_ip"`
	Host       string    `json:"host"`
	User       string    `json:"user,omitempty"`
	Note       string    `json:"note"`
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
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

func setNote(w http.ResponseWriter, note string) {
	if sr, ok := w.(*statusRecorder); ok {
		if sr.note == "" {
			sr.note = note
		} else {
			sr.note = sr.note + "," + note
		}
	}
}

func setAccessIdentity(w http.ResponseWriter, clientIP, host, user string) {
	if sr, ok := w.(*statusRecorder); ok {
		if clientIP != "" {
			sr.clientIP = clientIP
		}
		if host != "" {
			sr.host = host
		}
		if user != "" {
			sr.user = user
		}
	}
}

// sanitizeTextLogField escapes control bytes (< 0x20 and 0x7f), backslashes, and
// whitespace in text-mode log tokens so untrusted URLs, Host headers, or usernames
// can never forge extra log lines or inject terminal escape sequences.
func sanitizeTextLogField(s string) string {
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

func wrapAccessLogger(inner http.Handler, quiet bool, logFormat string, trustProxy bool, trustedNets []*net.IPNet) http.Handler {
	if quiet {
		return inner
	}
	var jsonLog *log.Logger
	if logFormat == "json" {
		// Serialize writes without adding the default logger's text prefix.
		jsonLog = log.New(log.Writer(), "", 0)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestPath := r.URL.Path // snapshot original wire path before rewrites; excludes RawQuery
		id := ResolveClientIdentity(r, trustProxy, trustedNets)
		rec := &statusRecorder{
			ResponseWriter: w,
			clientIP:       id.ClientIP,
			host:           id.ForwardedHost,
		}
		inner.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		if jsonLog != nil {
			line, err := json.Marshal(accessLogEntry{
				Timestamp:  start.UTC(),
				Method:     r.Method,
				Path:       requestPath,
				Status:     rec.status,
				Bytes:      rec.bytes,
				DurationUS: time.Since(start).Microseconds(),
				ClientIP:   rec.clientIP,
				Host:       rec.host,
				User:       rec.user,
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
			note = " [" + sanitizeTextLogField(rec.note) + "]"
		}
		safeMethod := sanitizeTextLogField(r.Method)
		safePath := sanitizeTextLogField(requestPath)
		safeIP := sanitizeTextLogField(rec.clientIP)
		if safeIP == "" {
			safeIP = "-"
		}
		safeHost := sanitizeTextLogField(rec.host)
		if safeHost == "" {
			safeHost = "-"
		}
		userSuffix := ""
		if rec.user != "" {
			userSuffix = " user=" + sanitizeTextLogField(rec.user)
		}
		// Omit raw query strings in both text and JSON access logs so query tokens/codes never leak to stderr.
		log.Printf("%s %d %s (%d B)%s %s client=%s host=%s%s",
			safeMethod, rec.status, safePath, rec.bytes, note, time.Since(start).Round(time.Microsecond),
			safeIP, safeHost, userSuffix)
	})
}

func mimeForPath(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	if ct, ok := builtinMIMETypes[ext]; ok {
		return ct
	}
	return "application/octet-stream"
}

func isCompressibleExt(filePath string) bool {
	return compressibleExts[strings.ToLower(filepath.Ext(filePath))]
}

// isNonHTMLStaticAssetPath reports whether cp ends in a known static asset
// extension (such as .ico, .js, .css, .map, .png, .svg, .woff2, .wasm, .json, .txt)
// so `-spa` mode returns a strict 404 for missing root assets like `/favicon.ico`
// or `/sw.js` while still allowing dot-containing client routes like `/users/john.doe`.
func isNonHTMLStaticAssetPath(cp CanonicalPath) bool {
	ext := strings.ToLower(path.Ext(cp.Clean()))
	if ext == "" || ext == ".html" || ext == ".htm" {
		return false
	}
	_, known := builtinMIMETypes[ext]
	return known
}

type suppressHSTSContextKey struct{}

func isLoopbackOrIPHost(rawHost string) bool {
	h := normalizeHostHeader(rawHost)
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	return net.ParseIP(h) != nil
}

func shouldEmitHSTS(r *http.Request) bool {
	if r == nil || r.TLS == nil {
		return false
	}
	if suppress, _ := r.Context().Value(suppressHSTSContextKey{}).(bool); suppress {
		return false
	}
	return !isLoopbackOrIPHost(r.Host)
}

func setSecurityHeaders(h http.Header, r *http.Request, enableCORS bool) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
	if shouldEmitHSTS(r) {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
	if enableCORS {
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
	}
}

func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" {
		return false
	}
	if strings.TrimSpace(ifNoneMatch) == "*" {
		return true
	}
	weakStripped := strings.TrimPrefix(etag, "W/")
	for _, cand := range strings.Split(ifNoneMatch, ",") {
		c := strings.TrimSpace(cand)
		if c == etag || strings.TrimPrefix(c, "W/") == weakStripped {
			return true
		}
	}
	return false
}

func hasNoSymlinkComponentsInRoot(staticRoot *os.Root, rel string) bool {
	if staticRoot == nil {
		return false
	}
	if rel == "." {
		return true
	}
	prefix := ""
	for _, comp := range strings.Split(rel, "/") {
		if comp == "" || comp == "." {
			continue
		}
		if prefix == "" {
			prefix = comp
		} else {
			prefix = prefix + "/" + comp
		}
		lfi, err := staticRoot.Lstat(prefix)
		if err != nil || lfi.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// openWithinRoot opens `cp` once through `staticRoot` (*os.Root, kernel-confined
// traversal via Go 1.24+) and returns the open `*os.File`, its root-relative
// `/`-separated name, and `f.Stat()` FileInfo from that exact descriptor so static
// checks and responses never reopen a path by name. On ok == true, the caller owns `f`.
func openWithinRoot(staticRoot *os.Root, rootKey string, cp CanonicalPath) (*os.File, string, fs.FileInfo, bool) {
	if staticRoot == nil {
		return nil, "", nil, false
	}
	relClean := cp.Clean()
	if isSidecarPath(relClean) {
		return nil, "", nil, false
	}
	rel := "."
	if relClean != "/" {
		rel = strings.TrimPrefix(relClean, "/")
	}
	if !hasNoSymlinkComponentsInRoot(staticRoot, rel) {
		return nil, "", nil, false
	}
	// On filesystems that treat different spellings as one file (case-insensitive
	// APFS/NTFS, 8.3 short names, trailing dots), `/ADMIN/x` would open `admin/x`
	// after Basic Auth, proxy and immutable prefixes were matched against `/ADMIN`.
	// Serve a file only under the exact name it has on disk.
	if rootNeedsExactNamesInRoot(staticRoot, rootKey) && !hasExactOnDiskNamesInRoot(staticRoot, rootKey, rel) {
		return nil, "", nil, false
	}
	f, err := staticRoot.Open(rel)
	if err != nil {
		return nil, "", nil, false
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, "", nil, false
	}
	return f, rel, fi, true
}

// checkRootlessSiteHasRoutes rejects a virtual host that has no "root" and also no
// "proxy" or "rewrite" rule: it could answer nothing but 404, so it is almost
// certainly a site whose "root" was left out by mistake. Shared by the runtime
// builder and `zerven validate` so the two can never disagree.
func checkRootlessSiteHasRoutes(cfg Config, rootless bool) error {
	if !rootless {
		return nil
	}
	for _, list := range [][]string{cfg.ProxyRules, cfg.RewriteSpecs} {
		for _, rule := range list {
			if strings.TrimSpace(rule) != "" {
				return nil
			}
		}
	}
	return errors.New("no \"root\", \"proxy\" or \"rewrite\" configured (set \"root\" to serve static files)")
}

func openRegularFileWithinRoot(staticRoot *os.Root, rootKey string, cp CanonicalPath) (*os.File, string, fs.FileInfo, bool) {
	f, rel, fi, ok := openWithinRoot(staticRoot, rootKey, cp)
	if !ok {
		return nil, "", nil, false
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", nil, false
	}
	return f, rel, fi, true
}

func resolveListenAddr(addrFlag string, portFlag int) string {
	addr := strings.TrimSpace(addrFlag)
	if addr == "" {
		return fmt.Sprintf(":%d", portFlag)
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(portFlag))
}

func matchesAnyRoutePrefix(cp CanonicalPath, prefixes []RoutePrefix) bool {
	for _, rp := range prefixes {
		if rp.Matches(cp) {
			return true
		}
	}
	return false
}

// isBlockedDotPath reports whether cp contains any dot-prefixed path segment
// (such as `/.env`, `/.git/config`, or `/sub/.hidden/x`), allowing RFC 8615
// `/.well-known/...` entries unless a nested segment inside `/.well-known` starts with `.`.
func isBlockedDotPath(cp CanonicalPath) bool {
	clean := cp.Clean()
	if clean == "/" {
		return false
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, seg := range segs {
		if i == 0 && seg == ".well-known" {
			continue
		}
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func writeNotFound(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	setSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "404 page not found\n")
}

func renderDirectoryListing(w http.ResponseWriter, r *http.Request, dirFile *os.File, cp CanonicalPath, enableCORS, allowDotfiles bool) {
	cleanPath := cp.Clean()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		writeNotFound(w, r, enableCORS)
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return entries[i].Name() < entries[j].Name()
	})

	setSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	setNote(w, "dir-list")
	if r.Method == http.MethodHead {
		return
	}

	escapedTitle := html.EscapeString(cleanPath)
	_, _ = fmt.Fprintf(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of %s</title>", escapedTitle)
	_, _ = io.WriteString(w, "<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;max-width:820px;margin:2rem auto;padding:0 1rem;color:#111}a{text-decoration:none;color:#0969da}a:hover{text-decoration:underline}li{padding:4px 0;display:flex;justify-content:space-between;border-bottom:1px solid #eee}</style></head><body>")
	_, _ = fmt.Fprintf(w, "<h2>Index of %s</h2><ul>", escapedTitle)
	if cleanPath != "/" {
		parent := path.Dir(strings.TrimSuffix(cleanPath, "/"))
		if !strings.HasSuffix(parent, "/") {
			parent += "/"
		}
		_, _ = fmt.Fprintf(w, "<li><a href=\"%s\">../</a><span>dir</span></li>", html.EscapeString(parent))
	}
	for _, e := range entries {
		name := e.Name()
		if isSidecarPath("/" + name) {
			continue
		}
		if !allowDotfiles && strings.HasPrefix(name, ".") && (cleanPath != "/" || name != ".well-known") {
			continue
		}
		display := name
		sizeLabel := ""
		if e.IsDir() {
			display += "/"
			sizeLabel = "dir"
		} else if info, err := e.Info(); err == nil {
			sizeLabel = fmt.Sprintf("%d B", info.Size())
		}
		href := path.Join(cleanPath, name)
		if e.IsDir() && !strings.HasSuffix(href, "/") {
			href += "/"
		}
		_, _ = fmt.Fprintf(w, "<li><a href=\"%s\">%s</a><span>%s</span></li>", html.EscapeString(href), html.EscapeString(display), sizeLabel)
	}
	_, _ = io.WriteString(w, "</ul></body></html>\n")
}

func serveStaticFile(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, rawFile *os.File, relPath string, fi fs.FileInfo, cacheControl string, cfg Config) {
	h := w.Header()
	setSecurityHeaders(h, r, cfg.EnableCORS)
	h.Set("Content-Type", mimeForPath(relPath))
	if cacheControl != "" {
		h.Set("Cache-Control", cacheControl)
	}

	compressible := cfg.EnableCompression && isCompressibleExt(relPath)
	if compressible {
		h.Add("Vary", "Accept-Encoding")
	}

	etag := fmt.Sprintf(`W/"%x-%x"`, fi.ModTime().UnixNano(), fi.Size())
	h.Set("ETag", etag)
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		setNote(w, "304-etag")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	writeIdle := cfg.StreamWriteIdleTimeout
	if writeIdle <= 0 {
		writeIdle = proxyStreamWriteIdleTimeout
	}
	outW := newSlidingWriteDeadlineWriter(w, writeIdle)

	if compressible {
		candidates := acceptedEncodings(r)
		gzipAccepted := false
		for _, cand := range candidates {
			if cand.name == "gzip" {
				gzipAccepted = true
			}
			// 1. Zero-CPU pre-compressed sidecar (.br, .zst, or .gz) opened once via staticRoot
			if staticRoot != nil {
				scRel := relPath + cand.ext
				if lfi, err := staticRoot.Lstat(scRel); err == nil && lfi.Mode().IsRegular() {
					if scFile, err := staticRoot.Open(scRel); err == nil {
						scInfo, stErr := scFile.Stat()
						if stErr == nil && scInfo.Mode().IsRegular() {
							h.Set("Content-Encoding", cand.name)
							h.Set("Content-Length", strconv.FormatInt(scInfo.Size(), 10))
							h.Set("Last-Modified", fi.ModTime().UTC().Format(http.TimeFormat))
							setNote(w, cand.name+"-sidecar")
							outW.WriteHeader(http.StatusOK)
							if r.Method != http.MethodHead {
								_, _ = io.Copy(outW, scFile)
							}
							_ = scFile.Close()
							return
						}
						_ = scFile.Close()
					}
				}
			}
		}

		// 2. Pooled stdlib on-the-fly gzip fallback using the already-open file handle
		if gzipAccepted && fi.Size() >= minGzipBytes {
			h.Set("Content-Encoding", "gzip")
			h.Set("Last-Modified", fi.ModTime().UTC().Format(http.TimeFormat))
			setNote(w, "gzip-live")
			outW.WriteHeader(http.StatusOK)
			if r.Method == http.MethodHead {
				return
			}
			_ = streamLiveGzip(outW, rawFile)
			return
		}
	}

	if rng := r.Header.Get("Range"); rng != "" {
		if len(rng) > maxRangeHeaderLen || strings.Count(rng, ",") > maxRangeSpecCount {
			setNote(w, "416-range-cap")
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", fi.Size()))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		setNote(w, "range")
	} else {
		setNote(w, "raw")
	}

	http.ServeContent(outW, r, fi.Name(), fi.ModTime(), rawFile)
}

func NewServerRuntime(cfg Config) (*ServerRuntime, error) {
	if len(cfg.Sites) > 0 {
		return buildVHostRuntime(cfg)
	}
	return buildSingleSiteRuntime(cfg, false)
}

var rootIndexCanonicalPath = CanonicalPath{clean: "/index.html"}
var apiRoutePrefix = RoutePrefix{clean: "/api"}

func buildSingleSiteRuntime(cfg Config, allowProxyOnly bool) (*ServerRuntime, error) {
	if err := checkConflictingTLSFlags(cfg); err != nil {
		return nil, err
	}
	if cfg.LogFormat != "" && cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		return nil, fmt.Errorf("invalid log format %q (want text or json)", cfg.LogFormat)
	}
	// A virtual host (or the vhost default site) that sets no "root" has no static
	// tree at all. It must never fall through to filepath.Abs(""), which is the
	// process working directory: the config directory under `zerven service`, or "/".
	rootless := allowProxyOnly && strings.TrimSpace(cfg.RootDir) == ""
	if err := checkRootlessSiteHasRoutes(cfg, rootless); err != nil {
		return nil, err
	}
	hasStaticRoot := !rootless
	var rootAbs, rootReal string
	var staticRoot *os.Root
	closeStaticRoot := func() {
		if staticRoot != nil {
			_ = staticRoot.Close()
		}
	}
	if hasStaticRoot {
		var err error
		rootAbs, err = filepath.Abs(cfg.RootDir)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(rootAbs)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("root directory %q does not exist or is not a directory", rootAbs)
		}
		rootReal = rootAbs
		if resolved, err := filepath.EvalSymlinks(rootAbs); err == nil {
			rootReal = resolved
		}
		staticRoot, err = os.OpenRoot(rootReal)
		if err != nil {
			return nil, fmt.Errorf("open root directory %q: %w", rootReal, err)
		}
	}

	if cfg.MaxBodyBytes < 0 {
		closeStaticRoot()
		return nil, fmt.Errorf("invalid max-body-bytes %d (must be >= 0)", cfg.MaxBodyBytes)
	}
	trustedNets, err := ParseTrustedProxyNets(cfg.TrustedProxies)
	if err != nil {
		closeStaticRoot()
		return nil, err
	}
	if cfg.TrustProxy && len(trustedNets) == 0 {
		log.Printf("security warning: -trust-proxy trusts X-Forwarded-* headers from all peers; prefer -trusted-proxies <CIDR,...> whenever zerven is directly reachable")
	}

	var immutablePrefixes []RoutePrefix
	for _, rawImm := range cfg.ImmutablePrefixes {
		if strings.TrimSpace(rawImm) == "" {
			continue
		}
		rp, pErr := ParseRoutePrefix(rawImm)
		if pErr != nil {
			closeStaticRoot()
			return nil, fmt.Errorf("immutable prefix %q: %w", rawImm, pErr)
		}
		immutablePrefixes = append(immutablePrefixes, rp)
	}
	SortByRoutePrefixDesc(immutablePrefixes, func(rp RoutePrefix) RoutePrefix { return rp })

	rewrites, err := ParseRewriteRules(cfg.RewriteSpecs)
	if err != nil {
		closeStaticRoot()
		return nil, err
	}

	pools, err := ParseProxyPools(cfg.ProxyRules, cfg.LBStrategy, cfg.LBHealthPath, cfg.LBHealthInterval, cfg.DebugHeaders, cfg.TrustProxy, cfg.ProxyStrip, func(up *UpstreamPool) {
		up.TrustedNets = trustedNets
		up.MaxBodyBytes = cfg.MaxBodyBytes
		up.MaxBodyBytesUnlimited = cfg.MaxBodyBytesUnlimited
		up.WriteIdleTimeout = cfg.StreamWriteIdleTimeout
		up.ReadIdleTimeout = cfg.StreamReadIdleTimeout
	})
	if err != nil {
		closeStaticRoot()
		return nil, err
	}

	authGuard, err := ParseBasicAuthGuard(cfg.BasicAuthSpecs)
	if err != nil {
		closeStaticRoot()
		for _, p := range pools {
			p.Close()
		}
		return nil, err
	}

	limiter := NewRateLimiter(cfg.RatePerSec, cfg.RateBurst, cfg.TrustProxy, trustedNets...)

	var envJSAsset *InMemoryAsset
	var envIndexAsset *InMemoryAsset
	var inlineEnvScriptTag string
	if strings.TrimSpace(cfg.EnvPrefix) != "" {
		if _, pErr := ValidateEnvPrefixes(cfg.EnvPrefix); pErr != nil {
			closeStaticRoot()
			limiter.Close()
			for _, p := range pools {
				p.Close()
			}
			return nil, pErr
		}
		envSource := cfg.Environ
		if envSource == nil {
			envSource = os.Environ()
		}
		pubEnv := CollectPublicEnv(cfg.EnvPrefix, envSource)
		var rawIndexHTML []byte
		var hasIndexHTML bool
		if hasStaticRoot {
			if idxFile, _, _, ok := openRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
				if b, readErr := io.ReadAll(idxFile); readErr == nil {
					rawIndexHTML = b
					hasIndexHTML = true
				}
				_ = idxFile.Close()
			}
		}
		var envErr error
		envJSAsset, envIndexAsset, envErr = BuildRuntimeEnvBundleFromHTML(rawIndexHTML, hasIndexHTML, cfg.EnvGlobal, pubEnv)
		if envErr != nil {
			closeStaticRoot()
			limiter.Close()
			for _, p := range pools {
				p.Close()
			}
			return nil, envErr
		}
		if envJSAsset != nil {
			inlineEnvScriptTag = "<script>" + strings.TrimSpace(string(envJSAsset.Raw)) + "</script>"
		}
	}

	var watcher *FileWatcher
	if cfg.Watch && hasStaticRoot {
		watcher = NewFileWatcher(rootReal, cfg.WatchInterval)
	}

	serveWatchHTML := func(w http.ResponseWriter, r *http.Request, htmlFile *os.File) {
		rawBytes, readErr := io.ReadAll(htmlFile)
		if readErr != nil {
			writeNotFound(w, r, cfg.EnableCORS)
			return
		}
		if inlineEnvScriptTag != "" {
			rawBytes = injectHeadScript(rawBytes, inlineEnvScriptTag)
		}
		rawBytes = injectReloadScript(rawBytes, liveReloadScriptTag)
		hdr := w.Header()
		setSecurityHeaders(hdr, r, cfg.EnableCORS)
		hdr.Set("Content-Type", "text/html; charset=utf-8")
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("Content-Length", strconv.Itoa(len(rawBytes)))
		setNote(w, "watch-html")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(rawBytes)
		}
	}

	gate := &IngressGate{
		EnableCORS:  cfg.EnableCORS,
		TrustProxy:  cfg.TrustProxy,
		TrustedNets: trustedNets,
		Limiter:     limiter,
		AuthGuard:   authGuard,
		Rewrites:    rewrites,
	}

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.HTTPS {
			r = r.WithContext(context.WithValue(r.Context(), suppressHSTSContextKey{}, true))
		}
		ing, handled := gate.Admit(w, r)
		if handled {
			return
		}

		cp := ing.Path
		cleanPath := cp.Clean()

		// Multi-backend load-balanced reverse proxy pools (sorted longest-prefix-first, segment-matched)
		for _, pool := range pools {
			if pool.MatchesCanonical(cp) {
				pool.ServeIngress(w, ing)
				return
			}
		}

		if cfg.EnableCORS && r.Method == http.MethodOptions {
			setSecurityHeaders(w.Header(), r, true)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			setSecurityHeaders(w.Header(), r, cfg.EnableCORS)
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Supports aliases rewriting onto /healthz (e.g. ^/ready$=/healthz).
		if cleanPath == "/healthz" {
			writeHealthzOK(w, r, cfg.EnableCORS)
			return
		}

		if cleanPath == liveReloadEndpoint && watcher != nil {
			watcher.ServeSSE(w, r, cfg.EnableCORS)
			return
		}

		if cleanPath == "/__env.js" && envJSAsset != nil {
			envJSAsset.ServeHTTP(w, r, cfg.EnableCORS, cfg.EnableCompression)
			return
		}

		if (cleanPath == "/" || cleanPath == "/index.html") && envIndexAsset != nil && !cfg.Watch {
			envIndexAsset.ServeHTTP(w, r, cfg.EnableCORS, cfg.EnableCompression)
			return
		}

		if (cfg.SPAMode && apiRoutePrefix.Matches(cp)) || !hasStaticRoot {
			writeNotFound(w, r, cfg.EnableCORS)
			return
		}

		if !cfg.AllowDotfiles && isBlockedDotPath(cp) {
			writeNotFound(w, r, cfg.EnableCORS)
			return
		}

		if matchesAnyRoutePrefix(cp, immutablePrefixes) {
			if f, rel, fi, ok := openRegularFileWithinRoot(staticRoot, rootReal, cp); ok {
				defer func() { _ = f.Close() }()
				serveStaticFile(w, r, staticRoot, f, rel, fi, "public, max-age=31536000, immutable", cfg)
				return
			}
			writeNotFound(w, r, cfg.EnableCORS)
			return
		}

		if f, rel, fi, ok := openWithinRoot(staticRoot, rootReal, cp); ok {
			defer func() { _ = f.Close() }()
			if fi.Mode().IsRegular() {
				lower := strings.ToLower(cleanPath)
				if cfg.Watch && (strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")) {
					serveWatchHTML(w, r, f)
					return
				}
				cc := "public, max-age=3600"
				if strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, "/version.json") {
					cc = "no-cache"
				}
				if cleanPath == "/version.json" {
					cc = "no-store"
				}
				serveStaticFile(w, r, staticRoot, f, rel, fi, cc, cfg)
				return
			}
			if fi.IsDir() {
				if cleanPath != "/" && !cp.HasTrailingSlash() {
					target := cleanPath + "/"
					setNote(w, fmt.Sprintf("redirect:%d->%s", http.StatusMovedPermanently, target))
					if r.URL.RawQuery != "" {
						target += "?" + r.URL.RawQuery
					}
					setSecurityHeaders(w.Header(), r, cfg.EnableCORS)
					w.Header().Set("Location", target)
					w.WriteHeader(http.StatusMovedPermanently)
					return
				}
				indexCP := CanonicalPath{clean: path.Join(cleanPath, "index.html")}
				if idxFile, idxRel, idxFi, hasIdx := openRegularFileWithinRoot(staticRoot, rootReal, indexCP); hasIdx {
					defer func() { _ = idxFile.Close() }()
					if cfg.Watch {
						serveWatchHTML(w, r, idxFile)
						return
					}
					serveStaticFile(w, r, staticRoot, idxFile, idxRel, idxFi, "no-cache", cfg)
					return
				}
				if cfg.DirListing {
					renderDirectoryListing(w, r, f, cp, cfg.EnableCORS, cfg.AllowDotfiles)
					return
				}
			}
		}

		if cfg.SPAMode && !isNonHTMLStaticAssetPath(cp) {
			if cfg.Watch {
				if idxFile, _, _, ok := openRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
					defer func() { _ = idxFile.Close() }()
					setNote(w, "spa-fallback")
					serveWatchHTML(w, r, idxFile)
					return
				}
			}
			if envIndexAsset != nil {
				setNote(w, "spa-fallback")
				envIndexAsset.ServeHTTP(w, r, cfg.EnableCORS, cfg.EnableCompression)
				return
			}
			if idxFile, idxRel, idxFi, ok := openRegularFileWithinRoot(staticRoot, rootReal, rootIndexCanonicalPath); ok {
				defer func() { _ = idxFile.Close() }()
				setNote(w, "spa-fallback")
				serveStaticFile(w, r, staticRoot, idxFile, idxRel, idxFi, "no-cache", cfg)
				return
			}
		}

		writeNotFound(w, r, cfg.EnableCORS)
	})

	handler := wrapAccessLogger(core, cfg.Quiet, cfg.LogFormat, cfg.TrustProxy, trustedNets)

	return &ServerRuntime{
		Handler:    handler,
		limiter:    limiter,
		pools:      pools,
		watcher:    watcher,
		staticRoot: staticRoot,
	}, nil
}

func NewHandler(cfg Config) (http.Handler, error) {
	rt, err := NewServerRuntime(cfg)
	if err != nil {
		return nil, err
	}
	return rt.Handler, nil
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `zerven v%s — Zero-Dependency, Zero-OS (FROM scratch) Static & SPA Server (%s/%s)

USAGE:
  zerven [flags] [directory]

EXAMPLES:
  # 1. Serve a static site or Vite/React SPA
  zerven ./dist -spa -port 3000
  zerven ./docs -list -port 9000

  # 2. Build-time sidecar pre-compression (.gz + .br/.zst when node:zlib is present)
  zerven -precompress ./dist

  # 3. Build-Once-Deploy-Anywhere RAM-only runtime ENV injection (works on read-only FROM scratch!)
  PUBLIC_API_URL=https://api.example.com zerven ./dist -spa -env-prefix PUBLIC_

  # 4. Per-IP rate limiting + RE2 regex rewrites + multi-backend load balancing
  zerven ./dist -spa -rate 20 -burst 40 \
    -rewrite '^/legacy/(.*)$=/app/$1:301' \
    -proxy '/api/=http://127.0.0.1:8001,http://127.0.0.1:8002' -lb-strategy least-conn

  # 5. Self-contained Docker HEALTHCHECK inside FROM scratch (no curl/wget needed!)
  zerven -probe http://127.0.0.1:8080/healthz

  # 6. Scaffold a 0-CVE FROM scratch Dockerfile + zerven.json in any frontend repo
  zerven init

  # 7. Trust local Root CA once so 'zerven -https' opens with a green padlock & zero warnings
  zerven trust

  # 8. Convert an existing nginx.conf -> zerven.json, validate & generate systemd service
  zerven from-nginx /etc/nginx/sites-enabled/app.conf -out /etc/zerven/zerven.json
  zerven validate -strict -config /etc/zerven/zerven.json
  zerven service -config /etc/zerven/zerven.json -addr :443

  # 9. Generate a salted PBKDF2-SHA256 HTTP Basic Auth credential for staging / admin routes
  ZERVEN_PASSWORD='my-secret-password' zerven hash-password admin

FLAGS:
`, version, runtime.GOOS, runtime.GOARCH)
	flag.PrintDefaults()
}

func reorderArgsForStdlibFlag(args []string) []string {
	valueFlags := map[string]bool{
		"-config": true, "--config": true,
		"-root": true, "--root": true,
		"-port": true, "--port": true,
		"-addr": true, "--addr": true,
		"-log-format": true, "--log-format": true,
		"-immutable": true, "--immutable": true,
		"-proxy": true, "--proxy": true,
		"-lb-strategy": true, "--lb-strategy": true,
		"-lb-health-path": true, "--lb-health-path": true,
		"-lb-health-interval": true, "--lb-health-interval": true,
		"-rewrite": true, "--rewrite": true,
		"-basic-auth": true, "--basic-auth": true,
		"-hash-password": true, "--hash-password": true,
		"-rate": true, "--rate": true,
		"-burst": true, "--burst": true,
		"-trusted-proxies": true, "--trusted-proxies": true,
		"-max-body-bytes": true, "--max-body-bytes": true,
		"-precompress": true, "--precompress": true,
		"-probe": true, "--probe": true,
		"-init": true, "--init": true,
		"-out": true, "--out": true,
		"-tls-cert": true, "--tls-cert": true,
		"-tls-key": true, "--tls-key": true,
		"-env-prefix": true, "--env-prefix": true,
		"-env-global": true, "--env-global": true,
	}
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

func main() {
	flag.Usage = printUsage

	var proxyFlags multiFlag
	var rewriteFlags multiFlag
	var basicAuthFlags multiFlag
	var trustedProxyFlags multiFlag

	configFlag := flag.String("config", "", "Read server settings from a JSON file (explicit flags take precedence)")
	rootFlag := flag.String("root", ".", "Directory to serve (or pass as first positional argument)")
	portFlag := flag.Int("port", 8080, "TCP port to listen on (ignored if -addr is set)")
	addrFlag := flag.String("addr", "", "Explicit bind address, e.g. 127.0.0.1:8080 or :8080")
	spaFlag := flag.Bool("spa", false, "Enable chunk-safe SPA mode (fallback unknown routes to /index.html)")
	listFlag := flag.Bool("list", false, "Enable HTML directory listing when index.html is absent")
	dotfilesFlag := flag.Bool("dotfiles", false, "Allow serving and listing dotfiles/directories outside /.well-known/")
	gzipFlag := flag.Bool("gzip", true, "Serve .br/.zst/.gz sidecars + pooled stdlib live gzip")
	corsFlag := flag.Bool("cors", false, "Add permissive CORS headers (Access-Control-Allow-Origin: *)")
	quietFlag := flag.Bool("quiet", false, "Disable per-request access logs (recommended for benchmarks)")
	logFormatFlag := flag.String("log-format", "text", "Access log format: text or json")
	immutableFlag := flag.String("immutable", "/assets/", "Comma-separated URL prefixes for 1-year immutable caching")

	flag.Var(&proxyFlags, "proxy", "Reverse proxy / LB pool rule (repeatable): [strip:]/api/=http://host1:8001,http://host2:8002")
	proxyStripFlag := flag.Bool("proxy-strip", false, "Strip matched -proxy path prefix before forwarding upstream (e.g. /api/users -> /users)")
	lbStrategyFlag := flag.String("lb-strategy", "round-robin", "Load-balancing strategy: round-robin or least-conn")
	lbHealthPathFlag := flag.String("lb-health-path", "/healthz", "Active health check path for multi-backend pools (empty to disable)")
	lbHealthIntervalFlag := flag.Duration("lb-health-interval", 5*time.Second, "Active health check interval for multi-backend pools")

	flag.Var(&rewriteFlags, "rewrite", "RE2 regex rewrite/redirect rule (repeatable): '^/old/(.*)$=/new/$1[:301|302|307|308]'")
	flag.Var(&basicAuthFlags, "basic-auth", "Constant-time HTTP Basic Auth rule (repeatable): '[/prefix/=]user:$pbkdf2-sha256$...'")

	rateFlag := flag.Float64("rate", 0, "Per-IP steady rate limit in requests/sec (0 = disabled)")
	burstFlag := flag.Int("burst", 0, "Per-IP token-bucket burst allowance (defaults to ceil(-rate))")
	trustProxyFlag := flag.Bool("trust-proxy", false, "Trust X-Forwarded-* headers from all peers (prefer -trusted-proxies outside isolated pods)")
	flag.Var(&trustedProxyFlags, "trusted-proxies", "Comma-separated CIDR(s) or IP(s) allowed to supply X-Forwarded-* / X-Real-IP headers")
	maxBodyBytesFlag := flag.Int64("max-body-bytes", 0, "Maximum proxied request body size in bytes (default 10 MiB; pass -max-body-bytes 0 for unlimited)")

	envPrefixFlag := flag.String("env-prefix", "", "Comma-separated env var prefixes to inject in-memory into index.html & /__env.js (e.g. PUBLIC_)")
	envGlobalFlag := flag.String("env-global", "__ENV__", "Window global variable name for runtime env injection (window.<name>)")
	debugHeadersFlag := flag.Bool("debug-headers", false, "Emit diagnostic X-Upstream-Backend header on reverse-proxied responses (off by default)")
	watchFlag := flag.Bool("watch", false, "Live-reload connected browser tabs via SSE when files under root change (local dev)")
	httpsFlag := flag.Bool("https", false, "Serve HTTPS + HTTP/2 using an in-memory ECDSA P-256 cert signed by ~/.zerven CA (run 'zerven trust' once)")

	precompressFlag := flag.String("precompress", "", "Pre-compress eligible text assets (>= 1 KB) in directory and exit")
	probeFlag := flag.String("probe", "", "Run HTTP healthcheck probe against URL (e.g. http://127.0.0.1:8080/healthz) and exit 0/1")
	initFlag := flag.String("init", "", "Scaffold a 0-CVE FROM scratch Dockerfile, .dockerignore & zerven.json in directory (or run: zerven init)")
	forceFlag := flag.Bool("force", false, "Overwrite existing files when running zerven init / -init")
	trustFlag := flag.Bool("trust", false, "Install local ~/.zerven Root CA into OS/browser trust store (or run: zerven trust)")
	untrustFlag := flag.Bool("untrust", false, "Remove local ~/.zerven Root CA from OS/browser trust store and delete CA files (or run: zerven untrust)")
	validateFlag := flag.Bool("validate", false, "Validate configuration, routes, virtual hosts & TLS certs and exit 0/1 (or run: zerven validate)")
	serviceFlag := flag.Bool("service", false, "Print a hardened non-root Linux systemd unit file and exit (or run: zerven service)")
	fromNginxFlag := flag.Bool("from-nginx", false, "Audit & convert nginx.conf file(s) into zerven.json (or run: zerven from-nginx)")
	strictFlag := flag.Bool("strict", false, "Fail 'zerven from-nginx' on manual-review items (exit 2) or 'zerven validate' on security warnings (exit 1)")
	hashPasswordFlag := flag.String("hash-password", "", "Generate PBKDF2-SHA256 (600k iter) basic-auth hash for username (reads stdin or ZERVEN_PASSWORD)")
	outFlag := flag.String("out", "", "Optional output file path for 'zerven service' or 'zerven from-nginx'")
	tlsCertFlag := flag.String("tls-cert", "", "Path to TLS certificate PEM (enables HTTPS & HTTP/2; auto-reloads on renewal)")
	tlsKeyFlag := flag.String("tls-key", "", "Path to TLS private key PEM (auto-reloads on renewal)")
	versionFlag := flag.Bool("version", false, "Print version and Go toolchain info")

	// Allow `zerven init|trust|untrust|validate|service|from-nginx|hash-password`, bare `-init`, and bare `-probe`.
	rawArgs := append([]string(nil), os.Args[1:]...)
	if len(rawArgs) > 0 {
		switch rawArgs[0] {
		case "init":
			rawArgs[0] = "-init"
		case "trust":
			rawArgs[0] = "-trust"
		case "untrust":
			rawArgs[0] = "-untrust"
		case "validate":
			rawArgs[0] = "-validate"
		case "service":
			rawArgs[0] = "-service"
		case "from-nginx":
			rawArgs[0] = "-from-nginx"
		case "hash-password":
			rawArgs[0] = "-hash-password"
		}
	}
	for i, a := range rawArgs {
		if (a == "-probe" || a == "--probe") && (i+1 == len(rawArgs) || strings.HasPrefix(rawArgs[i+1], "-")) {
			rawArgs[i] = "-probe=http://127.0.0.1:8080/healthz"
		}
		if (a == "-init" || a == "--init") && (i+1 == len(rawArgs) || strings.HasPrefix(rawArgs[i+1], "-")) {
			rawArgs[i] = "-init=."
		}
	}
	_ = flag.CommandLine.Parse(reorderArgsForStdlibFlag(rawArgs))

	if *versionFlag {
		fmt.Printf("zerven v%s (%s %s/%s, zero-deps stdlib)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	}

	if *hashPasswordFlag != "" {
		userPart := strings.TrimSpace(*hashPasswordFlag)
		if strings.Contains(userPart, ":") {
			log.Fatalf("hash-password failed: passing 'user:password' on the command line is not permitted (exposes secrets in process list/history); pass only <username> and provide password via stdin prompt or ZERVEN_PASSWORD")
		}
		passPart := os.Getenv("ZERVEN_PASSWORD")
		if passPart == "" {
			fmt.Fprintf(os.Stderr, "Enter password for %q: ", userPart)
			sc := bufio.NewScanner(os.Stdin)
			if sc.Scan() {
				passPart = strings.TrimRight(sc.Text(), "\r\n")
			}
			fmt.Fprintln(os.Stderr)
		}
		hashed, err := HashBasicAuthPassword(userPart, passPart)
		if err != nil {
			log.Fatalf("hash-password failed: %v", err)
		}
		fmt.Println(hashed)
		return
	}

	if *fromNginxFlag {
		if flag.NArg() == 0 {
			log.Fatalf("usage: zerven from-nginx [-strict] [-out zerven.json] <nginx.conf> [more.conf...]")
		}
		res, err := ConvertNginxFiles(flag.Args())
		if err != nil {
			log.Fatalf("from-nginx failed: %v", err)
		}
		res.WriteReport(os.Stderr)
		if *strictFlag && res.ManualReviewCount > 0 {
			fmt.Fprintf(os.Stderr, "  ! strict mode failed (%d manual-review item(s)); no output file written\n", res.ManualReviewCount)
			os.Exit(2)
		}
		if strings.TrimSpace(*outFlag) != "" {
			if err := os.WriteFile(*outFlag, res.JSONBytes, 0o644); err != nil {
				log.Fatalf("write %q: %v", *outFlag, err)
			}
			fmt.Fprintf(os.Stderr, "  + wrote %s (run: zerven validate -config %s)\n", *outFlag, *outFlag)
		} else {
			_, _ = os.Stdout.Write(res.JSONBytes)
		}
		return
	}

	if *trustFlag {
		res, err := RunTrustLocalCA()
		if err != nil {
			log.Fatalf("trust failed: %v", err)
		}
		fmt.Printf("zerven trust: installed %q\n", res.CommonName)
		fmt.Printf("  + CA certificate: %s\n", res.CACertPath)
		for _, n := range res.StoreNotes {
			fmt.Printf("  + trusted store:  %s\n", n)
		}
		fmt.Println("All future 'zerven ... -https' sessions will open with a trusted padlock and zero browser warnings.")
		return
	}

	if *untrustFlag {
		res, err := RunUntrustLocalCA()
		if err != nil {
			log.Fatalf("untrust failed: %v", err)
		}
		fmt.Printf("zerven untrust: removed %q (%s)\n", res.CommonName, res.CACertPath)
		return
	}

	if *initFlag != "" {
		res, err := RunInit(*initFlag, *forceFlag)
		if err != nil {
			log.Fatalf("init failed: %v", err)
		}
		fmt.Printf("zerven init: detected %s (output=%q spa=%v env-prefix=%q)\n",
			res.Framework, res.OutputDir, res.SPAMode, res.EnvPrefix)
		for _, c := range res.Created {
			fmt.Printf("  + created %s\n", c)
		}
		for _, s := range res.Skipped {
			fmt.Printf("  ~ skipped %s (already exists; pass -force to overwrite)\n", s)
		}
		fmt.Println("Next: docker build -t my-app . && docker run --rm --read-only -p 8080:8080 my-app")
		return
	}

	if *probeFlag != "" {
		if err := RunHealthProbe(*probeFlag, 3*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *precompressFlag != "" {
		st, err := PrecompressTree(*precompressFlag)
		if err != nil {
			log.Fatalf("precompress failed: %v", err)
		}
		fmt.Printf("zerven precompressed %d asset(s) under %s (raw=%d B -> .gz=%d [%d], .br=[%d], .zst=[%d])\n",
			st.FilesProcessed, *precompressFlag, st.RawBytes, st.GzipBytes, st.GzipCreated, st.BrotliCreated, st.ZstdCreated)
		return
	}

	rootDir := *rootFlag
	if flag.NArg() > 0 {
		rootDir = flag.Arg(0)
	}

	listenAddr := resolveListenAddr(*addrFlag, *portFlag)

	var immPrefixes []string
	for _, p := range strings.Split(*immutableFlag, ",") {
		if p = strings.TrimSpace(p); p != "" {
			immPrefixes = append(immPrefixes, p)
		}
	}

	cliExplicit := make(map[string]bool)
	flag.CommandLine.Visit(func(fl *flag.Flag) { cliExplicit[fl.Name] = true })
	if flag.NArg() > 0 {
		cliExplicit["root"] = true
	}

	buildConfigFromFlagsAndFile := func() (Config, error) {
		c := Config{
			RootDir:               rootDir,
			SPAMode:               *spaFlag,
			DirListing:            *listFlag,
			AllowDotfiles:         *dotfilesFlag,
			EnableCompression:     *gzipFlag,
			EnableCORS:            *corsFlag,
			Quiet:                 *quietFlag,
			LogFormat:             *logFormatFlag,
			ImmutablePrefixes:     immPrefixes,
			ProxyRules:            proxyFlags,
			ProxyStrip:            *proxyStripFlag,
			LBStrategy:            *lbStrategyFlag,
			LBHealthPath:          *lbHealthPathFlag,
			LBHealthInterval:      *lbHealthIntervalFlag,
			RewriteSpecs:          rewriteFlags,
			RatePerSec:            *rateFlag,
			RateBurst:             *burstFlag,
			TrustProxy:            *trustProxyFlag,
			TrustedProxies:        trustedProxyFlags,
			MaxBodyBytes:          *maxBodyBytesFlag,
			MaxBodyBytesUnlimited: cliExplicit["max-body-bytes"] && *maxBodyBytesFlag == 0,
			EnvPrefix:             *envPrefixFlag,
			EnvGlobal:             *envGlobalFlag,
			DebugHeaders:          *debugHeadersFlag,
			Watch:                 *watchFlag,
			HTTPS:                 *httpsFlag,
			TLSCert:               *tlsCertFlag,
			TLSKey:                *tlsKeyFlag,
			BasicAuthSpecs:        basicAuthFlags,
		}
		if *configFlag != "" {
			if err := applyConfigFile(*configFlag, flag.CommandLine, &c); err != nil {
				return Config{}, fmt.Errorf("config %q: %w", *configFlag, err)
			}
		}
		return AnchorConfigPaths(c, *configFlag, cliExplicit), nil
	}

	if *serviceFlag {
		exePath, _ := os.Executable()
		svcCfg, svcErr := buildConfigFromFlagsAndFile()
		if svcErr != nil {
			log.Fatalf("service failed: %v", svcErr)
		}
		tlsFiles, rootDirs := collectConfigTLSAndRootPaths(svcCfg, *configFlag)
		unit := GenerateSystemdUnit(ServiceOptions{
			BinaryPath: exePath,
			ConfigPath: *configFlag,
			ListenAddr: listenAddr,
			TLSFiles:   tlsFiles,
			RootDirs:   rootDirs,
		})
		if strings.TrimSpace(*outFlag) != "" {
			if err := os.WriteFile(*outFlag, []byte(unit), 0o644); err != nil {
				log.Fatalf("write systemd unit %q: %v", *outFlag, err)
			}
			fmt.Printf("zerven service: wrote hardened systemd unit to %s\n", *outFlag)
			return
		}
		fmt.Print(unit)
		return
	}

	cfg, err := buildConfigFromFlagsAndFile()
	if err != nil {
		if *validateFlag {
			fmt.Fprintf(os.Stderr, "zerven validate failed: %v\n", err)
			os.Exit(1)
		}
		log.Fatalf("%v", err)
	}

	if *validateFlag {
		var warnings []string
		var vErr error
		if *strictFlag {
			warnings, vErr = ValidateConfigStrict(cfg)
		} else {
			warnings, vErr = InspectConfig(cfg)
		}
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "  warning: %s\n", w)
		}
		if vErr != nil {
			if errors.Is(vErr, fs.ErrPermission) {
				fmt.Fprintf(os.Stderr, "zerven validate failed: %v (hint: file requires elevated read permissions, e.g. root-owned TLS key — try running with sudo)\n", vErr)
			} else {
				fmt.Fprintf(os.Stderr, "zerven validate failed: %v\n", vErr)
			}
			os.Exit(1)
		}
		src := *configFlag
		if src == "" {
			src = "CLI flags"
		}
		fmt.Printf("zerven validate: configuration (%s) is valid (sites=%d pools=%d rewrites=%d warnings=%d)\n",
			src, len(cfg.Sites), len(cfg.ProxyRules), len(cfg.RewriteSpecs), len(warnings))
		return
	}

	rr, certSel, err := NewReloadableRuntime(cfg, defaultTLSReloadCheckInterval)
	if err != nil {
		log.Fatalf("startup error: %v", err)
	}
	defer rr.Close()

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           rr,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	scheme := "http"
	useCertSelector := certSel != nil
	var ephemeralInfo *EphemeralCertInfo
	if useCertSelector {
		scheme = "https"
		srv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: rr.GetCertificate,
		}
	} else if cfg.HTTPS {
		tlsCfg, certInfo, tlsErr := GenerateEphemeralTLSConfig()
		if tlsErr != nil {
			log.Fatalf("ephemeral https setup failed: %v", tlsErr)
		}
		scheme = "https"
		srv.TLSConfig = tlsCfg
		ephemeralInfo = &certInfo
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if hupCh := notifyReloadSignal(); hupCh != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hupCh:
					nextCfg, loadErr := buildConfigFromFlagsAndFile()
					if loadErr != nil {
						log.Printf("reload rejected (keeping active config): %v", loadErr)
						continue
					}
					if reloadErr := rr.Reload(nextCfg); reloadErr != nil {
						log.Printf("reload rejected (keeping active config): %v", reloadErr)
						continue
					}
					log.Printf("reloaded configuration (sites=%d pools=%d rewrites=%d)",
						len(nextCfg.Sites), len(nextCfg.ProxyRules), len(nextCfg.RewriteSpecs))
				}
			}
		}()
	}

	displayAddr := listenAddr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "localhost" + displayAddr
	}
	absRoot := cfg.RootDir
	if absRoot != "" {
		absRoot, _ = filepath.Abs(cfg.RootDir)
	} else if len(cfg.Sites) > 0 {
		absRoot = fmt.Sprintf("[%d virtual hosts]", len(cfg.Sites))
	}

	go func() {
		log.Printf("zerven v%s serving %s on %s://%s (spa=%v sites=%d watch=%v rate=%.1f/s rewrites=%d pools=%d env=%q)",
			version, absRoot, scheme, displayAddr, cfg.SPAMode, len(cfg.Sites), cfg.Watch, cfg.RatePerSec, len(cfg.RewriteSpecs), len(cfg.ProxyRules), cfg.EnvPrefix)
		if ephemeralInfo != nil {
			portPart := ""
			if idx := strings.LastIndex(listenAddr, ":"); idx >= 0 {
				portPart = listenAddr[idx:]
			}
			var lanURLs []string
			for _, ip := range ephemeralInfo.LANIPs {
				lanURLs = append(lanURLs, "https://"+ip+portPart)
			}
			if ephemeralInfo.CAPersisted {
				log.Printf("ephemeral ECDSA P-256 cert in RAM signed by %s (sha256=%s... lan=%v; run 'zerven trust' once for browser padlock)",
					ephemeralInfo.CACertPath, ephemeralInfo.FingerprintSHA256, lanURLs)
			} else {
				log.Printf("ephemeral ECDSA P-256 cert in RAM (sha256=%s... lan=%v)", ephemeralInfo.FingerprintSHA256, lanURLs)
			}
		}
		var serveErr error
		if useCertSelector || cfg.HTTPS {
			serveErr = srv.ListenAndServeTLS("", "")
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatalf("listen failed: %v", serveErr)
		}
	}()

	<-ctx.Done()
	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
