package static

import (
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
)

const (
	maxRangeHeaderLen = 512
	maxRangeSpecCount = 16
)

// ServeOptions configures static file serving behavior.
type ServeOptions struct {
	EnableCORS             bool
	HeaderPolicy           *httpx.HeaderPolicy
	FoldedPath             string
	ClientIP               string
	SiteNotFound           func(w http.ResponseWriter, r *http.Request, foldedPath, clientIP string)
	NotFoundHandler        func(http.ResponseWriter, *http.Request)
	EnableCompression      bool
	AllowDotfiles          bool
	StreamWriteIdleTimeout time.Duration
}

func (o ServeOptions) policy() *httpx.HeaderPolicy {
	if o.HeaderPolicy != nil {
		return o.HeaderPolicy
	}
	return &httpx.HeaderPolicy{EnableCORS: o.EnableCORS}
}

func (o ServeOptions) foldedPath() string {
	if o.FoldedPath != "" {
		return o.FoldedPath
	}
	return "/"
}

func (o ServeOptions) writeNotFound(w http.ResponseWriter, r *http.Request) {
	if o.SiteNotFound != nil {
		o.SiteNotFound(w, r, o.foldedPath(), o.ClientIP)
		return
	}
	if o.NotFoundHandler != nil {
		o.NotFoundHandler(w, r)
		return
	}
	httpx.WriteNotFoundWithPolicy(w, r, o.policy(), o.foldedPath())
}

// IsNonHTMLStaticAssetPath reports whether cp ends in a known non-HTML static asset extension.
func IsNonHTMLStaticAssetPath(cp ingress.CanonicalPath) bool {
	ext := strings.ToLower(path.Ext(cp.Clean()))
	return httpx.IsKnownNonHTMLAssetExt(ext)
}

// StatWithinRoot resolves cp inside staticRoot (*os.Root) without opening the leaf
// file descriptor yet, rejecting sidecar URLs, intermediate or leaf symlinks, and
// case-folded/non-exact component spellings on case-insensitive filesystems.
func StatWithinRoot(staticRoot *os.Root, rootKey string, cp ingress.CanonicalPath) (string, fs.FileInfo, bool) {
	if staticRoot == nil {
		return "", nil, false
	}
	relClean := cp.Clean()
	if IsSidecarPath(relClean) {
		return "", nil, false
	}
	if relClean == "/" {
		fi, err := staticRoot.Lstat(".")
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return "", nil, false
		}
		return ".", fi, true
	}

	rel := strings.TrimPrefix(relClean, "/")
	needsExact := RootNeedsExactNamesInRoot(staticRoot, rootKey)

	var parentMod time.Time
	parentRel := "."
	rem := rel
	for {
		slash := strings.IndexByte(rem, '/')
		comp := rem
		isLast := slash < 0
		if !isLast {
			comp = rem[:slash]
			rem = rem[slash+1:]
		}
		if comp == "" || comp == "." {
			if isLast {
				break
			}
			continue
		}

		var curRel string
		if parentRel == "." {
			curRel = comp
		} else {
			curRel = parentRel + "/" + comp
		}

		lfi, err := staticRoot.Lstat(curRel)
		if err != nil || lfi.Mode()&os.ModeSymlink != 0 {
			return "", nil, false
		}

		if needsExact {
			if parentRel == "." {
				rootFi, rErr := staticRoot.Lstat(".")
				if rErr != nil || !rootFi.IsDir() {
					return "", nil, false
				}
				parentMod = rootFi.ModTime()
			}
			if !DirHasExactNameInRoot(staticRoot, rootKey, parentRel, parentMod, comp) {
				return "", nil, false
			}
		}

		if isLast {
			return rel, lfi, true
		}
		if !lfi.IsDir() {
			return "", nil, false
		}
		parentRel = curRel
		parentMod = lfi.ModTime()
	}

	fi, err := staticRoot.Lstat(".")
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return "", nil, false
	}
	return ".", fi, true
}

// StatRegularFileWithinRoot resolves cp via StatWithinRoot and verifies it is a regular file.
func StatRegularFileWithinRoot(staticRoot *os.Root, rootKey string, cp ingress.CanonicalPath) (string, fs.FileInfo, bool) {
	rel, fi, ok := StatWithinRoot(staticRoot, rootKey, cp)
	if !ok || !fi.Mode().IsRegular() {
		return "", nil, false
	}
	return rel, fi, true
}

// OpenSameInodeInRoot opens rel via staticRoot and verifies via f.Stat() + os.SameFile
// that the opened descriptor refers to the exact same inode inspected by expectedInfo.
func OpenSameInodeInRoot(staticRoot *os.Root, rel string, expectedInfo fs.FileInfo) (*os.File, fs.FileInfo, bool) {
	if staticRoot == nil || expectedInfo == nil {
		return nil, nil, false
	}
	f, err := staticRoot.Open(rel)
	if err != nil {
		return nil, nil, false
	}
	fi, err := f.Stat()
	if err != nil || !os.SameFile(expectedInfo, fi) {
		_ = f.Close()
		return nil, nil, false
	}
	return f, fi, true
}

// OpenWithinRoot opens cp once through staticRoot (*os.Root) and returns the open *os.File,
// its root-relative `/`-separated name, and f.Stat() FileInfo from that exact descriptor.
// On ok == true, the caller owns f and must close it.
func OpenWithinRoot(staticRoot *os.Root, rootKey string, cp ingress.CanonicalPath) (*os.File, string, fs.FileInfo, bool) {
	rel, lfi, ok := StatWithinRoot(staticRoot, rootKey, cp)
	if !ok {
		return nil, "", nil, false
	}
	f, fi, ok := OpenSameInodeInRoot(staticRoot, rel, lfi)
	if !ok {
		return nil, "", nil, false
	}
	return f, rel, fi, true
}

// OpenRegularFileWithinRoot opens cp via OpenWithinRoot and verifies it is a regular file.
func OpenRegularFileWithinRoot(staticRoot *os.Root, rootKey string, cp ingress.CanonicalPath) (*os.File, string, fs.FileInfo, bool) {
	rel, lfi, ok := StatRegularFileWithinRoot(staticRoot, rootKey, cp)
	if !ok {
		return nil, "", nil, false
	}
	f, fi, ok := OpenSameInodeInRoot(staticRoot, rel, lfi)
	if !ok || !fi.Mode().IsRegular() {
		if ok {
			_ = f.Close()
		}
		return nil, "", nil, false
	}
	return f, rel, fi, true
}

// RenderDirectoryListingWithPolicy renders an HTML directory listing directly from the already-open dirFile.
func RenderDirectoryListingWithPolicy(w http.ResponseWriter, r *http.Request, dirFile *os.File, cp ingress.CanonicalPath, policy *httpx.HeaderPolicy, allowDotfiles bool, notFound func(http.ResponseWriter, *http.Request)) {
	cleanPath := cp.Clean()
	folded := ingress.FoldPathForScopeMatch(cleanPath)
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		if notFound != nil {
			notFound(w, r)
		} else {
			httpx.WriteNotFoundWithPolicy(w, r, policy, folded)
		}
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return entries[i].Name() < entries[j].Name()
	})

	w.Header().Set("Cache-Control", "no-cache")
	policy.Effective().Apply(w.Header(), r, folded, true)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	httpx.SetNote(w, "dir-list")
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
		if IsSidecarPath("/" + name) {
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

// RenderDirectoryListing renders an HTML directory listing directly from the already-open dirFile.
func RenderDirectoryListing(w http.ResponseWriter, r *http.Request, dirFile *os.File, cp ingress.CanonicalPath, enableCORS, allowDotfiles bool) {
	RenderDirectoryListingWithPolicy(w, r, dirFile, cp, &httpx.HeaderPolicy{EnableCORS: enableCORS}, allowDotfiles, nil)
}

// isSidecarFreshForRaw reports whether a precompressed sidecar's modification time is
// at least as recent as the source file (allowing <1ms rounding from Node fs.utimes),
// so rewriting a source file without re-running -precompress never serves stale compressed bytes.
func isSidecarFreshForRaw(scMod, rawMod time.Time) bool {
	return !scMod.Before(rawMod.Truncate(time.Millisecond))
}

// negotiateRepresentation selects the winning encoding representation (`sidecar`, `live-gzip`, or `identity`)
// before conditional headers are evaluated so every distinct byte representation emits its own RFC 9110 validator.
func negotiateRepresentation(r *http.Request, staticRoot *os.Root, relPath string, fi fs.FileInfo, compressible bool) (
	hasSidecar bool,
	scCand httpx.EncodingSpec,
	scRel string,
	scInfo fs.FileInfo,
	useLiveGzip bool,
	etag string,
) {
	if compressible {
		neg := httpx.NegotiateEncodings(r)
		var gzipAccepted bool
		for i := 0; i < neg.Len; i++ {
			cand := neg.Items[i]
			if cand.Name == "gzip" {
				gzipAccepted = true
			}
			if !hasSidecar && staticRoot != nil {
				candRel := relPath + cand.Ext
				if lfi, err := staticRoot.Lstat(candRel); err == nil && lfi.Mode().IsRegular() && isSidecarFreshForRaw(lfi.ModTime(), fi.ModTime()) {
					hasSidecar = true
					scCand = cand
					scRel = candRel
					scInfo = lfi
				}
			}
		}
		if hasSidecar {
			etag = httpx.FormatStrongETag(scInfo.ModTime().UnixNano(), scInfo.Size(), scCand.Name)
			return
		}
		if gzipAccepted && fi.Size() >= MinGzipBytes {
			useLiveGzip = true
			etag = httpx.FormatWeakETag(fi.ModTime().UnixNano(), fi.Size(), "gzip")
			return
		}
	}
	etag = httpx.FormatStrongETag(fi.ModTime().UnixNano(), fi.Size(), "")
	return
}

// ServeStaticFile serves relPath within staticRoot with representation-specific RFC 9110
// strong/weak ETags, unified If-Match / If-Unmodified-Since / If-None-Match / If-Modified-Since
// precondition evaluation (without opening file descriptors on 304/412), If-Range 206 resume,
// precompressed sidecar negotiation, pooled live gzip fallback, and zero-copy sendfile(2).
func ServeStaticFile(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, rawFile *os.File, relPath string, fi fs.FileInfo, cacheControl string, opts ServeOptions) {
	h := w.Header()
	pol := opts.policy()
	folded := opts.foldedPath()

	if cacheControl != "" {
		h.Set("Cache-Control", cacheControl)
	}
	pol.Apply(h, r, folded, cacheControl != "no-store")
	if cacheControl == "no-store" {
		h.Set("Cache-Control", "no-store")
	}
	h.Set("Content-Type", httpx.MIMEForPath(relPath))

	compressible := opts.EnableCompression && httpx.IsCompressibleExt(relPath)
	if compressible {
		httpx.AddVaryToken(h, "Accept-Encoding")
	}

	hasSidecar, scCand, scRel, scLfi, useLiveGzip, etag := negotiateRepresentation(r, staticRoot, relPath, fi, compressible)
	if httpx.EvaluatePreconditions(w, r, etag, fi.ModTime(), "304-") {
		return
	}

	writeIdle := opts.StreamWriteIdleTimeout
	if writeIdle <= 0 {
		writeIdle = httpx.DefaultWriteIdleTimeout
	}
	outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)

	if hasSidecar {
		if scFile, scOpenedInfo, ok := OpenSameInodeInRoot(staticRoot, scRel, scLfi); ok && scOpenedInfo.Mode().IsRegular() {
			h.Set("ETag", httpx.FormatStrongETag(scOpenedInfo.ModTime().UnixNano(), scOpenedInfo.Size(), scCand.Name))
			h.Set("Content-Encoding", scCand.Name)
			h.Set("Content-Length", strconv.FormatInt(scOpenedInfo.Size(), 10))
			httpx.SetNote(w, scCand.Name+"-sidecar")
			outW.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.CopyN(outW, scFile, scOpenedInfo.Size())
			}
			_ = scFile.Close()
			return
		} else if ok {
			_ = scFile.Close()
		}
		// Sidecar changed/disappeared concurrently: recompute fallback representation validator.
		useLiveGzip = compressible && fi.Size() >= MinGzipBytes && httpx.AcceptsGzip(r)
	}

	if rng := r.Header.Get("Range"); rng != "" {
		if len(rng) > maxRangeHeaderLen || strings.Count(rng, ",") > maxRangeSpecCount {
			httpx.SetNote(w, "416-range-cap")
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", fi.Size()))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
	}

	if rawFile == nil {
		opened, openedInfo, ok := OpenSameInodeInRoot(staticRoot, relPath, fi)
		if !ok || !openedInfo.Mode().IsRegular() {
			if ok {
				_ = opened.Close()
			}
			h.Del("ETag")
			h.Del("Last-Modified")
			h.Del("Vary")
			opts.writeNotFound(w, r)
			return
		}
		defer func() { _ = opened.Close() }()
		rawFile = opened
		fi = openedInfo
	}

	if useLiveGzip && fi.Size() >= MinGzipBytes {
		h.Set("ETag", httpx.FormatWeakETag(fi.ModTime().UnixNano(), fi.Size(), "gzip"))
		h.Set("Content-Encoding", "gzip")
		h.Set("Last-Modified", fi.ModTime().UTC().Format(http.TimeFormat))
		httpx.SetNote(w, "gzip-live")
		outW.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_ = StreamLiveGzip(outW, rawFile)
		}
		return
	}

	h.Set("ETag", httpx.FormatStrongETag(fi.ModTime().UnixNano(), fi.Size(), ""))
	if r.Header.Get("Range") != "" {
		httpx.SetNote(w, "range")
	} else {
		httpx.SetNote(w, "raw")
	}

	http.ServeContent(outW, r, fi.Name(), fi.ModTime(), rawFile)
}

// ServeStaticErrorDocument serves a custom static error document (such as `/404.html` in non-SPA mode)
// confined inside staticRoot (*os.Root) with the exact HTTP error status code (never 304 or 206),
// supporting precompressed `.br`/`.zst`/`.gz` sidecars, pooled live-gzip, zero-copy sendfile(2), and HEAD.
func ServeStaticErrorDocument(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, relPath string, fi fs.FileInfo, statusCode int, note string, opts ServeOptions) bool {
	if staticRoot == nil || fi == nil {
		return false
	}
	h := w.Header()
	pol := opts.policy()
	folded := opts.foldedPath()

	writeIdle := opts.StreamWriteIdleTimeout
	if writeIdle <= 0 {
		writeIdle = httpx.DefaultWriteIdleTimeout
	}
	outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
	compressible := opts.EnableCompression && httpx.IsCompressibleExt(relPath)
	errCacheCtrl := "no-cache"
	if statusCode >= 500 {
		errCacheCtrl = "no-store"
	}

	// Do not negotiate Range on error documents; inspect Accept-Encoding directly.
	if compressible {
		rNoRange := r
		if r.Header.Get("Range") != "" {
			rClone := r.Clone(r.Context())
			rClone.Header = r.Header.Clone()
			rClone.Header.Del("Range")
			rNoRange = rClone
		}
		neg := httpx.NegotiateEncodings(rNoRange)
		var gzipAccepted bool
		for i := 0; i < neg.Len; i++ {
			cand := neg.Items[i]
			if cand.Name == "gzip" {
				gzipAccepted = true
			}
			scRel := relPath + cand.Ext
			if scLfi, err := staticRoot.Lstat(scRel); err == nil && scLfi.Mode().IsRegular() {
				if scFile, scInfo, ok := OpenSameInodeInRoot(staticRoot, scRel, scLfi); ok && scInfo.Mode().IsRegular() {
					pol.Apply(h, r, folded, false)
					h.Set("Cache-Control", errCacheCtrl)
					h.Set("Content-Type", httpx.MIMEForPath(relPath))
					httpx.AddVaryToken(h, "Accept-Encoding")
					h.Set("Content-Encoding", cand.Name)
					h.Set("Content-Length", strconv.FormatInt(scInfo.Size(), 10))
					if note != "" {
						httpx.SetNote(w, note)
					}
					outW.WriteHeader(statusCode)
					if r.Method != http.MethodHead {
						_, _ = io.CopyN(outW, scFile, scInfo.Size())
					}
					_ = scFile.Close()
					return true
				} else if ok {
					_ = scFile.Close()
				}
			}
		}

		rawFile, openedInfo, ok := OpenSameInodeInRoot(staticRoot, relPath, fi)
		if !ok || !openedInfo.Mode().IsRegular() {
			if ok {
				_ = rawFile.Close()
			}
			return false
		}
		defer func() { _ = rawFile.Close() }()

		pol.Apply(h, r, folded, false)
		h.Set("Cache-Control", errCacheCtrl)
		h.Set("Content-Type", httpx.MIMEForPath(relPath))
		httpx.AddVaryToken(h, "Accept-Encoding")
		if note != "" {
			httpx.SetNote(w, note)
		}
		if gzipAccepted && openedInfo.Size() >= MinGzipBytes {
			h.Set("Content-Encoding", "gzip")
			outW.WriteHeader(statusCode)
			if r.Method != http.MethodHead {
				_ = StreamLiveGzip(outW, rawFile)
			}
			return true
		}
		h.Set("Content-Length", strconv.FormatInt(openedInfo.Size(), 10))
		outW.WriteHeader(statusCode)
		if r.Method != http.MethodHead {
			_, _ = io.CopyN(outW, rawFile, openedInfo.Size())
		}
		return true
	}

	rawFile, openedInfo, ok := OpenSameInodeInRoot(staticRoot, relPath, fi)
	if !ok || !openedInfo.Mode().IsRegular() {
		if ok {
			_ = rawFile.Close()
		}
		return false
	}
	defer func() { _ = rawFile.Close() }()

	pol.Apply(h, r, folded, false)
	h.Set("Cache-Control", errCacheCtrl)
	h.Set("Content-Type", httpx.MIMEForPath(relPath))
	h.Set("Content-Length", strconv.FormatInt(openedInfo.Size(), 10))
	if note != "" {
		httpx.SetNote(w, note)
	}
	outW.WriteHeader(statusCode)
	if r.Method != http.MethodHead {
		_, _ = io.CopyN(outW, rawFile, openedInfo.Size())
	}
	return true
}
