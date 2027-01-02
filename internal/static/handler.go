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
	EnableCompression      bool
	AllowDotfiles          bool
	StreamWriteIdleTimeout time.Duration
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
	var haveParentMod bool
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
			if !haveParentMod {
				rootFi, rErr := staticRoot.Lstat(".")
				if rErr != nil || !rootFi.IsDir() {
					return "", nil, false
				}
				parentMod = rootFi.ModTime()
				haveParentMod = true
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
		haveParentMod = true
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

// RenderDirectoryListing renders an HTML directory listing directly from the already-open dirFile.
func RenderDirectoryListing(w http.ResponseWriter, r *http.Request, dirFile *os.File, cp ingress.CanonicalPath, enableCORS, allowDotfiles bool) {
	cleanPath := cp.Clean()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		httpx.WriteNotFound(w, r, enableCORS)
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return entries[i].Name() < entries[j].Name()
	})

	httpx.SetSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Cache-Control", "no-cache")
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

// ServeStaticFile serves relPath within staticRoot with ETag, precompressed sidecar negotiation,
// pooled live gzip fallback, multi-Range DoS cap, and sliding per-write deadlines.
// If rawFile is nil, it is lazily opened via OpenSameInodeInRoot only when neither 304 Not Modified
// nor a precompressed sidecar (.br/.zst/.gz) satisfies the request.
func ServeStaticFile(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, rawFile *os.File, relPath string, fi fs.FileInfo, cacheControl string, opts ServeOptions) {
	h := w.Header()
	httpx.SetSecurityHeaders(h, r, opts.EnableCORS)
	h.Set("Content-Type", httpx.MIMEForPath(relPath))
	if cacheControl != "" {
		h.Set("Cache-Control", cacheControl)
	}

	compressible := opts.EnableCompression && httpx.IsCompressibleExt(relPath)
	if compressible {
		h.Add("Vary", "Accept-Encoding")
	}

	etag := fmt.Sprintf(`W/"%x-%x"`, fi.ModTime().UnixNano(), fi.Size())
	h.Set("ETag", etag)
	if httpx.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		httpx.SetNote(w, "304-etag")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	writeIdle := opts.StreamWriteIdleTimeout
	if writeIdle <= 0 {
		writeIdle = httpx.DefaultWriteIdleTimeout
	}
	outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)

	var gzipAccepted bool
	if compressible {
		candidates := AcceptedEncodings(r)
		for _, cand := range candidates {
			if cand.Name == "gzip" {
				gzipAccepted = true
			}
			if staticRoot != nil {
				scRel := relPath + cand.Ext
				if lfi, err := staticRoot.Lstat(scRel); err == nil && lfi.Mode().IsRegular() {
					if scFile, scInfo, ok := OpenSameInodeInRoot(staticRoot, scRel, lfi); ok && scInfo.Mode().IsRegular() {
						h.Set("Content-Encoding", cand.Name)
						h.Set("Content-Length", strconv.FormatInt(scInfo.Size(), 10))
						h.Set("Last-Modified", fi.ModTime().UTC().Format(http.TimeFormat))
						httpx.SetNote(w, cand.Name+"-sidecar")
						outW.WriteHeader(http.StatusOK)
						if r.Method != http.MethodHead {
							_, _ = io.CopyN(outW, scFile, scInfo.Size())
						}
						_ = scFile.Close()
						return
					} else if ok {
						_ = scFile.Close()
					}
				}
			}
		}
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
			h.Del("Vary")
			httpx.WriteNotFound(w, r, opts.EnableCORS)
			return
		}
		defer func() { _ = opened.Close() }()
		rawFile = opened
		fi = openedInfo
		h.Set("ETag", fmt.Sprintf(`W/"%x-%x"`, fi.ModTime().UnixNano(), fi.Size()))
	}

	if compressible && gzipAccepted && fi.Size() >= MinGzipBytes {
		h.Set("Content-Encoding", "gzip")
		h.Set("Last-Modified", fi.ModTime().UTC().Format(http.TimeFormat))
		httpx.SetNote(w, "gzip-live")
		outW.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_ = StreamLiveGzip(outW, rawFile)
		return
	}

	if r.Header.Get("Range") != "" {
		httpx.SetNote(w, "range")
	} else {
		httpx.SetNote(w, "raw")
	}

	http.ServeContent(outW, r, fi.Name(), fi.ModTime(), rawFile)
}
