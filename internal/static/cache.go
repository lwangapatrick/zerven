package static

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
)

const (
	assetCacheShardCount    = 32
	assetCacheShardMask     = assetCacheShardCount - 1
	maxEntriesPerAssetShard = 64
	// MaxHotAssetBytes is the maximum individual asset or sidecar size cached in RAM (64 KiB).
	MaxHotAssetBytes = 64 * 1024
	// DefaultSiteHotCacheBudgetBytes caps total hot asset bytes cached in RAM per site (4 MiB).
	DefaultSiteHotCacheBudgetBytes = 4 * 1024 * 1024
	// DefaultAssetCacheRevalidateTTL is the sub-second open_file_cache stat-revalidation window (500ms).
	DefaultAssetCacheRevalidateTTL = 500 * time.Millisecond
	coarseFSModSettle              = 3 * time.Second
)

var globalAssetCacheEpoch atomic.Uint64

// BumpStaticAssetCacheEpoch invalidates all in-process StaticAssetCache timestamps immediately.
func BumpStaticAssetCacheEpoch() {
	globalAssetCacheEpoch.Add(1)
}

type dirModStamp struct {
	rel     string
	modNano int64
}

type cachedSidecarRep struct {
	present  bool
	name     string
	rel      string
	modNano  int64
	size     int64
	sizeStr  string
	etag     string
	hotBytes []byte
}

type cachedStaticEntry struct {
	relPath          string
	baseName         string
	contentType      string
	compressible     bool
	ancestors        []dirModStamp
	rawModTime       time.Time
	rawModNano       int64
	rawSize          int64
	rawSizeStr       string
	lastModifiedHdr  string
	rawETag          string
	liveGzipETag     string
	rawHotBytes      []byte
	liveGzipHotBytes []byte
	liveGzipSizeStr  string
	sidecars         [3]cachedSidecarRep // 0: br, 1: zstd, 2: gzip
	chargedBytes     int64
	verifiedEpoch    atomic.Uint64
	verifiedAtNano   atomic.Int64
}

type assetCacheShard struct {
	mu      sync.RWMutex
	entries map[string]*cachedStaticEntry
}

// StaticAssetCache memoizes *os.Root-verified file metadata, sidecar presence, RFC 9110
// entity-tags, and small hot asset bytes (<= 64 KiB within a bounded 4 MiB per-site budget),
// revalidating ancestor directory and leaf timestamps on every lookup so filesystem changes,
// newly created sidecars, and symlink replacements invalidate immediately with zero stale window.
type StaticAssetCache struct {
	rootKey        string
	maxHotBytes    int64
	revalidateNano atomic.Int64
	usedBytes      atomic.Int64
	hits           atomic.Uint64
	misses         atomic.Uint64
	shards         [assetCacheShardCount]assetCacheShard
}

// NewStaticAssetCache constructs a bounded sharded metadata and hot-bytes cache for rootKey.
func NewStaticAssetCache(rootKey string, maxHotBudgetBytes int64) *StaticAssetCache {
	if maxHotBudgetBytes <= 0 {
		maxHotBudgetBytes = DefaultSiteHotCacheBudgetBytes
	}
	c := &StaticAssetCache{
		rootKey:     rootKey,
		maxHotBytes: maxHotBudgetBytes,
	}
	c.revalidateNano.Store(int64(DefaultAssetCacheRevalidateTTL))
	for i := range c.shards {
		c.shards[i].entries = make(map[string]*cachedStaticEntry)
	}
	return c
}

// SetRevalidateTTL adjusts the stat-revalidation window (0 forces per-request Lstat revalidation).
func (c *StaticAssetCache) SetRevalidateTTL(d time.Duration) {
	if c != nil {
		if d < 0 {
			d = 0
		}
		c.revalidateNano.Store(int64(d))
	}
}

// Stats returns monotonic (hits, misses) counters for Prometheus /metrics.
func (c *StaticAssetCache) Stats() (hits, misses uint64) {
	if c == nil {
		return 0, 0
	}
	return c.hits.Load(), c.misses.Load()
}

func sidecarSlotForName(name string) int {
	switch name {
	case "br":
		return 0
	case "zstd":
		return 1
	case "gzip":
		return 2
	default:
		return -1
	}
}

var sidecarSlotDefs = [3]struct {
	name string
	ext  string
}{
	{name: "br", ext: ".br"},
	{name: "zstd", ext: ".zst"},
	{name: "gzip", ext: ".gz"},
}

func isTimestampSettled(t time.Time) bool {
	nano := t.UnixNano()
	return nano%1_000_000_000 != 0 || time.Since(t) > coarseFSModSettle
}

func (c *StaticAssetCache) tryReserveBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	for {
		cur := c.usedBytes.Load()
		if cur+n > c.maxHotBytes {
			return false
		}
		if c.usedBytes.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (c *StaticAssetCache) releaseBytes(n int64) {
	if n > 0 {
		c.usedBytes.Add(-n)
	}
}

func readSmallRegularFileInRoot(staticRoot *os.Root, rel string, expected fs.FileInfo) ([]byte, bool) {
	if expected.Size() < 0 || expected.Size() > MaxHotAssetBytes {
		return nil, false
	}
	f, openedFi, ok := OpenSameInodeInRoot(staticRoot, rel, expected)
	if !ok || !openedFi.Mode().IsRegular() || openedFi.Size() != expected.Size() {
		if ok {
			_ = f.Close()
		}
		return nil, false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, openedFi.Size())
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, false
	}
	if int64(n) != openedFi.Size() {
		return nil, false
	}
	return buf, true
}

func compressHotGzipBytes(raw []byte) ([]byte, bool) {
	var buf bytes.Buffer
	gw := gzipPool.Get().(*gzip.Writer)
	gw.Reset(&buf)
	_, wErr := gw.Write(raw)
	cErr := gw.Close()
	gw.Reset(io.Discard)
	gzipPool.Put(gw)
	if wErr != nil || cErr != nil {
		return nil, false
	}
	return buf.Bytes(), true
}

func (c *StaticAssetCache) revalidateEntry(staticRoot *os.Root, e *cachedStaticEntry) bool {
	curEpoch := globalAssetCacheEpoch.Load()
	nowNano := time.Now().UnixNano()
	ttl := c.revalidateNano.Load()
	if ttl > 0 && e.verifiedEpoch.Load() == curEpoch {
		last := e.verifiedAtNano.Load()
		if last > 0 && nowNano >= last && nowNano-last < ttl {
			return true
		}
	}

	for _, anc := range e.ancestors {
		dfi, err := staticRoot.Lstat(anc.rel)
		if err != nil || dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() || dfi.ModTime().UnixNano() != anc.modNano {
			return false
		}
	}
	lfi, err := staticRoot.Lstat(e.relPath)
	if err != nil || !lfi.Mode().IsRegular() || lfi.ModTime().UnixNano() != e.rawModNano || lfi.Size() != e.rawSize {
		return false
	}
	for slot := range e.sidecars {
		if !e.sidecars[slot].present {
			continue
		}
		scFi, scErr := staticRoot.Lstat(e.sidecars[slot].rel)
		if scErr != nil || !scFi.Mode().IsRegular() || scFi.ModTime().UnixNano() != e.sidecars[slot].modNano || scFi.Size() != e.sidecars[slot].size {
			return false
		}
	}
	e.verifiedEpoch.Store(curEpoch)
	e.verifiedAtNano.Store(nowNano)
	return true
}

func collectAncestorDirStamps(staticRoot *os.Root, relPath string) ([]dirModStamp, bool) {
	rootFi, err := staticRoot.Lstat(".")
	if err != nil || rootFi.Mode()&os.ModeSymlink != 0 || !rootFi.IsDir() || !isTimestampSettled(rootFi.ModTime()) {
		return nil, false
	}
	stamps := make([]dirModStamp, 0, 4)
	stamps = append(stamps, dirModStamp{rel: ".", modNano: rootFi.ModTime().UnixNano()})

	dirPart := path.Dir(relPath)
	if dirPart == "." || dirPart == "" {
		return stamps, true
	}
	cur := ""
	for _, seg := range strings.Split(dirPart, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		dfi, dErr := staticRoot.Lstat(cur)
		if dErr != nil || dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() || !isTimestampSettled(dfi.ModTime()) {
			return nil, false
		}
		stamps = append(stamps, dirModStamp{rel: cur, modNano: dfi.ModTime().UnixNano()})
	}
	return stamps, true
}

func (c *StaticAssetCache) populateEntry(staticRoot *os.Root, relPath string, fi fs.FileInfo, enableCompression bool) *cachedStaticEntry {
	if !fi.Mode().IsRegular() || !isTimestampSettled(fi.ModTime()) {
		return nil
	}
	ancestors, ok := collectAncestorDirStamps(staticRoot, relPath)
	if !ok {
		return nil
	}

	compressible := enableCompression && httpx.IsCompressibleExt(relPath)
	modNano := fi.ModTime().UnixNano()
	rawSize := fi.Size()

	e := &cachedStaticEntry{
		relPath:         relPath,
		baseName:        fi.Name(),
		contentType:     httpx.MIMEForPath(relPath),
		compressible:    compressible,
		ancestors:       ancestors,
		rawModTime:      fi.ModTime(),
		rawModNano:      modNano,
		rawSize:         rawSize,
		rawSizeStr:      strconv.FormatInt(rawSize, 10),
		lastModifiedHdr: fi.ModTime().UTC().Format(http.TimeFormat),
		rawETag:         httpx.FormatStrongETag(modNano, rawSize, ""),
	}
	if compressible && rawSize >= MinGzipBytes {
		e.liveGzipETag = httpx.FormatWeakETag(modNano, rawSize, "gzip")
	}

	var charged int64
	if compressible {
		for slot, def := range sidecarSlotDefs {
			scRel := relPath + def.ext
			scLfi, err := staticRoot.Lstat(scRel)
			if err != nil || !scLfi.Mode().IsRegular() || !isSidecarFreshForRaw(scLfi.ModTime(), fi.ModTime()) {
				continue
			}
			if !isTimestampSettled(scLfi.ModTime()) {
				c.releaseBytes(charged)
				return nil
			}
			scMod := scLfi.ModTime().UnixNano()
			scSize := scLfi.Size()
			rep := cachedSidecarRep{
				present: true,
				name:    def.name,
				rel:     scRel,
				modNano: scMod,
				size:    scSize,
				sizeStr: strconv.FormatInt(scSize, 10),
				etag:    httpx.FormatStrongETag(scMod, scSize, def.name),
			}
			if scSize <= MaxHotAssetBytes && c.tryReserveBytes(scSize) {
				if b, readOK := readSmallRegularFileInRoot(staticRoot, scRel, scLfi); readOK {
					rep.hotBytes = b
					charged += scSize
				} else {
					c.releaseBytes(scSize)
				}
			}
			e.sidecars[slot] = rep
		}
	}

	if rawSize <= MaxHotAssetBytes && c.tryReserveBytes(rawSize) {
		if rawBytes, readOK := readSmallRegularFileInRoot(staticRoot, relPath, fi); readOK {
			e.rawHotBytes = rawBytes
			charged += rawSize
			if compressible && rawSize >= MinGzipBytes && !e.sidecars[2].present {
				if gzBytes, gzOK := compressHotGzipBytes(rawBytes); gzOK {
					gzLen := int64(len(gzBytes))
					if c.tryReserveBytes(gzLen) {
						e.liveGzipHotBytes = gzBytes
						e.liveGzipSizeStr = strconv.FormatInt(gzLen, 10)
						charged += gzLen
					}
				}
			}
		} else {
			c.releaseBytes(rawSize)
		}
	}

	e.chargedBytes = charged
	e.verifiedEpoch.Store(globalAssetCacheEpoch.Load())
	e.verifiedAtNano.Store(time.Now().UnixNano())
	return e
}

func (c *StaticAssetCache) lookupValid(staticRoot *os.Root, cleanKey string) *cachedStaticEntry {
	if c == nil || staticRoot == nil {
		return nil
	}
	sh := &c.shards[ingress.FNV1a64String(cleanKey)&assetCacheShardMask]
	sh.mu.RLock()
	e := sh.entries[cleanKey]
	sh.mu.RUnlock()
	if e == nil {
		return nil
	}
	if c.revalidateEntry(staticRoot, e) {
		return e
	}
	sh.mu.Lock()
	if cur := sh.entries[cleanKey]; cur == e {
		delete(sh.entries, cleanKey)
		c.releaseBytes(e.chargedBytes)
	}
	sh.mu.Unlock()
	return nil
}

func (c *StaticAssetCache) storeEntry(cleanKey string, e *cachedStaticEntry) {
	if c == nil || e == nil {
		return
	}
	sh := &c.shards[ingress.FNV1a64String(cleanKey)&assetCacheShardMask]
	sh.mu.Lock()
	if prev, exists := sh.entries[cleanKey]; exists {
		c.releaseBytes(prev.chargedBytes)
		delete(sh.entries, cleanKey)
	} else if len(sh.entries) >= maxEntriesPerAssetShard {
		for k, victim := range sh.entries {
			c.releaseBytes(victim.chargedBytes)
			delete(sh.entries, k)
			break
		}
	}
	sh.entries[cleanKey] = e
	sh.mu.Unlock()
}

// TryServeHit serves cp directly from c when a valid, timestamp-verified entry is already cached.
// It returns false on cache miss without performing a duplicate StatWithinRoot walk.
func (c *StaticAssetCache) TryServeHit(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, cp ingress.CanonicalPath, cacheControl string, opts ServeOptions) bool {
	if c == nil || staticRoot == nil {
		return false
	}
	cleanKey := cp.Clean()
	if IsSidecarPath(cleanKey) {
		return false
	}
	e := c.lookupValid(staticRoot, cleanKey)
	if e == nil {
		return false
	}
	if c.serveFromEntry(w, r, staticRoot, cleanKey, e, cacheControl, opts) {
		c.hits.Add(1)
		return true
	}
	return false
}

// PopulateAndServe records a cache miss for an already-stat'd regular file (rel, fi),
// populates c when eligible, and serves the response.
func (c *StaticAssetCache) PopulateAndServe(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, cleanKey, rel string, fi fs.FileInfo, cacheControl string, opts ServeOptions) {
	if c != nil && staticRoot != nil && !IsSidecarPath(cleanKey) {
		c.misses.Add(1)
		if built := c.populateEntry(staticRoot, rel, fi, opts.EnableCompression); built != nil {
			c.storeEntry(cleanKey, built)
			if c.serveFromEntry(w, r, staticRoot, cleanKey, built, cacheControl, opts) {
				return
			}
		}
	}
	ServeStaticFile(w, r, staticRoot, nil, rel, fi, cacheControl, opts)
}

// ServeCachedOrDisk serves cp through c when cached and valid (or populates c on miss),
// returning false only when cp does not resolve to a regular file under staticRoot.
func (c *StaticAssetCache) ServeCachedOrDisk(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, cp ingress.CanonicalPath, cacheControl string, opts ServeOptions) bool {
	if c.TryServeHit(w, r, staticRoot, cp, cacheControl, opts) {
		return true
	}
	rel, fi, ok := StatRegularFileWithinRoot(staticRoot, c.rootKey, cp)
	if !ok {
		return false
	}
	c.PopulateAndServe(w, r, staticRoot, cp.Clean(), rel, fi, cacheControl, opts)
	return true
}

func (c *StaticAssetCache) serveFromEntry(w http.ResponseWriter, r *http.Request, staticRoot *os.Root, cleanKey string, e *cachedStaticEntry, cacheControl string, opts ServeOptions) bool {
	var winningSC *cachedSidecarRep
	var scLfi fs.FileInfo
	useLiveGzip := false
	etag := e.rawETag

	compressible := opts.EnableCompression && e.compressible
	if compressible {
		neg := httpx.NegotiateEncodings(r)
		gzipAccepted := false
		for i := 0; i < neg.Len; i++ {
			cand := neg.Items[i]
			if cand.Name == "gzip" {
				gzipAccepted = true
			}
			if winningSC == nil {
				if slot := sidecarSlotForName(cand.Name); slot >= 0 && e.sidecars[slot].present {
					winningSC = &e.sidecars[slot]
				}
			}
		}
		if winningSC != nil {
			etag = winningSC.etag
		} else if gzipAccepted && e.rawSize >= MinGzipBytes {
			useLiveGzip = true
			etag = e.liveGzipETag
			if etag == "" {
				etag = httpx.FormatWeakETag(e.rawModNano, e.rawSize, "gzip")
			}
		}
	}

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
	h.Set("Content-Type", e.contentType)
	if compressible {
		httpx.AddVaryToken(h, "Accept-Encoding")
	}

	if httpx.EvaluatePreconditions(w, r, etag, e.rawModTime, "304-") {
		return true
	}

	writeIdle := opts.StreamWriteIdleTimeout
	if writeIdle <= 0 {
		writeIdle = httpx.DefaultWriteIdleTimeout
	}

	if winningSC != nil {
		if winningSC.hotBytes != nil {
			h.Set("ETag", winningSC.etag)
			h.Set("Content-Encoding", winningSC.name)
			h.Set("Content-Length", winningSC.sizeStr)
			httpx.SetNote(w, winningSC.name+"-sidecar")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
				_, _ = outW.Write(winningSC.hotBytes)
			}
			return true
		}
		if scLfi == nil {
			var err error
			scLfi, err = staticRoot.Lstat(winningSC.rel)
			if err != nil || !scLfi.Mode().IsRegular() || scLfi.ModTime().UnixNano() != winningSC.modNano || scLfi.Size() != winningSC.size {
				return false
			}
		}
		if scFile, scOpened, ok := OpenSameInodeInRoot(staticRoot, winningSC.rel, scLfi); ok && scOpened.Mode().IsRegular() {
			outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
			h.Set("ETag", winningSC.etag)
			h.Set("Content-Encoding", winningSC.name)
			h.Set("Content-Length", winningSC.sizeStr)
			httpx.SetNote(w, winningSC.name+"-sidecar")
			outW.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.CopyN(outW, scFile, scOpened.Size())
			}
			_ = scFile.Close()
			return true
		} else if ok {
			_ = scFile.Close()
		}
		return false
	}

	rng := r.Header.Get("Range")
	if rng != "" {
		if len(rng) > maxRangeHeaderLen || strings.Count(rng, ",") > maxRangeSpecCount {
			httpx.SetNote(w, "416-range-cap")
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", e.rawSize))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return true
		}
	}

	if useLiveGzip {
		if e.liveGzipHotBytes != nil {
			h.Set("ETag", etag)
			h.Set("Content-Encoding", "gzip")
			h.Set("Last-Modified", e.lastModifiedHdr)
			h.Set("Content-Length", e.liveGzipSizeStr)
			httpx.SetNote(w, "gzip-live")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
				_, _ = outW.Write(e.liveGzipHotBytes)
			}
			return true
		}
		lfi, err := staticRoot.Lstat(e.relPath)
		if err != nil {
			return false
		}
		rawFile, openedInfo, ok := OpenSameInodeInRoot(staticRoot, e.relPath, lfi)
		if !ok || !openedInfo.Mode().IsRegular() {
			if ok {
				_ = rawFile.Close()
			}
			return false
		}
		defer func() { _ = rawFile.Close() }()
		outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
		h.Set("ETag", etag)
		h.Set("Content-Encoding", "gzip")
		h.Set("Last-Modified", e.lastModifiedHdr)
		httpx.SetNote(w, "gzip-live")
		outW.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_ = StreamLiveGzip(outW, rawFile)
		}
		return true
	}

	if e.rawHotBytes != nil {
		h.Set("ETag", e.rawETag)
		if rng == "" {
			h.Set("Last-Modified", e.lastModifiedHdr)
			h.Set("Accept-Ranges", "bytes")
			h.Set("Content-Length", e.rawSizeStr)
			httpx.SetNote(w, "raw")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
				_, _ = outW.Write(e.rawHotBytes)
			}
			return true
		}
		httpx.SetNote(w, "range")
		outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
		http.ServeContent(outW, r, e.baseName, e.rawModTime, bytes.NewReader(e.rawHotBytes))
		return true
	}

	lfi, err := staticRoot.Lstat(e.relPath)
	if err != nil {
		return false
	}
	rawFile, openedInfo, ok := OpenSameInodeInRoot(staticRoot, e.relPath, lfi)
	if !ok || !openedInfo.Mode().IsRegular() {
		if ok {
			_ = rawFile.Close()
		}
		return false
	}
	defer func() { _ = rawFile.Close() }()
	h.Set("ETag", e.rawETag)
	if rng != "" {
		httpx.SetNote(w, "range")
	} else {
		httpx.SetNote(w, "raw")
	}
	outW := httpx.NewSlidingWriteDeadlineWriter(w, writeIdle)
	http.ServeContent(outW, r, openedInfo.Name(), openedInfo.ModTime(), rawFile)
	return true
}
