package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Route decisions (Basic Auth scopes, proxy and immutable prefixes) compare the
// request path byte for byte. A filesystem that resolves several spellings to one
// file would let `/ADMIN/secret.txt` skip the `/admin/` scope and still open
// `admin/secret.txt`. On such filesystems a file is served only when every
// component of the request path is spelled exactly as its directory lists it.

const (
	maxDirNameCacheEntries = 1024
	// A directory changed this recently is not cached: on filesystems with coarse
	// mtimes (1-2 s) a second change could land on the same timestamp.
	dirNameCacheSettle  = 3 * time.Second
	exactNameProbeLimit = 64
)

type dirNameSet struct {
	modNano int64
	names   map[string]struct{}
}

var (
	exactNameRoots sync.Map // rootReal -> bool, stored only once the probe is conclusive

	dirNameMu    sync.Mutex
	dirNameCache = make(map[string]dirNameSet)
)

func swapASCIICase(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 'a' + 'A'
		case c >= 'A' && c <= 'Z':
			b[i] = c - 'A' + 'a'
		}
	}
	return string(b)
}

// probeCaseInsensitiveDir reports whether `dir` resolves a case-swapped entry name
// to the same file. conclusive is false when no entry with a letter could be tested.
func probeCaseInsensitiveDir(dir string) (insensitive, conclusive bool) {
	f, err := os.Open(dir)
	if err != nil {
		return false, false
	}
	names, _ := f.Readdirnames(exactNameProbeLimit)
	_ = f.Close()
	for _, name := range names {
		swapped := swapASCIICase(name)
		if swapped == name {
			continue
		}
		orig, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		other, err := os.Lstat(filepath.Join(dir, swapped))
		if err != nil {
			return false, true
		}
		return os.SameFile(orig, other), true
	}
	return false, false
}

// rootNeedsExactNames reports whether files under rootReal must be checked against
// their on-disk spelling. macOS and Windows always are (their default filesystems
// fold case, and NTFS also has short names and trailing-dot aliases); elsewhere the
// root directory is probed, which also covers vfat, CIFS and casefold mounts.
func rootNeedsExactNames(rootReal string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return true
	}
	if v, ok := exactNameRoots.Load(rootReal); ok {
		return v.(bool)
	}
	insensitive, conclusive := probeCaseInsensitiveDir(rootReal)
	if conclusive {
		exactNameRoots.Store(rootReal, insensitive)
	}
	return insensitive
}

func listDirNames(dir string) (map[string]struct{}, bool) {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return nil, false
	}
	modNano := fi.ModTime().UnixNano()

	dirNameMu.Lock()
	cached, hit := dirNameCache[dir]
	dirNameMu.Unlock()
	if hit && cached.modNano == modNano {
		return cached.names, true
	}

	f, err := os.Open(dir)
	if err != nil {
		return nil, false
	}
	list, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return nil, false
	}
	names := make(map[string]struct{}, len(list))
	for _, n := range list {
		names[n] = struct{}{}
	}

	if time.Since(fi.ModTime()) > dirNameCacheSettle {
		dirNameMu.Lock()
		if len(dirNameCache) >= maxDirNameCacheEntries {
			clear(dirNameCache)
		}
		dirNameCache[dir] = dirNameSet{modNano: modNano, names: names}
		dirNameMu.Unlock()
	}
	return names, true
}

// hasExactOnDiskNames reports whether every component of rel (a cleaned,
// OS-separated path relative to rootAbs) appears under exactly that name in its
// parent directory. It fails closed when a directory cannot be listed.
func hasExactOnDiskNames(rootAbs, rel string) bool {
	dir := rootAbs
	for _, comp := range strings.Split(rel, string(filepath.Separator)) {
		if comp == "" {
			continue
		}
		names, ok := listDirNames(dir)
		if !ok {
			return false
		}
		if _, exact := names[comp]; !exact {
			return false
		}
		dir = filepath.Join(dir, comp)
	}
	return true
}
