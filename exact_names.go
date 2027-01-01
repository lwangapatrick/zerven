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
	exactNameRoots sync.Map // rootKey -> bool, stored only once the probe is conclusive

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

// probeCaseInsensitiveRoot reports whether `staticRoot` resolves a case-swapped
// entry name to the same file. conclusive is false when no entry with a letter could be tested.
func probeCaseInsensitiveRoot(staticRoot *os.Root) (insensitive, conclusive bool) {
	if staticRoot == nil {
		return false, false
	}
	f, err := staticRoot.Open(".")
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
		orig, err := staticRoot.Lstat(name)
		if err != nil {
			continue
		}
		other, err := staticRoot.Lstat(swapped)
		if err != nil {
			return false, true
		}
		return os.SameFile(orig, other), true
	}
	return false, false
}

// rootNeedsExactNamesInRoot reports whether files under staticRoot must be checked
// against their on-disk spelling. macOS and Windows always are (their default
// filesystems fold case, and NTFS also has short names and trailing-dot aliases);
// elsewhere the root directory is probed, covering vfat, CIFS and casefold mounts.
func rootNeedsExactNamesInRoot(staticRoot *os.Root, rootKey string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return true
	}
	if v, ok := exactNameRoots.Load(rootKey); ok {
		return v.(bool)
	}
	insensitive, conclusive := probeCaseInsensitiveRoot(staticRoot)
	if conclusive {
		exactNameRoots.Store(rootKey, insensitive)
	}
	return insensitive
}

func listDirNamesInRoot(staticRoot *os.Root, rootKey, dirRel string) (map[string]struct{}, bool) {
	if staticRoot == nil {
		return nil, false
	}
	cacheKey := rootKey + "\x00" + dirRel
	fi, err := staticRoot.Stat(dirRel)
	if err != nil || !fi.IsDir() {
		return nil, false
	}
	modNano := fi.ModTime().UnixNano()

	dirNameMu.Lock()
	cached, hit := dirNameCache[cacheKey]
	dirNameMu.Unlock()
	if hit && cached.modNano == modNano {
		return cached.names, true
	}

	f, err := staticRoot.Open(dirRel)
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
		dirNameCache[cacheKey] = dirNameSet{modNano: modNano, names: names}
		dirNameMu.Unlock()
	}
	return names, true
}

// hasExactOnDiskNamesInRoot reports whether every component of rel (a `/`-separated
// path relative to staticRoot, or ".") appears under exactly that name in its
// parent directory. It fails closed when a directory cannot be listed.
func hasExactOnDiskNamesInRoot(staticRoot *os.Root, rootKey, rel string) bool {
	if rel == "" || rel == "." {
		return true
	}
	dirRel := "."
	for _, comp := range strings.Split(rel, "/") {
		if comp == "" || comp == "." {
			continue
		}
		names, ok := listDirNamesInRoot(staticRoot, rootKey, dirRel)
		if !ok {
			return false
		}
		if _, exact := names[comp]; !exact {
			return false
		}
		if dirRel == "." {
			dirRel = comp
		} else {
			dirRel = dirRel + "/" + comp
		}
	}
	return true
}

// probeCaseInsensitiveDir opens `dir` via `os.OpenRoot` and delegates to `probeCaseInsensitiveRoot`.
func probeCaseInsensitiveDir(dir string) (insensitive, conclusive bool) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return false, false
	}
	defer func() { _ = r.Close() }()
	return probeCaseInsensitiveRoot(r)
}

// hasExactOnDiskNames opens `rootAbs` via `os.OpenRoot` and delegates to `hasExactOnDiskNamesInRoot`.
func hasExactOnDiskNames(rootAbs, rel string) bool {
	r, err := os.OpenRoot(rootAbs)
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	return hasExactOnDiskNamesInRoot(r, rootAbs, filepath.ToSlash(rel))
}
