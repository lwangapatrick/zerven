package static

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxDirNameCacheEntries = 1024
	dirNameCacheSettle     = 3 * time.Second
	exactNameProbeLimit    = 64
)

type dirNameSet struct {
	modNano int64
	names   map[string]struct{}
}

var (
	exactNameRoots sync.Map // rootKey -> bool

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

// RootNeedsExactNamesInRoot reports whether files under staticRoot must be checked against exact on-disk spelling.
func RootNeedsExactNamesInRoot(staticRoot *os.Root, rootKey string) bool {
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

// HasExactOnDiskNamesInRoot reports whether every component of rel appears under its exact spelling in staticRoot.
func HasExactOnDiskNamesInRoot(staticRoot *os.Root, rootKey, rel string) bool {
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

// ProbeCaseInsensitiveDir opens dir via os.OpenRoot and reports whether it folds case.
func ProbeCaseInsensitiveDir(dir string) (insensitive, conclusive bool) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return false, false
	}
	defer func() { _ = r.Close() }()
	return probeCaseInsensitiveRoot(r)
}

// HasExactOnDiskNames opens rootAbs via os.OpenRoot and checks exact component spelling.
func HasExactOnDiskNames(rootAbs, rel string) bool {
	r, err := os.OpenRoot(rootAbs)
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	return HasExactOnDiskNamesInRoot(r, rootAbs, filepath.ToSlash(rel))
}
