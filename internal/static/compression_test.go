package static

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPrecompressPreservesExistingModesAndSkipsDotDirectories(t *testing.T) {
	root := t.TempDir()
	payload := strings.Repeat("export const feature = 'precompress-safe';\n", 80)

	mkDir := func(rel string, perm os.FileMode) string {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mkFile := func(rel string, perm os.FileMode) string {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.WriteFile(p, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}

	subDir := mkDir("assets", 0o750)
	appJS := mkFile("assets/app.js", 0o640)
	gitDir := mkDir(".git", 0o700)
	gitFile := mkFile(".git/config.json", 0o600)
	hiddenDir := mkDir("assets/.hidden", 0o700)
	hiddenFile := mkFile("assets/.hidden/secret.js", 0o600)
	dotEnv := mkFile(".env.json", 0o600)
	wellKnownDir := mkDir(".well-known", 0o750)
	wellKnownFile := mkFile(".well-known/openid.json", 0o640)

	stats, err := PrecompressTree(root)
	if err != nil {
		t.Fatalf("PrecompressTree: %v", err)
	}
	if stats.FilesProcessed != 2 || stats.GzipCreated != 2 {
		t.Fatalf("expected 2 compressed files (assets/app.js and .well-known/openid.json), got %+v", stats)
	}

	for _, blockedSidecar := range []string{
		gitFile + ".gz",
		gitFile + ".br",
		hiddenFile + ".gz",
		hiddenFile + ".br",
		dotEnv + ".gz",
		dotEnv + ".br",
	} {
		if _, statErr := os.Stat(blockedSidecar); !os.IsNotExist(statErr) {
			t.Fatalf("expected no sidecar for dotfile/dotdir %s, got err=%v", blockedSidecar, statErr)
		}
	}

	for _, expectedSidecar := range []string{
		appJS + ".gz",
		wellKnownFile + ".gz",
	} {
		fi, statErr := os.Stat(expectedSidecar)
		if statErr != nil {
			t.Fatalf("expected sidecar %s: %v", expectedSidecar, statErr)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
			t.Fatalf("sidecar %s perm = %04o, want 0644", expectedSidecar, fi.Mode().Perm())
		}
	}

	if runtime.GOOS != "windows" {
		wantPerms := []struct {
			path string
			perm os.FileMode
		}{
			{subDir, 0o750},
			{appJS, 0o640},
			{gitDir, 0o700},
			{gitFile, 0o600},
			{hiddenDir, 0o700},
			{hiddenFile, 0o600},
			{dotEnv, 0o600},
			{wellKnownDir, 0o750},
			{wellKnownFile, 0o640},
		}
		for _, tc := range wantPerms {
			fi, statErr := os.Stat(tc.path)
			if statErr != nil {
				t.Fatalf("stat %s: %v", tc.path, statErr)
			}
			if fi.Mode().Perm() != tc.perm {
				t.Fatalf("PrecompressTree altered permissions of %s: got %04o, want %04o", tc.path, fi.Mode().Perm(), tc.perm)
			}
		}
	}
}
