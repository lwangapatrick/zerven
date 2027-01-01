package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type encodingCandidate struct {
	name string // "br", "zstd", or "gzip"
	ext  string // ".br", ".zst", or ".gz"
	q    float64
	prio int
}

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

// isSidecarPath returns true if relClean targets an internal pre-compressed `.gz`, `.br`, or `.zst` sidecar.
func isSidecarPath(relClean string) bool {
	lower := strings.ToLower(relClean)
	for _, suf := range []string{".gz", ".br", ".zst"} {
		if strings.HasSuffix(lower, suf) {
			base := relClean[:len(relClean)-len(suf)]
			if isCompressibleExt(base) {
				return true
			}
		}
	}
	return false
}

// acceptedEncodings parses Accept-Encoding (RFC 9110) and returns client-accepted
// encodings ordered by descending quality `q`, breaking ties by smallest wire size (`br > zstd > gzip`).
func acceptedEncodings(r *http.Request) []encodingCandidate {
	if r.Header.Get("Range") != "" {
		return nil
	}
	ae := r.Header.Get("Accept-Encoding")
	if ae == "" {
		return nil
	}

	weights := map[string]float64{}
	wildcardQ := -1.0

	for _, part := range strings.Split(ae, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tokens := strings.Split(part, ";")
		enc := strings.ToLower(strings.TrimSpace(tokens[0]))
		q := 1.0
		for _, param := range tokens[1:] {
			kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil {
					q = parsed
				}
			}
		}
		if enc == "*" {
			wildcardQ = q
			continue
		}
		weights[enc] = q
	}

	specs := []encodingCandidate{
		{name: "br", ext: ".br", prio: 3},
		{name: "zstd", ext: ".zst", prio: 2},
		{name: "gzip", ext: ".gz", prio: 1},
	}

	var out []encodingCandidate
	for _, sp := range specs {
		q, explicit := weights[sp.name]
		if !explicit && wildcardQ > 0 {
			q = wildcardQ
		}
		if q > 0 {
			sp.q = q
			out = append(out, sp)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].q != out[j].q {
			return out[i].q > out[j].q
		}
		return out[i].prio > out[j].prio
	})
	return out
}

func streamLiveGzip(w io.Writer, src io.Reader) error {
	gw := gzipPool.Get().(*gzip.Writer)
	gw.Reset(w)
	_, copyErr := io.Copy(gw, src)
	closeErr := gw.Close()
	gw.Reset(io.Discard)
	gzipPool.Put(gw)
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

type PrecompressStats struct {
	FilesProcessed int
	GzipCreated    int
	BrotliCreated  int
	ZstdCreated    int
	RawBytes       int64
	GzipBytes      int64
}

// batchNodeZlibHelper compresses an entire list of file paths (passed as a JSON array
// on stdin to avoid OS ARG_MAX limits and per-file process spawn overhead) in ONE
// parallel Node 22.15+/24+ `node:zlib` pass using libuv's C++ threadpool.
const batchNodeZlibHelper = `
const fs = require("node:fs/promises");
const os = require("node:os");
const { promisify } = require("node:util");
const zlib = require("node:zlib");

const brotliAsync = promisify(zlib.brotliCompress);
const zstdAsync = typeof zlib.zstdCompress === "function" ? promisify(zlib.zstdCompress) : null;

async function writeAtomic(dst, rawLen, st, buf) {
  if (!buf || buf.length >= rawLen) return false;
  const tmp = dst + ".tmp";
  await fs.writeFile(tmp, buf, { mode: 0o644 });
  await fs.chmod(tmp, 0o644);
  await fs.utimes(tmp, st.atime, st.mtime);
  await fs.rename(tmp, dst);
  return true;
}

(async () => {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  const files = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const workers = Math.max(2, Math.min(8, os.availableParallelism ? os.availableParallelism() : 4));
  let idx = 0, brCount = 0, zstCount = 0;

  async function runWorker() {
    while (idx < files.length) {
      const file = files[idx++];
      const [raw, st] = await Promise.all([fs.readFile(file), fs.stat(file)]);
      const br = await brotliAsync(raw, {
        params: {
          [zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_TEXT,
          [zlib.constants.BROTLI_PARAM_QUALITY]: zlib.constants.BROTLI_MAX_QUALITY,
          [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length,
        },
      });
      if (await writeAtomic(file + ".br", raw.length, st, br)) brCount++;
      if (zstdAsync) {
        const opts = zlib.constants && typeof zlib.constants.ZSTD_c_compressionLevel === "number"
          ? { params: { [zlib.constants.ZSTD_c_compressionLevel]: 19 } } : undefined;
        const zst = opts ? await zstdAsync(raw, opts) : await zstdAsync(raw);
        if (await writeAtomic(file + ".zst", raw.length, st, zst)) zstCount++;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(workers, files.length || 1) }, runWorker));
  process.stdout.write(JSON.stringify({ br: brCount, zst: zstCount }));
})().catch((e) => { console.error(e); process.exit(1); });
`

// PrecompressTree walks `rootDir` at build time, writes level-9 `.gz` sidecars
// in pure Go stdlib, and executes a single batched parallel `node:zlib` pass
// (when `node` is on PATH) to emit `.br` (quality 11) and `.zst` (level 19) sidecars.
func PrecompressTree(rootDir string) (PrecompressStats, error) {
	var stats PrecompressStats
	rootAbs, err := filepath.Abs(rootDir)
	if err != nil {
		return stats, err
	}

	var eligiblePaths []string

	err = filepath.WalkDir(rootAbs, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != rootAbs && strings.HasPrefix(d.Name(), ".") && (filepath.Dir(p) != rootAbs || d.Name() != ".well-known") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		if isSidecarPath(p) || !isCompressibleExt(p) {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() < minGzipBytes {
			return err
		}
		rawBytes, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		stats.FilesProcessed++
		stats.RawBytes += int64(len(rawBytes))
		eligiblePaths = append(eligiblePaths, p)

		// 1. Pure Go stdlib level-9 `.gz` sidecar (explicit 0644 on created sidecar only)
		tmpGz := p + ".gz.tmp"
		outFile, err := os.OpenFile(tmpGz, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_ = outFile.Chmod(0o644)
		gw, err := gzip.NewWriterLevel(outFile, gzip.BestCompression)
		if err != nil {
			_ = outFile.Close()
			_ = os.Remove(tmpGz)
			return err
		}
		_, wErr := gw.Write(rawBytes)
		cGzErr := gw.Close()
		cOutErr := outFile.Close()
		if wErr != nil || cGzErr != nil || cOutErr != nil {
			_ = os.Remove(tmpGz)
			return fmt.Errorf("gzip sidecar write error on %s", p)
		}
		if gzStat, statErr := os.Stat(tmpGz); statErr == nil && gzStat.Size() < fi.Size() {
			finalGz := p + ".gz"
			if err := os.Rename(tmpGz, finalGz); err != nil {
				_ = os.Remove(tmpGz)
				return err
			}
			_ = os.Chtimes(finalGz, fi.ModTime(), fi.ModTime())
			stats.GzipCreated++
			stats.GzipBytes += gzStat.Size()
		} else {
			_ = os.Remove(tmpGz)
			stats.GzipBytes += fi.Size()
		}
		return nil
	})
	if err != nil || len(eligiblePaths) == 0 {
		return stats, err
	}

	// 2. Single-spawn batched parallel `node:zlib` `.br` + `.zst` generation if `node` is present
	if nodeBin, lookErr := exec.LookPath("node"); lookErr == nil && nodeBin != "" {
		if payload, jErr := json.Marshal(eligiblePaths); jErr == nil {
			cmd := exec.Command(nodeBin, "-e", batchNodeZlibHelper)
			cmd.Stdin = bytes.NewReader(payload)
			if out, runErr := cmd.Output(); runErr == nil {
				var counts struct {
					Br  int `json:"br"`
					Zst int `json:"zst"`
				}
				if json.Unmarshal(out, &counts) == nil {
					stats.BrotliCreated = counts.Br
					stats.ZstdCreated = counts.Zst
				}
			}
		}
	}
	return stats, nil
}
