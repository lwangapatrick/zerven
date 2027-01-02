package static

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

// MinGzipBytes is the minimum payload size (1 KiB) for sidecar generation and live gzip compression.
const MinGzipBytes = 1024

// EncodingCandidate represents a negotiated Content-Encoding option.
type EncodingCandidate struct {
	Name string
	Ext  string
	Q    float64
	Prio int
}

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

// IsSidecarPath reports whether relClean targets an internal pre-compressed `.gz`, `.br`, or `.zst` sidecar.
func IsSidecarPath(relClean string) bool {
	lower := strings.ToLower(relClean)
	for _, suf := range []string{".gz", ".br", ".zst"} {
		if strings.HasSuffix(lower, suf) {
			base := relClean[:len(relClean)-len(suf)]
			if httpx.IsCompressibleExt(base) {
				return true
			}
		}
	}
	return false
}

// AcceptedEncodings parses Accept-Encoding (RFC 9110) and returns client-accepted
// encodings ordered by descending quality `q`, breaking ties by smallest wire size (`br > zstd > gzip`).
func AcceptedEncodings(r *http.Request) []EncodingCandidate {
	neg := httpx.NegotiateEncodings(r)
	if neg.Len == 0 {
		return nil
	}
	out := make([]EncodingCandidate, neg.Len)
	for i := 0; i < neg.Len; i++ {
		it := neg.Items[i]
		out[i] = EncodingCandidate{Name: it.Name, Ext: it.Ext, Q: it.Q, Prio: it.Prio}
	}
	return out
}

// StreamLiveGzip streams src compressed with a pooled gzip.Writer onto w.
func StreamLiveGzip(w io.Writer, src io.Reader) error {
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

// PrecompressStats reports counts and byte savings from `PrecompressTree`.
type PrecompressStats struct {
	FilesProcessed int
	GzipCreated    int
	BrotliCreated  int
	ZstdCreated    int
	RawBytes       int64
	GzipBytes      int64
}

const batchNodeZlibHelper = `
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const { promisify } = require("node:util");
const zlib = require("node:zlib");

const brotliAsync = promisify(zlib.brotliCompress);
const zstdAsync = typeof zlib.zstdCompress === "function" ? promisify(zlib.zstdCompress) : null;

async function writeAtomic(dst, rawLen, st, buf) {
  if (!buf || buf.length >= rawLen) return false;
  try {
    const existing = await fs.lstat(dst);
    if (existing.isSymbolicLink()) return false;
  } catch (_) {}
  const tmp = dst + ".tmp." + crypto.randomBytes(8).toString("hex");
  await fs.writeFile(tmp, buf, { mode: 0o644, flag: "wx" });
  try {
    await fs.chmod(tmp, 0o644);
    await fs.utimes(tmp, st.atime, st.mtime);
    await fs.rename(tmp, dst);
  } catch (err) {
    await fs.unlink(tmp).catch(() => {});
    throw err;
  }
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
	defer BumpStaticAssetCacheEpoch()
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
		if IsSidecarPath(p) || !httpx.IsCompressibleExt(p) {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() < MinGzipBytes {
			return err
		}
		rawBytes, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		stats.FilesProcessed++
		stats.RawBytes += int64(len(rawBytes))
		eligiblePaths = append(eligiblePaths, p)

		finalGz := p + ".gz"
		if existingFi, lErr := os.Lstat(finalGz); lErr == nil && existingFi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s during precompress", finalGz)
		}
		var randBuf [8]byte
		_, _ = rand.Read(randBuf[:])
		tmpGz := p + ".gz.tmp." + hex.EncodeToString(randBuf[:])
		outFile, err := os.OpenFile(tmpGz, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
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
		if gzStat, statErr := os.Lstat(tmpGz); statErr == nil && gzStat.Mode().IsRegular() && gzStat.Size() < fi.Size() {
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
