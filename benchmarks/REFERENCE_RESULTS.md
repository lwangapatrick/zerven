# Single-Machine Reproducible Benchmark Reference Run (`zerven` vs `nginx:alpine` vs `caddy:alpine`)

This document records **one reproducible single-machine reference run** captured via [`./benchmarks/shootout.sh --compare-docker`](./shootout.sh) on macOS / Docker Desktop (`Apple M3 Pro`), not a multi-host Linux production benchmark. Run `./benchmarks/shootout.sh --compare-docker` on your own target Linux VM or host to measure variance, CPU, and workload behaviour on your hardware.

---

## 1. Environment & Methodology

| Field | Value |
| :--- | :--- |
| **Date (UTC)** | `2027-01-02T12:38:28Z` |
| **Host OS / Kernel** | `Darwin 27.2.0` (macOS arm64) |
| **Hardware / CPU** | `Apple M3 Pro` (12 cores) |
| **Container Runtime** | `Docker Engine 29.10.2` (single-host `127.0.0.1` port-forwarded loopback) |
| **Go Toolchain** | `go1.27.5 darwin/arm64` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`) |
| **Servers Tested** | `zerven v2.2.0` (`FROM scratch`, commit `12920ea`) · `nginx:alpine` (`nginx/1.31.11`) · `caddy:alpine` (`v2.11.9`) |
| **Identical SPA Fixture** | `index.html` (`210 B`), `assets/bundle.js` (`66,561 B` raw / `324 B` pre-compressed `.gz` & `.br`), `assets/large.bin` (`524,289 B` / `512 KB`) |
| **Configuration Parity** | Access logs disabled on all 3 servers (`-quiet`, `access_log off;`, Caddy default); SPA `index.html` fallback enabled on all 3; pre-compressed `.gz` sidecar serving enabled on all 3 (`zerven -precompress`, `gzip_static on; gzip_http_version 1.0;`, Caddy `precompressed br gzip`) |
| **Load Protocol** | `2,000`-request warm-up pass (`-c 32 -k`, **discarded**) before each `20,000`-request timed pass (`ab -n 20000 -c 64 -k`) |

---

## 2. Side-by-Side Container Results (Same Hardware, Same SPA Assets)

| Metric | `zerven v2.2.0` (`FROM scratch`) | `nginx:alpine` (`1.31.11`) | `caddy:alpine` (`v2.11.9`) |
| :--- | :--- | :--- | :--- |
| **Container Image Size (with SPA assets)** | **`9.17 MB`** (`9,617,852 B`) | `65.82 MB` (`7.2×` larger) | `60.23 MB` (`6.6×` larger) |
| **OS Packages / Shell in Image** | **`0` (no shell, no libc, no apk)** | Alpine userland + `/bin/sh` + `envsubst` | Alpine userland + `/bin/sh` |
| **Third-Party Go / C Dependencies** | **`0` (`go.mod` has `0` `require` lines)** | C modules (`pcre2`, `zlib`, `openssl`, `musl`) | Go module dependency tree |
| **Container Cold-Start to First `200 OK`** | **`143 ms`** (native binary `57 ms`) | `168 ms` | `178 ms` |
| **Idle Container Memory (`docker stats`)** | **`7.02 MiB`** | `13.15 MiB` | `17.27 MiB` |
| **Post-Load Container Memory** | `20.28 MiB` | **`13.64 MiB`** | `41.25 MiB` |
| **1. Small HTML (`/index.html`, 210 B)** | `36,238 req/s` (`p50=2ms`, `p95=3ms`, `p99=4ms`) | **`47,648 req/s`** (`p50=1ms`, `p95=2ms`, `p99=3ms`) | `33,845 req/s` (`p50=2ms`, `p95=4ms`, `p99=6ms`) |
| **2. Pre-Compressed JS (`.gz` sidecar, 324 B)** | `35,338 req/s` (`p50=2ms`, `p95=3ms`, `p99=5ms`) | **`44,708 req/s`** (`p50=1ms`, `p95=3ms`, `p99=5ms`) | `34,342 req/s` (`p50=2ms`, `p95=4ms`, `p99=5ms`) |
| **3. Large Asset (`512 KB` raw)** | `447 req/s`* (`p50=142ms`, `p95=188ms`, `p99=240ms`) | **`513 req/s`**\* (`p50=127ms`, `p95=150ms`, `p99=163ms`) | `479 req/s`* (`p50=135ms`, `p95=163ms`, `p99=178ms`) |

### Native Host Binary Throughput (`zerven v2.2.0` on Apple M3 Pro, Without Docker Desktop Userland Port Bridge)
Running the native `darwin/arm64` static binary directly on loopback (`127.0.0.1`, avoiding macOS Docker Desktop's userland port-forwarding proxy ceiling):
- **Small HTML (`/index.html`, 210 B):** **`69,455 req/s`** (`p50=1ms`, `p95=2ms`, `p99=2ms`)
- **Pre-Compressed JS (`.gz` sidecar, 324 B):** **`68,887 req/s`** (`p50=1ms`, `p95=2ms`, `p99=2ms`)
- **Large Asset (`512 KB` raw):** **`4,883 req/s`** (`p50=13ms`, `p95=18ms`, `p99=36ms`, `~2.5 GB/s`)

### Key Takeaways & Caveats
1. **Multi-worker C `nginx` wins raw synthetic container small-file `req/s` and post-load RSS** (`~44.7k–47.6k req/s` and `13.6 MiB` post-load RSS vs `zerven`'s `~35.3k–36.2k req/s` and `20.3 MiB` Go GC heap), while `zerven v2.2.0` edges out `caddy:alpine` on **both** Small HTML (`36.2k` vs `33.8k req/s`) and `.gz` sidecars (`35.3k` vs `34.3k req/s`) with half the post-load memory (`20.3 MiB` vs `41.3 MiB`).
2. **`zerven` wins image footprint, cold-start, supply-chain surface, and idle memory**: **`9.17 MB` (`7.2×` smaller than `nginx:alpine`, `6.6×` smaller than `caddy:alpine`)**, **`143 ms` cold-start (`57 ms` native)**, **`7.02 MiB` idle RAM**, and **`0` OS packages / `0` external Go modules**, while enforcing `os.OpenRoot` symlink/inode confinement, `StaticAssetCache` metadata + hot-bytes caching, 64-shard rate & active stream concurrency caps, SPA chunk `404` safety, multi-page in-memory `window.__ENV__` without `envsubst`, and built-in `-probe` healthcheck inside `FROM scratch`.
3. **\*Docker Desktop macOS Bandwidth Ceiling on Workload 3 (`512 KB`)**: All three containers plateau around `~445–515 req/s` (`~235–270 MB/s`) on Docker Desktop for Mac due to its userland port-forwarding bridge, whereas native host `zerven v2.2.0` serves the same `512 KB` asset at `4,883 req/s` (`~2.5 GB/s`).

---

## 3. Go Stdlib Microbenchmarks (`go test -bench=. -benchmem ./...`)

```text
goos: darwin
goarch: arm64
pkg: github.com/lwangapatrick/zerven/v2/internal/ingress
cpu: Apple M3 Pro
BenchmarkRateLimiterParallelIPv6-12    	 4774274	       236.1 ns/op	     136 B/op	       5 allocs/op

pkg: github.com/lwangapatrick/zerven/v2/internal/server
BenchmarkHealthz-12                       	 2339287	       490.2 ns/op	    1104 B/op	      10 allocs/op
BenchmarkETag304NotModified-12            	  694675	      1707 ns/op	    2176 B/op	      22 allocs/op
BenchmarkPrecompressedBrotliSidecar-12    	  462969	      2520 ns/op	 714.30 MB/s	    4861 B/op	      32 allocs/op
BenchmarkInMemoryRuntimeEnvHTML-12        	  363098	      3332 ns/op	    3480 B/op	      37 allocs/op
BenchmarkRateLimiterParallel-12           	 5640817	       208.7 ns/op	      64 B/op	       3 allocs/op
```

---

## 4. Reproduce Locally

```bash
# Host binary + Go microbenchmarks (~15s)
./benchmarks/shootout.sh

# Full 3-container comparison (zerven FROM scratch vs nginx:alpine vs caddy:alpine)
./benchmarks/shootout.sh --compare-docker
```
