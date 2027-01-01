# Single-Machine Reproducible Benchmark Reference Run (`zerven` vs `nginx:alpine` vs `caddy:alpine`)

This document records **one reproducible single-machine reference run** captured via [`./benchmarks/shootout.sh --compare-docker`](./shootout.sh) on macOS / Docker Desktop (`Apple M3 Pro`), not a multi-host Linux production benchmark. Run `./benchmarks/shootout.sh --compare-docker` on your own target Linux VM or host to measure variance, CPU, and workload behaviour on your hardware.

---

## 1. Environment & Methodology

| Field | Value |
| :--- | :--- |
| **Date (UTC)** | `2026-12-31T18:10:05Z` |
| **Host OS / Kernel** | `Darwin 27.2.0` (macOS arm64) |
| **Hardware / CPU** | `Apple M3 Pro` (12 cores) |
| **Container Runtime** | `Docker Engine 29.3.1` (single-host `127.0.0.1` port-forwarded loopback) |
| **Go Toolchain** | `go1.27.5 darwin/arm64` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`) |
| **Servers Tested** | `zerven v1.7.0` (`FROM scratch`, commit `1cbe696`) · `nginx:alpine` (`nginx/1.31.11`) · `caddy:alpine` (`v2.11.9`) |
| **Identical SPA Fixture** | `index.html` (`210 B`), `assets/bundle.js` (`66,561 B` raw / `324 B` pre-compressed `.gz` & `.br`), `assets/large.bin` (`524,289 B` / `512 KB`) |
| **Configuration Parity** | Access logs disabled on all 3 servers (`-quiet`, `access_log off;`, Caddy default); SPA `index.html` fallback enabled on all 3; pre-compressed `.gz` sidecar serving enabled on all 3 (`zerven -precompress`, `gzip_static on; gzip_http_version 1.0;`, Caddy `precompressed br gzip`) |
| **Load Protocol** | `2,000`-request warm-up pass (`-c 32 -k`, **discarded**) before each `20,000`-request timed pass (`ab -n 20000 -c 64 -k`) |

---

## 2. Side-by-Side Container Results (Same Hardware, Same SPA Assets)

| Metric | `zerven v1.7.0` (`FROM scratch`) | `nginx:alpine` (`1.31.11`) | `caddy:alpine` (`v2.11.9`) |
| :--- | :--- | :--- | :--- |
| **Container Image Size (with SPA assets)** | **`8.55 MB`** (`8,962,492 B`) | `65.82 MB` (`7.7×` larger) | `60.23 MB` (`7.0×` larger) |
| **OS Packages / Shell in Image** | **`0` (no shell, no libc, no apk)** | Alpine userland + `/bin/sh` + `envsubst` | Alpine userland + `/bin/sh` |
| **Third-Party Go / C Dependencies** | **`0` (`go.mod` has `0` `require` lines)** | C modules (`pcre2`, `zlib`, `openssl`, `musl`) | Go module dependency tree |
| **Container Cold-Start to First `200 OK`** | **`187 ms`** (native binary `50 ms`) | `239 ms` | `374 ms` |
| **Idle Container Memory (`docker stats`)** | **`5.29 MiB`** | `10.73 MiB` | `15.15 MiB` |
| **Post-Load Container Memory** | `23.93 MiB` | **`11.21 MiB`** | `37.71 MiB` |
| **1. Small HTML (`/index.html`, 210 B)** | `29,361 req/s` (`p50=2ms`, `p95=5ms`, `p99=7ms`) | **`40,385 req/s`** (`p50=1ms`, `p95=3ms`, `p99=6ms`) | `32,927 req/s` (`p50=2ms`, `p95=3ms`, `p99=5ms`) |
| **2. Pre-Compressed JS (`.gz` sidecar, 324 B)** | `28,603 req/s` (`p50=2ms`, `p95=5ms`, `p99=6ms`) | **`40,336 req/s`** (`p50=1ms`, `p95=3ms`, `p99=4ms`) | `32,884 req/s` (`p50=2ms`, `p95=4ms`, `p99=6ms`) |
| **3. Large Asset (`512 KB` raw)** | **`452 req/s`** (`p50=142ms`, `p95=175ms`, `p99=202ms`) | `445 req/s` (`p50=143ms`, `p95=180ms`, `p99=257ms`) | `419 req/s` (`p50=152ms`, `p95=200ms`, `p99=276ms`) |

### Key Takeaways & Caveats
1. **NGINX wins raw synthetic small-file `req/s` and post-load RSS** (`~40.3k req/s` and `11.2 MiB` post-load RSS vs `zerven`'s `~29.0k req/s` and `23.9 MiB` Go GC heap), while both deliver `p50 = 1–2 ms` and `p99 = 4–7 ms`.
2. **`zerven` wins image footprint, supply-chain surface, cold-start, and idle memory**: **`8.55 MB` (`7.7×` smaller than `nginx:alpine`)**, **`5.29 MiB` idle RAM (`2×` lower than `nginx:alpine`, `2.9×` lower than `caddy:alpine`)**, **`187 ms` container cold-start**, and **`0` OS packages / `0` external Go modules**, while adding SPA-native safeguards (`404` on missing chunks instead of `200 index.html`, in-memory `window.__ENV__` without `envsubst`, and built-in `-probe` healthcheck inside `FROM scratch`).
3. **Docker Desktop macOS Bandwidth Ceiling on Workload 3 (`512 KB`)**: All three containers plateau at `~420–452 req/s` (`~225 MB/s`) on the `512 KB` payload due to Docker Desktop for Mac's userland port-forwarding bridge; running the native host binary (`./benchmarks/shootout.sh` without Docker virtualization) serves the same `512 KB` asset at **`10,685 req/s` (`p50=5ms`, `p99=12ms`, `~5.2 GB/s`)**.

---

## 3. Go Stdlib Microbenchmarks (`go test -bench=. -benchmem`)

```text
goos: darwin
goarch: arm64
pkg: github.com/lwangapatrick/zerven
cpu: Apple M3 Pro
BenchmarkHealthz-12                       	 1966534	       605.8 ns/op	    1208 B/op	      17 allocs/op
BenchmarkETag304NotModified-12            	   82629	     14779 ns/op	    6147 B/op	      71 allocs/op
BenchmarkPrecompressedBrotliSidecar-12    	    8832	    135331 ns/op	  13.30 MB/s	   43672 B/op	     101 allocs/op
BenchmarkInMemoryRuntimeEnvHTML-12        	  350066	      3392 ns/op	    3299 B/op	      36 allocs/op
BenchmarkRateLimiterParallel-12           	 6855712	       176.9 ns/op	       0 B/op	       0 allocs/op
```

---

## 4. Reproduce Locally

```bash
# Host binary + Go microbenchmarks (~15s)
./benchmarks/shootout.sh

# Full 3-container comparison (zerven FROM scratch vs nginx:alpine vs caddy:alpine)
./benchmarks/shootout.sh --compare-docker
```
