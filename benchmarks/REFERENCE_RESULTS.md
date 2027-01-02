# Single-Machine Reproducible Benchmark Reference Run (`zerven` vs `nginx:alpine` vs `caddy:alpine`)

This document records **one reproducible single-machine reference run** captured via [`./benchmarks/shootout.sh --compare-docker`](./shootout.sh) on macOS / Docker Desktop (`Apple M3 Pro`), not a multi-host Linux production benchmark. Run `./benchmarks/shootout.sh --compare-docker` on your own target Linux VM or host to measure variance, CPU, and workload behaviour on your hardware.

---

## 1. Environment & Methodology

| Field | Value |
| :--- | :--- |
| **Date (UTC)** | `2027-01-02T01:00:16Z` |
| **Host OS / Kernel** | `Darwin 27.2.0` (macOS arm64) |
| **Hardware / CPU** | `Apple M3 Pro` (12 cores) |
| **Container Runtime** | `Docker Engine 29.3.1` (single-host `127.0.0.1` port-forwarded loopback) |
| **Go Toolchain** | `go1.27.5 darwin/arm64` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`) |
| **Servers Tested** | `zerven v2.0.3` (`FROM scratch`, commit `320ee85`) · `nginx:alpine` (`nginx/1.31.11`) · `caddy:alpine` (`v2.11.9`) |
| **Identical SPA Fixture** | `index.html` (`210 B`), `assets/bundle.js` (`66,561 B` raw / `324 B` pre-compressed `.gz` & `.br`), `assets/large.bin` (`524,289 B` / `512 KB`) |
| **Configuration Parity** | Access logs disabled on all 3 servers (`-quiet`, `access_log off;`, Caddy default); SPA `index.html` fallback enabled on all 3; pre-compressed `.gz` sidecar serving enabled on all 3 (`zerven -precompress`, `gzip_static on; gzip_http_version 1.0;`, Caddy `precompressed br gzip`) |
| **Load Protocol** | `2,000`-request warm-up pass (`-c 32 -k`, **discarded**) before each `20,000`-request timed pass (`ab -n 20000 -c 64 -k`) |

---

## 2. Side-by-Side Container Results (Same Hardware, Same SPA Assets)

| Metric | `zerven v2.0.3` (`FROM scratch`) | `nginx:alpine` (`1.31.11`) | `caddy:alpine` (`v2.11.9`) |
| :--- | :--- | :--- | :--- |
| **Container Image Size (with SPA assets)** | **`8.80 MB`** (`9,224,636 B`) | `65.82 MB` (`7.5×` larger) | `60.23 MB` (`6.8×` larger) |
| **OS Packages / Shell in Image** | **`0` (no shell, no libc, no apk)** | Alpine userland + `/bin/sh` + `envsubst` | Alpine userland + `/bin/sh` |
| **Third-Party Go / C Dependencies** | **`0` (`go.mod` has `0` `require` lines)** | C modules (`pcre2`, `zlib`, `openssl`, `musl`) | Go module dependency tree |
| **Container Cold-Start to First `200 OK`** | **`246 ms`** (native binary `40 ms`) | `293 ms` | `380 ms` |
| **Idle Container Memory (`docker stats`)** | **`5.27 MiB`** | `14.99 MiB` | `16.61 MiB` |
| **Post-Load Container Memory** | `19.56 MiB` | **`16.10 MiB`** | `42.76 MiB` |
| **1. Small HTML (`/index.html`, 210 B)** | `25,762 req/s` (`p50=2ms`, `p95=5ms`, `p99=8ms`) | **`43,575 req/s`** (`p50=1ms`, `p95=3ms`, `p99=4ms`) | `29,509 req/s` (`p50=2ms`, `p95=4ms`, `p99=7ms`) |
| **2. Pre-Compressed JS (`.gz` sidecar, 324 B)** | `25,070 req/s` (`p50=2ms`, `p95=5ms`, `p99=9ms`) | **`47,910 req/s`** (`p50=1ms`, `p95=2ms`, `p99=4ms`) | `29,739 req/s` (`p50=2ms`, `p95=4ms`, `p99=6ms`) |
| **3. Large Asset (`512 KB` raw)** | **`422 req/s`** (`p50=152ms`, `p95=189ms`, `p99=252ms`) | `35 req/s`* (`p50=163ms`, `p95=244ms`, `p99=670ms`) | `414 req/s` (`p50=157ms`, `p95=188ms`, `p99=233ms`) |

### Key Takeaways & Caveats
1. **NGINX wins raw synthetic small-file `req/s` and post-load RSS** (`~43.6k–47.9k req/s` and `16.1 MiB` post-load RSS vs `zerven`'s `~25.1k–25.8k req/s` and `19.6 MiB` Go GC heap), while both deliver `p50 = 1–2 ms` and `p99 = 4–9 ms`.
2. **`zerven` wins image footprint, supply-chain surface, cold-start, and idle memory**: **`8.80 MB` (`7.5×` smaller than `nginx:alpine`)**, **`5.27 MiB` idle RAM (`2.8×` lower than `nginx:alpine`, `3.2×` lower than `caddy:alpine`)**, **`246 ms` container cold-start (`40 ms` native)**, and **`0` OS packages / `0` external Go modules**, while enforcing `os.OpenRoot` symlink/inode confinement, sliding per-slice `sendfile` write deadlines, SPA chunk `404` safety, in-memory `window.__ENV__` without `envsubst`, and built-in `-probe` healthcheck inside `FROM scratch`.
3. **\*Docker Desktop macOS Bandwidth Ceiling on Workload 3 (`512 KB`)**: Containers on Docker Desktop for Mac plateau around `~415–450 req/s` (`~220 MB/s`, with occasional bridge backpressure dips such as the `nginx:alpine` `35 req/s` pass above vs `425 req/s` on adjacent runs) due to Docker Desktop's userland port-forwarding bridge; running the native host binary (`./benchmarks/shootout.sh` without Docker virtualization) serves the same `512 KB` asset at **`6,828 req/s` (`p50=9ms`, `p95=14ms`, `p99=22ms`, `~3.4 GB/s`)**.

---

## 3. Go Stdlib Microbenchmarks (`go test -bench=. -benchmem ./...`)

```text
goos: darwin
goarch: arm64
pkg: github.com/lwangapatrick/zerven/v2/internal/ingress
cpu: Apple M3 Pro
BenchmarkRateLimiterParallelIPv6-12    	 4859563	       242.3 ns/op	     136 B/op	       5 allocs/op

pkg: github.com/lwangapatrick/zerven/v2/internal/server
BenchmarkHealthz-12                       	 2046300	       585.5 ns/op	    1168 B/op	      14 allocs/op
BenchmarkETag304NotModified-12            	   14054	     98981 ns/op	    2457 B/op	      38 allocs/op
BenchmarkPrecompressedBrotliSidecar-12    	    3012	    376596 ns/op	   4.78 MB/s	    7464 B/op	      80 allocs/op
BenchmarkInMemoryRuntimeEnvHTML-12        	  472293	      2513 ns/op	    3256 B/op	      38 allocs/op
BenchmarkRateLimiterParallel-12           	 5617951	       226.4 ns/op	      64 B/op	       3 allocs/op
```

---

## 4. Reproduce Locally

```bash
# Host binary + Go microbenchmarks (~15s)
./benchmarks/shootout.sh

# Full 3-container comparison (zerven FROM scratch vs nginx:alpine vs caddy:alpine)
./benchmarks/shootout.sh --compare-docker
```
