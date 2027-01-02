# Single-Machine Reproducible Benchmark Reference Run (`zerven` vs `nginx:alpine` vs `caddy:alpine`)

This document records **one reproducible single-machine reference run** captured via [`./benchmarks/shootout.sh --compare-docker`](./shootout.sh) on macOS / Docker Desktop (`Apple M3 Pro`), not a multi-host Linux production benchmark. Run `./benchmarks/shootout.sh --compare-docker` on your own target Linux VM or host to measure variance, CPU, and workload behaviour on your hardware.

---

## 1. Environment & Methodology

| Field | Value |
| :--- | :--- |
| **Date (UTC)** | `2027-01-02T10:30:18Z` |
| **Host OS / Kernel** | `Darwin 27.2.0` (macOS arm64) |
| **Hardware / CPU** | `Apple M3 Pro` (12 cores) |
| **Container Runtime** | `Docker Engine 29.10.2` (single-host `127.0.0.1` port-forwarded loopback) |
| **Go Toolchain** | `go1.27.5 darwin/arm64` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`) |
| **Servers Tested** | `zerven v2.1.0` (`FROM scratch`, commit `7217cc2`) · `nginx:alpine` (`nginx/1.31.11`) · `caddy:alpine` (`v2.11.9`) |
| **Identical SPA Fixture** | `index.html` (`210 B`), `assets/bundle.js` (`66,561 B` raw / `324 B` pre-compressed `.gz` & `.br`), `assets/large.bin` (`524,289 B` / `512 KB`) |
| **Configuration Parity** | Access logs disabled on all 3 servers (`-quiet`, `access_log off;`, Caddy default); SPA `index.html` fallback enabled on all 3; pre-compressed `.gz` sidecar serving enabled on all 3 (`zerven -precompress`, `gzip_static on; gzip_http_version 1.0;`, Caddy `precompressed br gzip`) |
| **Load Protocol** | `2,000`-request warm-up pass (`-c 32 -k`, **discarded**) before each `20,000`-request timed pass (`ab -n 20000 -c 64 -k`) |

---

## 2. Side-by-Side Container Results (Same Hardware, Same SPA Assets)

| Metric | `zerven v2.1.0` (`FROM scratch`) | `nginx:alpine` (`1.31.11`) | `caddy:alpine` (`v2.11.9`) |
| :--- | :--- | :--- | :--- |
| **Container Image Size (with SPA assets)** | **`8.92 MB`** (`9,355,708 B`) | `65.82 MB` (`7.4×` larger) | `60.23 MB` (`6.8×` larger) |
| **OS Packages / Shell in Image** | **`0` (no shell, no libc, no apk)** | Alpine userland + `/bin/sh` + `envsubst` | Alpine userland + `/bin/sh` |
| **Third-Party Go / C Dependencies** | **`0` (`go.mod` has `0` `require` lines)** | C modules (`pcre2`, `zlib`, `openssl`, `musl`) | Go module dependency tree |
| **Container Cold-Start to First `200 OK`** | `173 ms` (native binary `67 ms`) | **`136 ms`** | `194 ms` |
| **Idle Container Memory (`docker stats`)** | **`5.97 MiB`** | `12.67 MiB` | `15.78 MiB` |
| **Post-Load Container Memory** | `22.64 MiB` | **`13.91 MiB`** | `37.94 MiB` |
| **1. Small HTML (`/index.html`, 210 B)** | `34,047 req/s` (`p50=2ms`, `p95=3ms`, `p99=5ms`) | **`57,624 req/s`** (`p50=1ms`, `p95=2ms`, `p99=3ms`) | `33,866 req/s` (`p50=2ms`, `p95=4ms`, `p99=5ms`) |
| **2. Pre-Compressed JS (`.gz` sidecar, 324 B)** | `30,418 req/s` (`p50=2ms`, `p95=4ms`, `p99=7ms`) | **`51,926 req/s`** (`p50=1ms`, `p95=2ms`, `p99=4ms`) | `35,853 req/s` (`p50=2ms`, `p95=3ms`, `p99=5ms`) |
| **3. Large Asset (`512 KB` raw)** | **`533 req/s`** (`p50=122ms`, `p95=154ms`, `p99=177ms`)* | `166 req/s`* (`p50=135ms`, `p95=203ms`, `p99=295ms`) | `474 req/s`* (`p50=135ms`, `p95=163ms`, `p99=180ms`) |

### Key Takeaways & Caveats
1. **NGINX wins raw synthetic small-file `req/s`, cold-start jitter, and post-load RSS** (`~51.9k–57.6k req/s` and `13.9 MiB` post-load RSS vs `zerven`'s `~30.4k–34.0k req/s` and `22.6 MiB` Go GC heap), while `zerven` matches `caddy:alpine` throughput (`34.0k` vs `33.9k req/s` on Small HTML) with `p50 = 1–2 ms` and `p99 = 3–7 ms`.
2. **`zerven` wins image footprint, supply-chain surface, and idle memory**: **`8.92 MB` (`7.4×` smaller than `nginx:alpine`, `6.8×` smaller than `caddy:alpine`)**, **`5.97 MiB` idle RAM (`2.1×` lower than `nginx:alpine`, `2.6×` lower than `caddy:alpine`)**, and **`0` OS packages / `0` external Go modules**, while enforcing `os.OpenRoot` symlink/inode confinement, sliding per-slice `sendfile` write deadlines, SPA chunk `404` safety, multi-page in-memory `window.__ENV__` without `envsubst`, and built-in `-probe` healthcheck inside `FROM scratch`.
3. **\*Docker Desktop macOS Bandwidth Ceiling on Workload 3 (`512 KB`)**: Containers on Docker Desktop for Mac plateau around `~470–540 req/s` (`~245–280 MB/s`, with occasional bridge backpressure dips) due to Docker Desktop's userland port-forwarding bridge; running the native host binary (`./benchmarks/shootout.sh` without Docker virtualization) serves the same `512 KB` asset at **`7,066 req/s` (`p50=9ms`, `p95=10ms`, `p99=12ms`, `~3.5 GB/s`)**.

---

## 3. Go Stdlib Microbenchmarks (`go test -bench=. -benchmem ./...`)

```text
goos: darwin
goarch: arm64
pkg: github.com/lwangapatrick/zerven/v2/internal/ingress
cpu: Apple M3 Pro
BenchmarkRateLimiterParallelIPv6-12    	 4493672	       235.3 ns/op	     136 B/op	       5 allocs/op

pkg: github.com/lwangapatrick/zerven/v2/internal/server
BenchmarkHealthz-12                       	 2478381	       473.2 ns/op	    1104 B/op	      10 allocs/op
BenchmarkETag304NotModified-12            	   13999	     84842 ns/op	    3184 B/op	      37 allocs/op
BenchmarkPrecompressedBrotliSidecar-12    	    3367	    376715 ns/op	   4.78 MB/s	    6825 B/op	      65 allocs/op
BenchmarkInMemoryRuntimeEnvHTML-12        	  357381	      3345 ns/op	    3480 B/op	      37 allocs/op
BenchmarkRateLimiterParallel-12           	 5643140	       202.2 ns/op	      64 B/op	       3 allocs/op
```

---

## 4. Reproduce Locally

```bash
# Host binary + Go microbenchmarks (~15s)
./benchmarks/shootout.sh

# Full 3-container comparison (zerven FROM scratch vs nginx:alpine vs caddy:alpine)
./benchmarks/shootout.sh --compare-docker
```
