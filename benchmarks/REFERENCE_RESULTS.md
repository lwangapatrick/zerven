# Single-Machine Reproducible Benchmark Reference Run (`zerven` vs `nginx:alpine` vs `caddy:alpine`)

This document records **one reproducible single-machine reference run** captured via [`./benchmarks/shootout.sh --compare-docker`](./shootout.sh) on macOS / Docker Desktop (`Apple M3 Pro`), not a multi-host Linux production benchmark. Run `./benchmarks/shootout.sh --compare-docker` on your own target Linux VM or host to measure variance, CPU, and workload behaviour on your hardware.

---

## 1. Environment & Methodology

| Field | Value |
| :--- | :--- |
| **Date (UTC)** | `2027-01-02T16:15:30Z` |
| **Host OS / Kernel** | `Darwin 27.2.0` (macOS arm64) |
| **Hardware / CPU** | `Apple M3 Pro` (12 cores) |
| **Container Runtime** | `Docker Engine 29.10.2` (single-host `127.0.0.1` port-forwarded loopback) |
| **Go Toolchain** | `go1.27.5 darwin/arm64` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`) |
| **Servers Tested** | `zerven v2.3.0` (`FROM scratch`, commit `8bdca3e`) · `nginx:alpine` (`nginx/1.31.11`) · `caddy:alpine` (`v2.11.9`) |
| **Identical SPA Fixture** | `index.html` (`210 B`), `assets/bundle.js` (`66,561 B` raw / `324 B` pre-compressed `.gz` & `.br`), `assets/large.bin` (`524,289 B` / `512 KB`) |
| **Configuration Parity** | Access logs disabled on all 3 servers (`-quiet`, `access_log off;`, Caddy default); SPA `index.html` fallback enabled on all 3; pre-compressed `.gz` sidecar serving enabled on all 3 (`zerven -precompress`, `gzip_static on; gzip_http_version 1.0;`, Caddy `precompressed br gzip`) |
| **Load Protocol** | `2,000`-request warm-up pass (`-c 32 -k`, **discarded**) before each `20,000`-request timed pass (`ab -n 20000 -c 64 -k`) |

---

## 2. Side-by-Side Container Results (Same Hardware, Same SPA Assets)

| Metric | `zerven v2.3.0` (`FROM scratch`) | `nginx:alpine` (`1.31.11`) | `caddy:alpine` (`v2.11.9`) |
| :--- | :--- | :--- | :--- |
| **Container Image Size (with SPA assets)** | **`9.17 MB`** (`9,617,852 B`) | `65.82 MB` (`7.2×` larger) | `60.23 MB` (`6.6×` larger) |
| **OS Packages / Shell in Image** | **`0` (no shell, no libc, no apk)** | Alpine userland + `/bin/sh` + `envsubst` | Alpine userland + `/bin/sh` |
| **Third-Party Go / C Dependencies** | **`0` (`go.mod` has `0` `require` lines)** | C modules (`pcre2`, `zlib`, `openssl`, `musl`) | Go module dependency tree |
| **Container Cold-Start to First `200 OK`** | `171 ms` (**`49 ms` native binary**) | `187 ms` | **`159 ms`** |
| **Idle Container Memory (`docker stats`)** | **`6.67 MiB`** | `12.71 MiB` | `15.55 MiB` |
| **Post-Load Container Memory** | `16.23 MiB` | **`13.75 MiB`** | `39.25 MiB` |
| **1. Small HTML (`/index.html`, 210 B)** | `34,351 req/s` (`p50=2ms`, `p95=4ms`, `p99=6ms`) | **`43,347 req/s`** (`p50=1ms`, `p95=3ms`, `p99=4ms`) | `31,470 req/s` (`p50=2ms`, `p95=4ms`, `p99=6ms`) |
| **2. Pre-Compressed JS (`.gz` sidecar, 324 B)** | `31,755 req/s` (`p50=2ms`, `p95=4ms`, `p99=7ms`) | **`42,127 req/s`** (`p50=1ms`, `p95=3ms`, `p99=4ms`) | `32,461 req/s` (`p50=2ms`, `p95=4ms`, `p99=6ms`) |
| **3. Large Asset (`512 KB` raw)** | `502 req/s`* (`p50=130ms`, `p95=153ms`, `p99=166ms`) | **`507 req/s`**\* (`p50=127ms`, `p95=151ms`, `p99=179ms`) | `495 req/s`* (`p50=132ms`, `p95=154ms`, `p99=167ms`) |

### Native Host Binary Throughput (`zerven v2.3.0` on Apple M3 Pro, Without Docker Desktop Userland Port Bridge)
Running the native `darwin/arm64` static binary directly on loopback (`127.0.0.1`, avoiding macOS Docker Desktop's userland port-forwarding proxy ceiling):
- **Small HTML (`/index.html`, 210 B):** **`67,040 req/s`** (`p50=1ms`, `p95=2ms`, `p99=2ms`)
- **Pre-Compressed JS (`.gz` sidecar, 324 B):** **`65,157 req/s`** (`p50=1ms`, `p95=2ms`, `p99=2ms`)
- **Large Asset (`512 KB` raw):** **`5,322 req/s`** (`p50=12ms`, `p95=18ms`, `p99=46ms`, `~2.7 GB/s`)

### Key Takeaways & Caveats
1. **Multi-worker C `nginx` wins raw synthetic container small-file `req/s` and post-load RSS** (`~42.1k–43.3k req/s` and `13.8 MiB` post-load RSS vs `zerven`'s `~31.8k–34.4k req/s` and `16.2 MiB` Go GC heap), while `zerven v2.3.0` beats `caddy:alpine` on Small HTML (`34.4k` vs `31.5k req/s`) and matches `.gz` sidecars (`31.8k` vs `32.5k req/s`) at `2.4×` lower post-load memory (`16.2 MiB` vs `39.3 MiB`).
2. **`zerven` wins image footprint, supply-chain surface, and idle memory**: **`9.17 MB` (`7.2×` smaller than `nginx:alpine`, `6.6×` smaller than `caddy:alpine`)**, **`49 ms` native cold-start (`171 ms` container)**, **`6.67 MiB` idle RAM**, and **`0` OS packages / `0` external Go modules**, while enforcing `os.OpenRoot` symlink/inode confinement, `StaticAssetCache` metadata + hot-bytes caching, front-door IP/CIDR ACLs & `X-Request-Id` correlation, 64-shard rate & active stream concurrency caps, SPA chunk `404` safety, multi-page in-memory `window.__ENV__` without `envsubst`, and built-in `-probe` healthcheck inside `FROM scratch`.
3. **\*Docker Desktop macOS Bandwidth Ceiling on Workload 3 (`512 KB`)**: All three containers plateau around `~495–507 req/s` (`~260–266 MB/s`) on Docker Desktop for Mac due to its userland port-forwarding bridge, whereas native host `zerven v2.3.0` serves the same `512 KB` asset at `5,322 req/s` (`~2.7 GB/s`).

---

## 3. Go Stdlib Microbenchmarks (`go test -bench=. -benchmem ./...`)

```text
goos: darwin
goarch: arm64
pkg: github.com/lwangapatrick/zerven/v2/internal/ingress
cpu: Apple M3 Pro
BenchmarkRateLimiterParallelIPv6-12    	 4433932	       230.2 ns/op	     136 B/op	       5 allocs/op

pkg: github.com/lwangapatrick/zerven/v2/internal/server
BenchmarkHealthz-12                       	 1987593	       585.7 ns/op	    1168 B/op	      12 allocs/op
BenchmarkETag304NotModified-12            	  621246	      1948 ns/op	    2648 B/op	      26 allocs/op
BenchmarkPrecompressedBrotliSidecar-12    	  417636	      2591 ns/op	 694.78 MB/s	    4941 B/op	      34 allocs/op
BenchmarkInMemoryRuntimeEnvHTML-12        	  348296	      3544 ns/op	    3560 B/op	      39 allocs/op
BenchmarkRateLimiterParallel-12           	 5551698	       209.8 ns/op	      64 B/op	       3 allocs/op
```

---

## 4. Reproduce Locally

```bash
# Host binary + Go microbenchmarks (~15s)
./benchmarks/shootout.sh

# Full 3-container comparison (zerven FROM scratch vs nginx:alpine vs caddy:alpine)
./benchmarks/shootout.sh --compare-docker
```
