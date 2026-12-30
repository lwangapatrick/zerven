# `zerven` — Zero-Dependency, Zero-OS (`FROM scratch`) Static & SPA Server

[![CI & Zero-CVE Security Gate](https://github.com/lwangapatrick/zerven/actions/workflows/ci.yml/badge.svg)](https://github.com/lwangapatrick/zerven/actions/workflows/ci.yml)
[![golangci-lint](https://github.com/lwangapatrick/zerven/actions/workflows/golangci-lint.yml/badge.svg)](https://github.com/lwangapatrick/zerven/actions/workflows/golangci-lint.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/lwangapatrick/zerven.svg)](https://pkg.go.dev/github.com/lwangapatrick/zerven)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Third-Party Dependencies: 0](https://img.shields.io/badge/dependencies-0%20(100%25%20Go%20stdlib)-brightgreen.svg)](go.mod)
[![Container Runtime: FROM scratch](https://img.shields.io/badge/container-FROM%20scratch%20(0%20OS)-0db7ed.svg)](Dockerfile)

**`zerven`** *(pronounced `ZUR-ven`)* is a single-binary (`CGO_ENABLED=0`), 100% pure Go standard-library HTTP static and Single-Page Application (SPA) server built for **0-CVE `FROM scratch` containers** and fast local CLI workflows.

- **0 Third-Party Dependencies:** `go.mod` has **zero `require` lines** (enforced in CI).
- **0 Operating System Packages:** Runs directly inside `FROM scratch` as non-root `65532:65532` with `readOnlyRootFilesystem: true`—no Alpine, no `libc`/`musl`, no OpenSSL/PCRE/zlib C shared libraries, and no `/bin/sh`.

---

## Why `zerven` Instead of `nginx:alpine` or `Caddy` for Static & SPA Containers?

| Capability | `nginx:alpine` | `Caddy` | **`zerven`** |
| :--- | :--- | :--- | :--- |
| **Runs in `FROM scratch` (0 OS packages, no shell)** | No (Alpine + C libs) | Possible, rarely default | **Yes (default)** |
| **Third-party library dependencies** | C `openssl`, `pcre2`, `zlib`, `musl` | `200+` Go modules | **`0` (`100%` Go stdlib)** |
| **Chunk-safe SPA routing (strict `404` on rotated `/assets/*.js`)** | Manual regex config | Manual `Caddyfile` matchers | **Built-in (`-spa`)** |
| **RAM-only runtime `PUBLIC_*` `ENV` injection (`readOnlyRootFilesystem: true`)** | Needs `/bin/sh` + writable `envsubst` | Not built-in | **Built-in (`-env-prefix PUBLIC_` + `/__env.js`)** |
| **Pre-compressed `.br` + `.zst` + `.gz` build & zero-CPU serving** | External CLI + `ngx_brotli` module | Serves only (won't generate) | **Built-in (`-precompress` + serving)** |
| **Built-in Docker `HEALTHCHECK` client without `curl`/`wget`** | Needs `curl`/`wget` package | No | **Built-in (`zerven -probe`)** |
| **Per-IP rate-limiting & multi-backend `/api/` failover pools (WebSocket & SSE ready)** | Config directives | Requires custom `xcaddy` build | **Built-in (`-rate`, `-proxy`)** |

---

## 1. Install

```bash
# Option A: Pre-built static binary from GitHub Releases (no Go required — macOS/Linux)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSL "https://github.com/lwangapatrick/zerven/releases/latest/download/zerven_1.0.1_${OS}_${ARCH}.tar.gz" | tar -xz zerven
sudo mv zerven /usr/local/bin/zerven

# Option B: Via Go toolchain
go install github.com/lwangapatrick/zerven@latest

# Option C: From source (runs go vet + race-detector unit tests -> ~/.local/bin/zerven)
make install
```

---

## 2. CLI Quickstart

```bash
# 1. Serve any static folder (strict 404 mode) or browse files (-list)
zerven ./public -port 8080
zerven ./docs -list -port 9000

# 2. Pre-compress sidecars (.gz + .br/.zst when Node 22.15+/24+ is on PATH) & serve an SPA
zerven -precompress ./dist
zerven ./dist -spa -port 3000

# 3. Build-Once, Deploy-Anywhere: inject PUBLIC_* env vars purely in RAM (zero disk writes!)
PUBLIC_API_URL=https://api.staging.example.com PUBLIC_ENV=staging \
  zerven ./dist -spa -env-prefix PUBLIC_ -port 3000
# Fetch CSP-safe external env script:
curl -s http://localhost:3000/__env.js

# 4. Per-IP token-bucket rate limit + RE2 regex rewrites + load-balanced /api pool
zerven ./dist -spa -port 3000 \
  -rate 30 -burst 60 \
  -rewrite '^/legacy/(.*)$=/app/$1:301' \
  -proxy '/api/=http://127.0.0.1:8001,http://127.0.0.1:8002' \
  -lb-strategy least-conn -lb-health-path /healthz

# 5. Self-contained container health probe (works inside FROM scratch without curl!)
zerven -probe http://127.0.0.1:3000/healthz
```

### Access logs

`zerven ./dist -log-format json` writes one JSON object per request to stderr.
The path is the original request path before rewrites, without the query string.
The timestamp is the UTC request start time and the duration is in microseconds.

```json
{"ts":"2026-12-29T12:00:00Z","method":"GET","path":"/assets/app.js","status":200,"bytes":14280,"duration_us":184,"note":"br-sidecar"}
```

The default is `-log-format text`. Use `-quiet` to disable access logs in either format.
Startup messages keep their usual text format.

---

## 3. Production `FROM scratch` Docker Template for Any SPA

Copy [examples/Dockerfile.spa](examples/Dockerfile.spa) into any React, Vite, Vue, Svelte, or Astro project:

```dockerfile
FROM ghcr.io/lwangapatrick/zerven:latest AS zerven-bin

FROM node:24-alpine AS build-spa
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci
COPY . .
RUN npm run build
COPY --from=zerven-bin /zerven /usr/local/bin/zerven
RUN zerven -precompress /app/dist

FROM scratch
COPY --from=zerven-bin /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=zerven-bin /zerven /zerven
COPY --from=build-spa /app/dist /srv/www
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=2s --retries=3 CMD ["/zerven", "-probe"]
ENTRYPOINT ["/zerven", "/srv/www", "-spa", "-env-prefix", "PUBLIC_", "-port", "8080"]
```

---

## 4. Supply-Chain Verification & Reproducible Benchmarks

Every official `ghcr.io/lwangapatrick/zerven` multi-arch `FROM scratch` release image carries a cryptographic **SLSA Build Provenance Attestation** verifiable with the GitHub CLI:

```bash
gh attestation verify oci://ghcr.io/lwangapatrick/zerven:latest --owner lwangapatrick
```

Run the built-in Go microbenchmark suite locally anytime:

```bash
go test -bench=. -benchmem ./...
```

---

## 5. License & Security

- Licensed under the **[Apache License 2.0](LICENSE)**.
- Security policy and vulnerability reporting: **[SECURITY.md](SECURITY.md)**.
- Contribution guidelines: **[CONTRIBUTING.md](CONTRIBUTING.md)**.

---

**Author Block & Attribution**  
**Prepared by: Lwanga Nyambare**
