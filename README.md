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
| **Per-IP rate-limiting & `/api/` failover pools (WebSockets, SSE, prefix strip & `Host` SNI)** | Config directives | Requires custom `xcaddy` build | **Built-in (`-rate`, `-proxy`, `-proxy-strip`)** |
| **Zero-dependency live browser auto-reload & 1-command trusted local HTTPS (`zerven trust`)** | Needs external tools + OpenSSL / `mkcert` | `45 MB` binary (`200+` deps) | **Built-in (`-watch`, `-https`, `zerven trust`)** |
| **Declarative JSON config, multi-domain virtual hosts (`"sites"`), `SIGHUP` reload & `systemd` generator** | Custom `nginx.conf` DSL | `Caddyfile` / JSON | **Built-in (`-config`, `zerven validate`, `zerven service`)** |
| **1-command 0-CVE `FROM scratch` project scaffolder (Vite / Next / Astro / CRA / Angular)** | No | No | **Built-in (`zerven init`)** |
| **Structured single-line JSON access logs (Loki / Datadog / Vector ready)** | Custom `log_format` block | Default JSON | **Built-in (`-log-format json`)** |

### Positioning: When to Use `zerven` vs. Traefik / Envoy vs. Standalone NGINX

`zerven` replaces **standalone NGINX**—not cluster-wide Kubernetes Ingress controllers:

- **Inside Containers Behind Traefik, Envoy, Cloudflare, or AWS ALB (Ideal):** Use Traefik or Envoy Gateway at the Kubernetes cluster edge, and run `zerven` **inside your frontend/SPA pods** instead of `nginx:alpine` to eliminate OS/C-library CVE churn, `/bin/sh` entrypoints, and rotated-chunk white screens.
- **On Linux VMs, Bare-Metal Servers & Local Dev Laptops (Ideal):** Drop in a single `3.4 MB` static binary (`zerven -config zerven.json`) to serve multiple virtual-hosted domains (`"sites"`), auto-reload renewed Certbot Let's Encrypt certificates without restarts, validate & hot-reload routes via `SIGHUP` (`zerven validate && systemctl reload zerven`), and reverse-proxy `/api/` backends without 45 lines of `nginx.conf` boilerplate. See **[docs/MIGRATING_FROM_NGINX.md](docs/MIGRATING_FROM_NGINX.md)**.
- **Explicit Non-Goals:** `zerven` is intentionally **not** a dynamic Kubernetes CRD Ingress controller (use Traefik / Envoy Gateway) and **not** an outbound forward HTTP proxy (use Squid / Envoy). Keeping scope tight preserves `zerven`'s `0`-dependency, `100%` Go stdlib security guarantee.

---

## 1. Install

```bash
# Option A: Homebrew (macOS & Linux — zero Go required)
brew install lwangapatrick/tap/zerven

# Option B: Pre-built static binary from GitHub Releases (macOS/Linux)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
VER=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/lwangapatrick/zerven/releases/latest | sed 's#.*/v##')
curl -fsSL "https://github.com/lwangapatrick/zerven/releases/download/v${VER}/zerven_${VER}_${OS}_${ARCH}.tar.gz" | tar -xz zerven
sudo mv zerven /usr/local/bin/zerven

# Option C: Go toolchain or Nix Flake (zero vendorHash!)
go install github.com/lwangapatrick/zerven@latest
nix run github:lwangapatrick/zerven -- -version

# Option D: From source (runs go vet + race-detector unit tests -> ~/.local/bin/zerven)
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

# 6. Auto-detect Vite / Next.js / Astro / CRA / Angular & generate a 0-CVE FROM scratch Dockerfile + zerven.json
zerven init

# 7. Local & LAN developer superpowers: 1-time trusted HTTPS padlock + live browser auto-reload (-watch) + staging API proxy
zerven trust
zerven ./dist -spa -watch -https -port 3000 -proxy 'strip:/api/=https://api.staging.example.com'

# 8. Linux VM & bare-metal operations: config pre-flight ('nginx -t') + hardened non-root systemd service
zerven validate -config /etc/zerven/zerven.json
sudo zerven service -config /etc/zerven/zerven.json -addr :443 -out /etc/systemd/system/zerven.service
```

### JSON configuration

Keep repeated routes in a file outside the served directory, for example `zerven.json`:

```json
{
  "root": "./dist",
  "spa": true,
  "rewrite": ["^/old$=/new:301", "^/docs$=/guide"],
  "proxy": ["/api/=http://127.0.0.1:8001", "/images/=http://127.0.0.1:8002"],
  "lb-health-interval": "10s"
}
```

Run `zerven -config zerven.json` or override settings with
`zerven ./preview -config zerven.json -spa=false`. Relative paths still use the
working directory. An explicit flag wins regardless of argument order. Passing
`-rewrite` or `-proxy` replaces that entire list with the rules from the command line.

Use the flag names without the dash: `root`, `spa`, `list`, `gzip`, `cors`, `quiet`,
`log-format`, `immutable`, `proxy`, `proxy-strip`, `lb-strategy`, `lb-health-path`,
`lb-health-interval`, `rewrite`, `rate`, `burst`, `trust-proxy`, `env-prefix`,
`env-global`, `debug-headers`, `watch`, `https`, `tls-cert`, `tls-key`, and `sites`.
Use string arrays for `immutable`, `proxy` and `rewrite`, a duration string for
`lb-health-interval`, and an optional `"sites": { "app.example.com": { ... }, "*.example.com": { ... } }`
map for multi-domain virtual hosting (with SNI & automatic PEM renewal hot-reloading).
Send `SIGHUP` (`systemctl reload zerven`) to atomically hot-reload `zerven.json` with zero
dropped connections, and run `zerven validate -config zerven.json` (`nginx -t` equivalent)
to pre-validate edits. Listener bind address/port (`-port`, `-addr`) and one-shot commands
(`init`, `trust`, `untrust`, `validate`, `service`, `-precompress`, `-probe`) remain
command-line flags. See **[docs/MIGRATING_FROM_NGINX.md](docs/MIGRATING_FROM_NGINX.md)** for full VM recipes.

### Access logs

`zerven ./dist -log-format json` writes one JSON object per request to stderr.
The path is the original request path before rewrites, without the query string.
The timestamp is the UTC request start time and the duration is in microseconds.

```json
{"ts":"2026-12-29T12:00:00Z","method":"GET","path":"/assets/app.js","status":200,"bytes":14280,"duration_us":184,"note":"br-sidecar"}
```

The default is `-log-format text`. Use `-quiet` to disable access logs in either format.
Startup messages keep their usual text format.

### Reverse proxy, WebSockets & SSE streaming

`-proxy /prefix/=http://host1:port[,http://host2:port]` turns `zerven` into a single-binary static frontend + backend API gateway with zero external config files:

- **WebSocket & Protocol Upgrades (`101 Switching Protocols`):** Transparently hijacks and bridges bidirectional WebSocket (`ws://` / `wss://`) connections—even with text or `-log-format json` access logging enabled (recording `"status": 101`).
- **Zero-Buffering SSE & Streaming APIs:** Flushes `text/event-stream` and chunked responses immediately (`FlushInterval = -1`) and clears static-server socket write deadlines on proxied streams so long-lived connections never drop at 60s.
- **Spoofing-Safe `X-Forwarded-Proto`, `X-Forwarded-Host` & Upstream `Host`/SNI Alignment:** Automatically aligns the outbound `Host` header with the upstream target host (so Cloudflare, AWS API Gateway, Vercel, and multi-tenant HTTPS upstreams never reject requests with `403`/`421`) while preserving the client host in `X-Forwarded-Host` and deriving `X-Forwarded-Proto` (`http` / `https`) from the live connection (`-trust-proxy` preserves outer L7 ingress headers).
- **Optional Path-Prefix Stripping (`-proxy-strip` or `strip:`):** Pass `-proxy-strip` globally (or prefix an individual rule with `strip:/api/=https://api.example.com`) to rewrite `/api/users?page=2` → `/users?page=2` upstream (Nginx trailing-slash `proxy_pass` behavior).
- **Active Health Checks & Failover:** Multi-backend pools support `-lb-strategy round-robin` (default) or `least-conn`, passive dial failover on idempotent requests, and background `-lb-health-path /healthz` probes.

### Live browser reload (`-watch`) & zero-warning local HTTPS (`-https` + `zerven trust`)

- **`zerven ./docs -watch`** watches the served directory using pure-stdlib file `mtime`/size fingerprinting and injects a tiny RAM-only Server-Sent Events (`/__zerven_reload`) listener into HTML responses (zero disk writes, zero `fsnotify` dependencies), refreshing open browser tabs automatically on save.
- **`zerven trust` + `zerven ./dist -spa -https`** creates a unique per-machine local Root CA (`~/.zerven/ca-cert.pem`, `0600` private key) and installs it into your OS/browser trust store once (`zerven untrust` removes it)—so every future `-https` session mints a fresh 30-day **ECDSA P-256** leaf certificate in RAM covering `localhost`, `*.localhost`, `127.0.0.1`, `::1`, and active LAN Wi-Fi IPs with a **trusted browser padlock and zero `mkcert`/`openssl` dependencies** (falling back automatically to 100% RAM-only inside read-only `FROM scratch` containers).

---

## 3. Production `FROM scratch` Docker Template for Any SPA

Run **`zerven init`** inside any Vite, Next.js static export, Astro, Create React App, Angular, or static HTML project to auto-generate a tailored `Dockerfile`, `.dockerignore`, and `zerven.json` in one command—or copy [examples/Dockerfile.spa](examples/Dockerfile.spa) directly:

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
