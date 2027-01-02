# `zerven` — Zero-Dependency, Zero-OS (`FROM scratch`) Static & SPA Server

[![CI & Container Security Scan](https://github.com/lwangapatrick/zerven/actions/workflows/ci.yml/badge.svg)](https://github.com/lwangapatrick/zerven/actions/workflows/ci.yml)
[![golangci-lint](https://github.com/lwangapatrick/zerven/actions/workflows/golangci-lint.yml/badge.svg)](https://github.com/lwangapatrick/zerven/actions/workflows/golangci-lint.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/lwangapatrick/zerven/v2.svg)](https://pkg.go.dev/github.com/lwangapatrick/zerven/v2)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Third-Party Dependencies: 0](https://img.shields.io/badge/dependencies-0%20(100%25%20Go%20stdlib)-brightgreen.svg)](go.mod)
[![Container Runtime: FROM scratch](https://img.shields.io/badge/container-FROM%20scratch%20(0%20OS)-0db7ed.svg)](Dockerfile)

**`zerven`** *(pronounced `ZUR-ven`)* is a single-binary (`CGO_ENABLED=0`), 100% pure Go standard-library HTTP server that replaces **standalone NGINX** for serving static sites, Single-Page Applications (SPAs), and `/api/` reverse-proxy routes—inside **`FROM scratch` containers** behind your existing ingress (Traefik, Envoy, Cloudflare, or AWS ALB) or directly on **Linux VMs, bare-metal servers, and local laptops**. It is **not** a Kubernetes Ingress controller.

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
| **Pre-compressed `.br` + `.zst` + `.gz` build & sidecar serving** | External CLI + `ngx_brotli` module | Serves only (won't generate) | **Built-in (`-precompress` + serving)** |
| **Built-in Docker `HEALTHCHECK` client without `curl`/`wget`** | Needs `curl`/`wget` package | No | **Built-in (`zerven -probe`)** |
| **Per-IP rate-limiting & `/api/` failover pools (WebSockets, SSE, prefix strip & `Host` SNI)** | Config directives | Requires custom `xcaddy` build | **Built-in (`-rate`, `-proxy`, `-proxy-strip`)** |
| **Live browser auto-reload & OS-trusted local HTTPS (`zerven trust`)** | Needs external tools + OpenSSL / `mkcert` | `45 MB` binary (`200+` deps) | **Built-in (`-watch`, `-https`, `zerven trust`)** |
| **Declarative JSON config, multi-domain virtual hosts (`"sites"`), `SIGHUP` reload & `systemd` generator** | Custom `nginx.conf` DSL | `Caddyfile` / JSON | **Built-in (`-config`, `zerven validate`, `zerven service`)** |
| **4-state `nginx.conf` migration auditor & 600k-iter PBKDF2 HTTP Basic Auth** | Needs `apache2-utils` (`htpasswd`) | Manual rewrite | **Built-in (`zerven from-nginx`, `zerven hash-password`)** |
| **`FROM scratch` project scaffolder (Vite / Next / Astro / CRA / Angular)** | No | No | **Built-in (`zerven init`)** |
| **Structured single-line JSON access logs (Loki / Datadog / Vector ready)** | Custom `log_format` block | Default JSON | **Built-in (`-log-format json`)** |

### Positioning: When to Use `zerven` vs. Traefik / Envoy vs. Standalone NGINX

`zerven` replaces **standalone NGINX**—not cluster-wide Kubernetes Ingress controllers:

- **Inside Containers Behind Traefik, Envoy, Cloudflare, or AWS ALB (Ideal):** Use Traefik or Envoy Gateway at the Kubernetes cluster edge, and run `zerven` **inside your frontend/SPA pods** instead of `nginx:alpine` to eliminate OS/C-library CVE churn, `/bin/sh` entrypoints, and rotated-chunk white screens. *(Example: **[examples/Dockerfile.spa](examples/Dockerfile.spa)**)*
- **On Linux VMs & Bare-Metal Servers (Ideal):** Drop in a single static binary or `.deb`/`.rpm` package (`zerven -config zerven.json`) to serve multiple virtual-hosted domains (`"sites"`), load `0600 root:root` Certbot Let's Encrypt keys securely via `systemd` `LoadCredential=` (with a 1-line renewal restart hook, or automatic `mtime` reload when PEM files are directly readable), validate & reload routes via `SIGHUP` (`sudo zerven validate && sudo systemctl reload zerven`), and audit/convert existing NGINX configs (`zerven from-nginx`). *(Example: **[examples/vm-systemd-vhosts/](examples/vm-systemd-vhosts/README.md)** & **[docs/MIGRATING_FROM_NGINX.md](docs/MIGRATING_FROM_NGINX.md)**)*
- **Local & LAN Mobile Development (Ideal):** Run `zerven trust` once for a trusted browser padlock across `localhost` and Wi-Fi LAN IPs (`-https`) with zero-dependency SSE live reload (`-watch`). *(Example: **[examples/local-dev/](examples/local-dev/README.md)**)*

### When to Stay on NGINX or Caddy & Known Limitations

- **Automatic public Let's Encrypt / ACME issuance:** Stay on **Caddy** if you want the web server itself to obtain public ACME certificates without Certbot or an edge proxy. `zerven` terminates TLS via PEM files (`-tls-cert` / `-tls-key` with automatic hot-reload on renewal) or runs behind an ingress/CDN that terminates public TLS.
- **Dynamic modules, scripting, FastCGI & disk proxy caching:** Stay on **NGINX** or **OpenResty** if you need `load_module`, Lua/OpenResty, `njs`, PHP-FPM `fastcgi_pass`, `proxy_cache` upstream disk caching, outbound forward proxying, or HTTP/3 QUIC (`zerven` uses Go stdlib `net/http` HTTP/1.1 & HTTP/2). `zerven from-nginx -strict` flags unsupported directives for manual review rather than silently dropping them.
- **Encoded slashes in URL paths (`%2F` / `%5C`):** Every request path is canonicalized once at the front door, and percent-encoded path separators (`%2F`, `%2f`, `%5C`, `%5c`) and NUL bytes (`%00`) are rejected unconditionally with `400 Bad Request` across both static and `-proxy` routes to eliminate path-confusion discrepancies between edge Basic Auth / route-prefix matching and upstream decoders. APIs that embed encoded slashes inside path segments (for example `/api/repos/org%2Fname`) must pass those identifiers via query parameters or request bodies, or run behind a proxy that forwards undecoded paths.
- **Custom middleware boundary:** Common middleware (rate limiting, Basic Auth, regex rewrites, CORS, security headers, and compression) is built in and configured declaratively. Custom business logic runs in your own upstream process over HTTP. `zerven` does not load in-process plugins or run embedded scripts inside the server; if you need Lua-level programmability inside the server, stay on NGINX or OpenResty.
- **Maturity trade-off:** `zerven` is a younger, narrower codebase than NGINX. Its security posture comes from removing unneeded components (`FROM scratch` with `0` OS packages and no shell, `0` third-party Go modules, Go stdlib `net/http` + `crypto/tls`, `-race` CI tests, native `testing.F` fuzz targets, `govulncheck`, and automated Trivy container scans in CI).

---

## 1. Install

```bash
# Option A: Homebrew (macOS & Linux — zero Go required)
brew install lwangapatrick/tap/zerven

# Option B: Native Linux VM Packages (.deb for Ubuntu/Debian, .rpm for RHEL/Fedora/Rocky — includes systemd unit!)
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
VER=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/lwangapatrick/zerven/releases/latest | sed 's#.*/v##')
# Debian / Ubuntu:
curl -fsSLO "https://github.com/lwangapatrick/zerven/releases/download/v${VER}/zerven_${VER}_linux_${ARCH}.deb" && sudo apt install "./zerven_${VER}_linux_${ARCH}.deb"
# RHEL / Fedora / Rocky:
curl -fsSLO "https://github.com/lwangapatrick/zerven/releases/download/v${VER}/zerven_${VER}_linux_${ARCH}.rpm" && sudo dnf install "./zerven_${VER}_linux_${ARCH}.rpm"

# Option C: Pre-built static binary tarball from GitHub Releases (macOS/Linux)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
VER=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/lwangapatrick/zerven/releases/latest | sed 's#.*/v##')
curl -fsSL "https://github.com/lwangapatrick/zerven/releases/download/v${VER}/zerven_${VER}_${OS}_${ARCH}.tar.gz" | tar -xz zerven
sudo mv zerven /usr/local/bin/zerven

# Option D: Go toolchain or Nix Flake (zero vendorHash!)
go install github.com/lwangapatrick/zerven/v2@latest
nix run github:lwangapatrick/zerven -- -version

# Option E: From source (runs go vet + race-detector unit tests -> ~/.local/bin/zerven)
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

# 6. Auto-detect Vite / Next.js / Astro / CRA / Angular & generate a FROM scratch Dockerfile + zerven.json
zerven init

# 7. Local & LAN developer HTTPS + live browser auto-reload (-watch) + staging API proxy
zerven trust
zerven ./dist -spa -watch -https -port 3000 -proxy 'strip:/api/=https://api.staging.example.com'

# 8. Linux VM migration & operations: audit nginx.conf -> zerven.json, validate & install systemd unit
zerven from-nginx /etc/nginx/sites-enabled/*.conf -out /etc/zerven/zerven.json
sudo zerven validate -strict -config /etc/zerven/zerven.json
sudo zerven service -config /etc/zerven/zerven.json -addr :443 -out /etc/systemd/system/zerven.service

# 9. Salted 600k-iteration PBKDF2-SHA256 HTTP Basic Auth for staging sites or /admin/ routes
HASH=$(ZERVEN_PASSWORD='change-me' zerven hash-password admin)
zerven ./dist -spa -basic-auth "/admin/=${HASH}" -port 3000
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
`zerven ./preview -config zerven.json -spa=false`. Relative paths inside `zerven.json`
resolve relative to the directory containing `zerven.json`, while explicit CLI flags
use the current working directory. An explicit flag wins regardless of argument order. Passing
`-rewrite` or `-proxy` replaces that entire list with the rules from the command line.

Use the flag names without the dash: `root`, `spa`, `list`, `dotfiles`, `gzip`, `cors`, `header`, `quiet`,
`log-format`, `immutable`, `proxy`, `proxy-strip`, `proxy-timeout`, `lb-strategy`, `lb-health-path`,
`lb-health-interval`, `rewrite`, `basic-auth`, `ip-acl`, `rate`, `burst`, `max-conns`, `max-conns-per-ip`, `metrics`, `trust-proxy`,
`trusted-proxies`, `max-body-bytes`, `env-prefix`, `env-global`, `debug-headers`,
`watch`, `https`, `tls-cert`, `tls-key`, `http-redirect-addr`, `acme-webroot`, and `sites`.
Use string arrays for `immutable`, `proxy`, `rewrite`, `basic-auth`, `ip-acl`, `header`, and `trusted-proxies`, duration strings for
`lb-health-interval` and `proxy-timeout` (default `60s` upstream response-header deadline), ordered global or `/prefix/=` IPv4/IPv6/CIDR access rules (`ip-acl`, e.g. `"/admin/=allow 10.0.0.0/8"`, `"/admin/=deny all"`), optional active stream concurrency caps (`max-conns` site-wide and `max-conns-per-ip` per IPv4 / IPv6 `/64` across HTTP, SSE, and WebSocket streams), listener-level `metrics` (exposing zero-dependency Prometheus `/metrics` including X.509 TLS certificate expiry gauges strictly to loopback or `-basic-auth` callers), listener-level `http-redirect-addr` (e.g. `":80"`) + optional `*os.Root`-confined `acme-webroot` (e.g. `"/var/www/certbot"`, serving strictly `/.well-known/acme-challenge/<base64url-token>` and returning `308 Permanent Redirect` to HTTPS for configured hosts or `421 Misdirected Request` for unknown `Host` headers), and an optional `"sites": { "app.example.com": { ... }, "*.example.com": { ... } }`
map for multi-domain virtual hosting (with deterministic SNI & PEM renewal reloading).
In `-spa` mode, unproxied `/api` and `/api/*` requests return `404` rather than `index.html` so misconfigured API routes fail visibly, while pre-rendered static-export subpages (`/pricing` → `pricing.html`, `/blog` → `blog.html` alongside `blog/*.html`) resolve directly before SPA fallback and receive RAM-cached `-env-prefix` `window.__ENV__` injection across every HTML page; in non-SPA static mode, `zerven` serves a static `/api/` directory normally, resolves extensionless clean `.html` URLs, and automatically serves `/404.html` (with HTTP status `404`, confined inside `*os.Root`) when present. On upstream gateway failures (`502`/`503`/`504`), `zerven` automatically serves `/502.html`, `/503.html`, `/504.html`, or `/50x.html` (when present inside `*os.Root` and browser `Accept` prefers `text/html`, keeping plain-text/JSON responses for API clients). Pass repeatable `-header '[/prefix/=]Header-Name: [value]'` rules (or `"header"` in `zerven.json`) to add or override response headers such as `Content-Security-Policy`, `Permissions-Policy`, or WASM `Cross-Origin-Opener-Policy`/`Cross-Origin-Embedder-Policy` (an empty value like `-header '/embed/=X-Frame-Options:'` suppresses a built-in default header).
Send `SIGHUP` (`systemctl reload zerven`) to swap `zerven.json` atomically while draining in-flight requests on the previous runtime (emitting `systemd` `NOTIFY_SOCKET` `RELOADING=1` → `READY=1` & `WATCHDOG=1` heartbeats), run `zerven service -socket` for zero-capability (`CapabilityBoundingSet=`) `systemd` `LISTEN_FDS` socket activation across `:443` and `:80`, and run `zerven validate -config zerven.json` (`nginx -t` equivalent, including X.509 PEM certificate expiry checks)
to pre-validate edits. Primary listener bind address/port (`-port`, `-addr`) and one-shot commands
(`init`, `trust`, `untrust`, `validate`, `service`, `from-nginx`, `hash-password`,
`-precompress`, `-probe`) remain command-line flags. See **[docs/MIGRATING_FROM_NGINX.md](docs/MIGRATING_FROM_NGINX.md)** for full VM recipes.

### Access logs

`zerven ./dist -log-format json` writes one JSON object per request to stderr.
The path is the original request path before rewrites, without the query string.
The timestamp is the UTC request start time and the duration is in microseconds.

```json
{"ts":"2026-12-29T12:00:00Z","method":"GET","path":"/assets/app.js","status":200,"bytes":14280,"duration_us":184,"client_ip":"127.0.0.1","host":"localhost:3000","note":"br-sidecar"}
```

The default is `-log-format text`. Use `-quiet` to disable access logs in either format.
Startup messages keep their usual text format.

### Reverse proxy, WebSockets & SSE streaming

`-proxy /prefix/=http://host1:port[,unix:/run/app.sock]` turns `zerven` into a single-binary static frontend + backend API gateway with zero external config files:

- **TCP (`http://` / `https://`) & Unix Domain Socket (`unix:/abs/path.sock[:/base]`) Upstreams:** Pool across local or remote TCP backends and local Gunicorn / Uvicorn / Puma / PHP-FPM-HTTP / Node Unix sockets with zero loopback TCP port exposure, configurable `-proxy-timeout` response-header wait windows (default `60s`, e.g. `-proxy-timeout 3m` for long exports/LLM streams), and automatic outbound `Host` + symmetric `Location` redirect rewriting.
- **WebSocket & Protocol Upgrades (`101 Switching Protocols`):** Transparently hijacks and bridges bidirectional WebSocket (`ws://` / `wss://`, including over Unix domain sockets) connections—even with text or `-log-format json` access logging enabled (recording `"status": 101`).
- **Zero-Buffering SSE, Streaming APIs & Automatic JSON Gzip:** Flushes `text/event-stream` and chunked responses immediately (`FlushInterval = -1`) with a `60s` sliding per-chunk write deadline so idle SSE streams stay open indefinitely while stalled zero-window sockets fail cleanly, and transparently `gzip`-compresses eligible `>= 1 KiB` upstream JSON/text responses when `-gzip` is enabled (excluding SSE, WebSockets, pre-encoded payloads, and `Cache-Control: no-transform`).
- **Canonical Front-Door Security & Trusted-Proxy-Gated Headers:** Canonicalizes every request path once at ingress (rejecting `%2F`, `\`, NUL, control bytes, and single/multi-encoded `..` with `400`, and collapsing `//` and `/./` before Basic Auth, rate limiting, rewrites, or proxying), enforces segment-boundary prefix matching across `-basic-auth`, `-proxy`, `-header`, and `-immutable`, strips Basic Auth `Authorization` headers consumed at the `zerven` edge before forwarding upstream, aligns the outbound `Host` header with the upstream target while preserving the client host in `X-Forwarded-Host` and symmetrically rewriting upstream `Location` redirect headers back to the client-facing origin/prefix (`proxy_redirect default`), strips URL-override headers (`X-Original-URL`, `X-Rewrite-URL`, `Forwarded`, `CF-Connecting-IP`) unconditionally, and enforces a **10 MiB default request-body limit** on proxied requests (pass `-max-body-bytes 0` for unlimited streaming, and `-trusted-proxies 127.0.0.1/32,10.0.0.0/8` to trust forwarding headers only from explicit L7 CIDRs).
- **Optional Path-Prefix Stripping (`-proxy-strip` or `strip:`):** Pass `-proxy-strip` globally (or prefix an individual rule with `strip:/api/=https://api.example.com`) to rewrite `/api/users?page=2` → `/users?page=2` upstream (Nginx trailing-slash `proxy_pass` behavior).
- **Active Health Checks, Weighted Canary / `backup` Balancing, `ip-hash` & Safe `502`/`503`/`504` Failover:** Multi-backend pools support `-lb-strategy round-robin` (default, with NGINX Smooth Weighted Round-Robin via `;weight=<1..1000>`), `least-conn` (weight-normalized), or `ip-hash` (weighted IPv4 / IPv6-`/64` ring affinity), standby `;backup` failover nodes (activated strictly when zero primary nodes are healthy), end-to-end `X-Request-Id` correlation (validated or minted at ingress, echoed on responses, forwarded upstream, and logged as `"request_id"`), passive failover on transport errors and HTTP `502`/`503`/`504` strictly on bodyless idempotent requests before any response byte is written (with `max_fails=2` passive hysteresis), and background `-lb-health-path /healthz` probes.

### Live browser reload (`-watch`) & OS-trusted local HTTPS (`-https` + `zerven trust`)

- **`zerven ./docs -watch`** watches the served directory using pure-stdlib file `mtime`/size fingerprinting and injects a RAM-only Server-Sent Events (`/__zerven_reload`) listener into HTML responses (no disk writes, no `fsnotify` dependency), refreshing open browser tabs on save.
- **`zerven trust` + `zerven ./dist -spa -https`** creates a unique per-machine local Root CA (`~/.zerven/ca-cert.pem`, `0600` private key) and installs it into the OS trust store (`zerven untrust` removes it)—so `-https` sessions mint 30-day **ECDSA P-256** leaf certificates in RAM covering `localhost`, `*.localhost`, `127.0.0.1`, `::1`, active LAN Wi-Fi IPs, and configured `"sites"` virtual hosts (including on-demand SNI signing across `SIGHUP` reloads and `308` HTTP→HTTPS redirects when plaintext HTTP is sent to the HTTPS port) for Chrome, Safari, Edge, Brave, and `curl` (note: Firefox uses its own NSS trust database unless `security.enterprise_roots.enabled` is enabled). Inside read-only `FROM scratch` containers, `-https` falls back automatically to an ephemeral RAM-only CA.

---

## 3. Production `FROM scratch` Docker Template for Any SPA

Run **`zerven init`** inside any Vite, Next.js static export, Astro, Create React App, Angular, or static HTML project directory to generate a starter `Dockerfile`, `.dockerignore`, and `zerven.json`—or copy [examples/Dockerfile.spa](examples/Dockerfile.spa) directly:

```dockerfile
FROM ghcr.io/lwangapatrick/zerven:v2.3.0 AS zerven-bin

FROM node:24-alpine AS build-spa
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci
COPY . .
RUN npm run build
COPY --from=zerven-bin /zerven /usr/local/bin/zerven
RUN zerven -precompress /app/dist && chmod -R a+rX /app/dist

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

## 4. Supply-Chain Verification & Reproducible Benchmark Reference Run

`zerven`'s primary case is **operational footprint & supply-chain reduction** (`FROM scratch`, `0` OS packages, `0` third-party Go modules). The table below reports **one single-machine reproducible reference run** on Apple M3 Pro / Docker Desktop 29.10.2 generated via [`./benchmarks/shootout.sh --compare-docker`](benchmarks/shootout.sh) (full methodology, caveats, and reproduction commands in **[benchmarks/REFERENCE_RESULTS.md](benchmarks/REFERENCE_RESULTS.md)**):

| Single-Run Reference Comparison (`zerven v2.3.0`, 2 Jan 2027, Apple M3 Pro, macOS Docker Desktop 29.10.2, identical SPA assets) | `zerven v2.3.0` (`FROM scratch`) | `nginx:alpine` (`1.31.11`) | `caddy:alpine` (`v2.11.9`) |
| :--- | :--- | :--- | :--- |
| **Container image size (including built SPA)** | **`9.17 MB`** | `65.82 MB` (`7.2×`) | `60.23 MB` (`6.6×`) |
| **OS packages / shell / third-party dependencies** | **`0` OS pkgs · `0` `go.mod` deps** | Alpine + `/bin/sh` + C libs | Alpine + `/bin/sh` + Go deps |
| **Container cold-start to first `200 OK`** | `171 ms` (**`49 ms` native binary**) | `187 ms` | **`159 ms`** |
| **Idle container memory (`docker stats`)** | **`6.67 MiB`** | `12.71 MiB` | `15.55 MiB` |
| **Post-load container memory** | `16.23 MiB` | **`13.75 MiB`** | `39.25 MiB` |
| **Small HTML (`/index.html`, `ab -n 20000 -c 64 -k`)** | `34,351 req/s` (`p50=2ms`, `p99=6ms`; **`67,040 req/s` native**) | **`43,347 req/s`** (`p50=1ms`, `p99=4ms`) | `31,470 req/s` (`p50=2ms`, `p99=6ms`) |
| **Pre-compressed JS (`.gz` sidecar, `324 B`)** | `31,755 req/s` (`p50=2ms`, `p99=7ms`; **`65,157 req/s` native**) | **`42,127 req/s`** (`p50=1ms`, `p99=4ms`) | `32,461 req/s` (`p50=2ms`, `p99=6ms`) |

*(Note: Multi-worker C `nginx` wins raw synthetic container single-file `req/s` and post-load RSS; `zerven v2.3.0` matches/beats `caddy:alpine` throughput at `2.4×` lower post-load RAM while delivering a `7.2×` smaller `FROM scratch` image, `1.9×` lower idle RAM, `os.OpenRoot` inode confinement, `StaticAssetCache` hot-bytes caching, front-door `X-Request-Id` correlation, zero shell/`envsubst`, and SPA-native chunk `404` + multi-page runtime env injection.)*

Every official `ghcr.io/lwangapatrick/zerven` multi-arch `FROM scratch` release image carries a cryptographic **SLSA Build Provenance Attestation** verifiable with the GitHub CLI:

```bash
gh attestation verify oci://ghcr.io/lwangapatrick/zerven:latest --owner lwangapatrick
```

Run the reproducible benchmark protocol, race-detector suite, and native Go stdlib fuzzers locally anytime:

```bash
./benchmarks/shootout.sh
go test -race ./...
go test -fuzz=FuzzConvertNginxString -fuzztime=10s .
```

---

## 5. License & Security

- Licensed under the **[Apache License 2.0](LICENSE)**.
- Security policy and vulnerability reporting: **[SECURITY.md](SECURITY.md)**.
- Contribution guidelines: **[CONTRIBUTING.md](CONTRIBUTING.md)**.
