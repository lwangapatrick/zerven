#!/usr/bin/env bash
# Reproducible Footprint, Cold-Start, Memory & Latency Protocol for zerven
# Usage:
#   ./benchmarks/shootout.sh                   # Local zerven protocol + environment record
#   ./benchmarks/shootout.sh --compare-docker  # Like-for-like Docker comparison vs nginx:alpine & caddy:alpine
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

COMPARE_DOCKER=0
if [ "${1:-}" = "--compare-docker" ]; then
  COMPARE_DOCKER=1
fi

RESULTS_DIR="$REPO_ROOT/benchmarks/results"
mkdir -p "$RESULTS_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT_FILE="$RESULTS_DIR/run_${STAMP}.txt"

TMP_DIR="$(mktemp -d)"
cleanup() {
  if [ -f "$TMP_DIR/zerven.pid" ]; then
    kill "$(cat "$TMP_DIR/zerven.pid")" 2>/dev/null || true
  fi
  if [ "$COMPARE_DOCKER" -eq 1 ] && command -v docker >/dev/null 2>&1; then
    docker rm -f zerven-bench nginx-bench caddy-bench >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Verify 0-dependency invariant
if grep -q "require" go.mod || [ -f go.sum ]; then
  echo "FAIL: go.mod contains external dependencies" >&2
  exit 1
fi

CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$TMP_DIR/zerven" .
BIN_BYTES=$(wc -c < "$TMP_DIR/zerven" | tr -d ' ')
BIN_MB=$(awk "BEGIN { printf \"%.2f\", $BIN_BYTES / 1048576 }")

# Build deterministic 3-tier SPA test fixture (Small HTML ~1 KB, Typical JS ~64 KB, Large Asset ~512 KB)
mkdir -p "$TMP_DIR/dist/assets"
cat <<'EOF' > "$TMP_DIR/dist/index.html"
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>zerven benchmark fixture</title></head><body><div id="app">benchmark</div><script type="module" src="/assets/bundle.js"></script></body></html>
EOF
python3 -c 'print("export const row = \"zerven-reproducible-benchmark-payload-line\";\n" * 1024)' > "$TMP_DIR/dist/assets/bundle.js"
python3 -c 'print("0123456789abcdef" * 32768)' > "$TMP_DIR/dist/assets/large.bin"
"$TMP_DIR/zerven" -precompress "$TMP_DIR/dist" >/dev/null

HTML_BYTES=$(wc -c < "$TMP_DIR/dist/index.html" | tr -d ' ')
JS_BYTES=$(wc -c < "$TMP_DIR/dist/assets/bundle.js" | tr -d ' ')
JS_GZ_BYTES=$(wc -c < "$TMP_DIR/dist/assets/bundle.js.gz" | tr -d ' ')
LARGE_BYTES=$(wc -c < "$TMP_DIR/dist/assets/large.bin" | tr -d ' ')

OS_KERNEL="$(uname -sr)"
CPU_INFO="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | xargs || uname -m)"
GO_VER="$(go version)"
GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo 'working-tree')"
ZERVEN_VER="$("$TMP_DIR/zerven" -version)"

{
  echo "========================================================================"
  echo " zerven Reproducible Benchmark & Footprint Report"
  echo "========================================================================"
  echo "Date (UTC)        : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "OS / Kernel       : ${OS_KERNEL}"
  echo "Hardware / CPU    : ${CPU_INFO}"
  echo "Go Toolchain      : ${GO_VER}"
  echo "zerven Build      : ${ZERVEN_VER} (commit ${GIT_SHA})"
  echo "Static Binary     : ${BIN_MB} MB (${BIN_BYTES} bytes, go.mod require lines = 0)"
  echo "Test Workloads    : index.html (${HTML_BYTES} B), bundle.js (${JS_BYTES} B raw / ${JS_GZ_BYTES} B .gz), large.bin (${LARGE_BYTES} B)"
  echo "Network Setup     : loopback 127.0.0.1 (single-host; warm-up discarded)"
  echo "------------------------------------------------------------------------"

  # Measure cold-start time to first HTTP 200 OK
  START_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
  "$TMP_DIR/zerven" "$TMP_DIR/dist" -spa -port 18765 -quiet >/dev/null 2>&1 </dev/null &
  ZPID=$!
  echo "$ZPID" > "$TMP_DIR/zerven.pid"
  until curl -fsS 'http://127.0.0.1:18765/healthz' >/dev/null 2>&1; do :; done
  READY_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
  COLD_MS=$((READY_MS - START_MS))

  IDLE_RSS_KB=$(ps -o rss= -p "$ZPID" | tr -d ' ')
  IDLE_RSS_MB=$(awk "BEGIN { printf \"%.2f\", $IDLE_RSS_KB / 1024 }")
  echo "Cold-Start to 200 : ${COLD_MS} ms"
  echo "Idle Memory (RSS) : ${IDLE_RSS_MB} MB (${IDLE_RSS_KB} KB)"

  if command -v ab >/dev/null 2>&1; then
    AB_VER="$(ab -V 2>&1 | head -n1)"
    echo "Load Generator    : ${AB_VER} (-n 20000 -c 64 -k, after 2,000-req warm-up)"
    echo "------------------------------------------------------------------------"

    run_ab_workload() {
      local label="$1"
      local url="$2"
      local enc="$3"
      # Warm-up (discarded)
      if [ -n "$enc" ]; then
        ab -q -n 2000 -c 32 -k -H "Accept-Encoding: ${enc}" "$url" >/dev/null 2>&1
        OUT="$(ab -n 20000 -c 64 -k -H "Accept-Encoding: ${enc}" "$url" 2>&1)"
      else
        ab -q -n 2000 -c 32 -k "$url" >/dev/null 2>&1
        OUT="$(ab -n 20000 -c 64 -k "$url" 2>&1)"
      fi
      RPS=$(printf '%s\n' "$OUT" | awk '/Requests per second:/ { print $4 }')
      P50=$(printf '%s\n' "$OUT" | awk '$1 == "50%" { print $2 }')
      P95=$(printf '%s\n' "$OUT" | awk '$1 == "95%" { print $2 }')
      P99=$(printf '%s\n' "$OUT" | awk '$1 == "99%" { print $2 }')
      printf "%-32s | %10s req/s | p50=%sms p95=%sms p99=%sms\n" "$label" "$RPS" "$P50" "$P95" "$P99"
    }

    run_ab_workload "1. Small HTML (/index.html)" "http://127.0.0.1:18765/index.html" ""
    run_ab_workload "2. JS Bundle (.gz sidecar)" "http://127.0.0.1:18765/assets/bundle.js" "gzip"
    run_ab_workload "3. Large Asset (512 KB raw)" "http://127.0.0.1:18765/assets/large.bin" ""

    LOAD_RSS_KB=$(ps -o rss= -p "$ZPID" | tr -d ' ')
    LOAD_RSS_MB=$(awk "BEGIN { printf \"%.2f\", $LOAD_RSS_KB / 1024 }")
    echo "Post-Load Memory  : ${LOAD_RSS_MB} MB (${LOAD_RSS_KB} KB)"
  else
    echo "Note: 'ab' (ApacheBench) not found on PATH; skipping HTTP load table."
  fi
  kill "$ZPID" 2>/dev/null || true
  wait "$ZPID" 2>/dev/null || true

  if [ "$COMPARE_DOCKER" -eq 1 ] && command -v docker >/dev/null 2>&1; then
    echo "------------------------------------------------------------------------"
    echo " Like-for-Like Container Comparison (Same SPA Assets, Docker $(docker version --format '{{.Server.Version}}'))"
    echo "------------------------------------------------------------------------"

    # Build 3 minimal Docker images each baking in the EXACT same pre-compressed SPA dist/
    cat <<'DEOF' > "$TMP_DIR/Dockerfile.zerven-app"
FROM zerven:bench-base AS zbin
FROM scratch
COPY --from=zbin /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=zbin /zerven /zerven
COPY dist /srv/www
USER 65532:65532
ENTRYPOINT ["/zerven", "/srv/www", "-spa", "-quiet", "-port", "8080"]
DEOF

    cat <<'NEOF' > "$TMP_DIR/nginx.conf"
worker_processes auto;
events { worker_connections 1024; }
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    sendfile on;
    tcp_nopush on;
    gzip on;
    gzip_static on;
    gzip_http_version 1.0;
    server {
        listen 8080;
        root /usr/share/nginx/html;
        location /healthz { return 200 "ok\n"; }
        location / { try_files $uri $uri/ /index.html; }
    }
}
NEOF
    cat <<'DEOF' > "$TMP_DIR/Dockerfile.nginx-app"
FROM nginx:alpine
COPY nginx.conf /etc/nginx/nginx.conf
COPY dist /usr/share/nginx/html
DEOF

    cat <<'CEOF' > "$TMP_DIR/Caddyfile"
{
    auto_https off
    admin off
}
:8080 {
    root * /srv/www
    respond /healthz "ok" 200
    encode gzip
    try_files {path} /index.html
    file_server {
        precompressed br gzip
    }
}
CEOF
    cat <<'DEOF' > "$TMP_DIR/Dockerfile.caddy-app"
FROM caddy:alpine
COPY Caddyfile /etc/caddy/Caddyfile
COPY dist /srv/www
DEOF

    docker build -q -t zerven:bench-base . >/dev/null
    docker pull -q nginx:alpine >/dev/null
    docker pull -q caddy:alpine >/dev/null
    docker build -q -t zerven-spa:bench -f "$TMP_DIR/Dockerfile.zerven-app" "$TMP_DIR" >/dev/null
    docker build -q -t nginx-spa:bench -f "$TMP_DIR/Dockerfile.nginx-app" "$TMP_DIR" >/dev/null
    docker build -q -t caddy-spa:bench -f "$TMP_DIR/Dockerfile.caddy-app" "$TMP_DIR" >/dev/null

    NGINX_VER="$(docker run --rm --entrypoint nginx nginx:alpine -v 2>&1)"
    CADDY_VER="$(docker run --rm caddy:alpine caddy version 2>&1 | head -n1)"
    echo "Server Versions   :"
    echo "  - zerven        : ${ZERVEN_VER}"
    echo "  - nginx:alpine  : ${NGINX_VER}"
    echo "  - caddy:alpine  : ${CADDY_VER}"
    echo ""
    echo "Container Image Size (including identical built SPA assets):"
    for img in zerven-spa:bench nginx-spa:bench caddy-spa:bench; do
      SZ=$(docker image inspect "$img" --format '{{.Size}}')
      SZ_MB=$(awk "BEGIN { printf \"%.2f\", $SZ / 1048576 }")
      printf "  %-20s : %7s MB (%s bytes)\n" "$img" "$SZ_MB" "$SZ"
    done
    echo ""

    bench_container() {
      local cname="$1"
      local img="$2"
      local port="$3"
      docker rm -f "$cname" >/dev/null 2>&1 || true
      local t0
      t0=$(python3 -c 'import time; print(int(time.time()*1000))')
      docker run -d --name "$cname" -p "127.0.0.1:${port}:8080" "$img" >/dev/null
      local ready=0
      for _ in $(seq 1 200); do
        if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
          ready=1
          break
        fi
        sleep 0.02
      done
      if [ "$ready" -ne 1 ]; then
        echo "ERROR: container $cname ($img) failed readiness check:" >&2
        docker logs "$cname" >&2 || true
        docker rm -f "$cname" >/dev/null 2>&1 || true
        exit 1
      fi
      local t1
      t1=$(python3 -c 'import time; print(int(time.time()*1000))')
      local start_ms=$((t1 - t0))
      local idle_mem
      idle_mem="$(docker stats --no-stream --format '{{.MemUsage}}' "$cname" | awk '{print $1}')"

      echo "--- ${img} (container cold-start to 200: ${start_ms} ms | idle mem: ${idle_mem}) ---"
      if command -v ab >/dev/null 2>&1; then
        run_ab_workload "  Small HTML (/index.html)" "http://127.0.0.1:${port}/index.html" ""
        run_ab_workload "  JS Bundle (.gz sidecar)" "http://127.0.0.1:${port}/assets/bundle.js" "gzip"
        run_ab_workload "  Large Asset (512 KB raw)" "http://127.0.0.1:${port}/assets/large.bin" ""
        local load_mem
        load_mem="$(docker stats --no-stream --format '{{.MemUsage}}' "$cname" | awk '{print $1}')"
        echo "  Post-load container memory: ${load_mem}"
      fi
      docker rm -f "$cname" >/dev/null 2>&1 || true
    }

    bench_container "zerven-bench" "zerven-spa:bench" "18771"
    bench_container "nginx-bench"  "nginx-spa:bench"  "18772"
    bench_container "caddy-bench"  "caddy-spa:bench"  "18773"
    docker rmi -f zerven-spa:bench nginx-spa:bench caddy-spa:bench zerven:bench-base >/dev/null 2>&1 || true
  fi

  echo "------------------------------------------------------------------------"
  echo " Go Stdlib Microbenchmarks (go test -bench=. -benchmem)"
  echo "------------------------------------------------------------------------"
  go test -run='^$' -bench=. -benchmem ./...
} | tee "$REPORT_FILE"

echo ""
echo "Saved raw benchmark report to: $REPORT_FILE"
