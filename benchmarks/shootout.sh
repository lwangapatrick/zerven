#!/usr/bin/env bash
# Reproducible Footprint, Memory & Keep-Alive Throughput Shootout for zerven
# Usage: ./benchmarks/shootout.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TMP_DIR="$(mktemp -d)"
trap 'kill "${ZPID:-}" 2>/dev/null || true; rm -rf "$TMP_DIR"' EXIT

echo "=================================================================="
echo " zerven Reproducible Footprint & Throughput Benchmark"
echo "=================================================================="

# 1. Zero-dependency invariant & static binary build
if grep -q "require" go.mod || [ -f go.sum ]; then
  echo "FAIL: go.mod contains external dependencies" >&2
  exit 1
fi
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$TMP_DIR/zerven" .
BIN_BYTES=$(wc -c < "$TMP_DIR/zerven" | tr -d ' ')
BIN_MB=$(awk "BEGIN { printf \"%.2f\", $BIN_BYTES / 1048576 }")
echo "[1/4] Static binary size : ${BIN_MB} MB (${BIN_BYTES} bytes, 0 external Go modules)"

# 2. Sample SPA bundle + build-time precompression
mkdir -p "$TMP_DIR/dist/assets"
cat <<'EOF' > "$TMP_DIR/dist/index.html"
<!doctype html><html><head><title>Bench</title></head><body><script src="/assets/app.js"></script></body></html>
EOF
python3 -c 'print("export const engine = \"zerven-zero-deps-stdlib\";\n" * 120)' > "$TMP_DIR/dist/assets/app.js"
"$TMP_DIR/zerven" -precompress "$TMP_DIR/dist"

# 3. Boot server & measure idle Resident Set Size (RSS)
"$TMP_DIR/zerven" "$TMP_DIR/dist" -spa -port 18765 -quiet &
ZPID=$!
sleep 1
RSS_KB=$(ps -o rss= -p "$ZPID" | tr -d ' ')
RSS_MB=$(awk "BEGIN { printf \"%.2f\", $RSS_KB / 1024 }")
echo "[2/4] Live idle RAM (RSS): ${RSS_MB} MB (${RSS_KB} KB)"

# 4. Throughput & tail latency (ApacheBench if installed, plus Go microbenchmarks)
if command -v ab >/dev/null 2>&1; then
  echo "[3/4] Running 20,000 keep-alive requests (concurrency=64) via ab..."
  ab -n 20000 -c 64 -k -H 'Accept-Encoding: gzip' 'http://127.0.0.1:18765/assets/app.js' \
    | grep -E 'Requests per second:|Time per request:|50%|99%|100%'
else
  echo "[3/4] 'ab' not found on PATH; skipping ApacheBench step"
fi

echo "[4/4] Running Go stdlib allocation microbenchmarks..."
go test -run='^$' -bench=. -benchmem ./...
