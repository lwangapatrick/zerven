# Security Policy

## Architectural Security Posture

`zerven` is designed specifically for high-compliance, zero-trust container environments:

1. **Zero Third-Party Dependencies:** `go.mod` contains **zero `require` directives** (enforced automatically by `TestZeroDependencyGoModInvariant` and CI). The entire binary is compiled strictly from Go's standard library (`CGO_ENABLED=0`).
2. **Zero Operating System (`FROM scratch`):** Container images contain no OS packages, no `libc`/`musl`, no OpenSSL/zlib C shared libraries, no package manager, and no `/bin/sh`.
3. **Non-Root & Read-Only Filesystem:** Runs by default as unprivileged UID/GID `65532:65532` and performs zero runtime disk writes—including runtime `PUBLIC_*` environment variable injection, which executes purely in memory.
4. **Built-In HTTP Hardening:**
   - Explicit `ReadHeaderTimeout` (`10s`), `MaxHeaderBytes` (`1 MiB`), and `IdleTimeout` (`120s`).
   - O(1) multi-`Range` header cap (`416 Range Not Satisfiable`) mitigating multi-range CPU-exhaustion DoS attacks.
   - Real-path confinement via `filepath.EvalSymlinks` blocking path traversal and intermediate symlink directory escapes.
   - JSON HTML-escaping on runtime environment injection preventing `</script>` XSS breakout.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.0.x` (compiled with latest patched Go toolchain) | Yes |
| `1.x` | No (upgrade to `2.0.x`) |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability`) on this repository. You will receive an acknowledgement within **48 hours** and a coordinated patch & advisory timeline.
