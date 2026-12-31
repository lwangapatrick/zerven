# Contributing to `zerven`

Thank you for your interest in contributing to **`zerven`**!

## Core Design Invariant: Zero External Dependencies

`zerven`'s primary guarantee is **Zero Third-Party Go Dependencies + Zero OS (`FROM scratch`)**.

- **`go.mod` must never contain `require` directives**, and `go.sum` must not exist.
- Every feature in core `zerven` must be implemented cleanly using Go's standard library (`CGO_ENABLED=0`).
- `TestZeroDependencyGoModInvariant` in `main_test.go` and our CI pipeline enforce this rule automatically on every pull request.

## Local Development & Testing

Requirements: **Go 1.24+** (latest patched Go release recommended).

```bash
# Run static analysis and race-detector unit tests
make test

# Build local static binary into ./bin/zerven
make build

# Install into ~/.local/bin/zerven
make install
```

## Pull Request Checklist

1. `go vet ./...` passes with zero warnings.
2. `go test -v -race ./...` passes with unit tests covering your change.
3. `go.mod` remains 100% free of `require` statements.
4. Runtime code makes zero assumptions about writable filesystems, `/bin/sh`, `/etc/mime.types`, or root privileges.

## High-Impact Areas for Contributors

- Structured JSON access logging (`-log-format json`) for Loki, Datadog, and CloudWatch
- Optional Prometheus `/metrics` endpoint in pure Go stdlib
- Content-Security-Policy (`CSP`) nonce support for inline `window.__ENV__` injection
- Framework deployment guides (Vite, React Router, Next.js static export, Astro, SvelteKit, Angular)
- Package manager manifests (Homebrew, Nix flake, Winget, AUR)
