# Example: Local & LAN Mobile Dev (`zerven trust` + Live Reload + Staging Proxy)

Serves a built SPA locally over **trusted HTTP/2 + HTTPS** (unlocking WebAuthn/Passkeys, `navigator.clipboard`, Service Workers, and LAN mobile testing without browser `Not Secure` warnings), refreshes connected browsers automatically via SSE on file save (`-watch`), and proxies `/api/*` to a remote HTTPS staging API with automatic `Host`/SNI alignment:

```bash
# 1. Run once per laptop to trust your personal ~/.zerven Root CA (zero mkcert required)
zerven trust

# 2. Launch with RAM-injected env vars, live reload & trusted local/LAN HTTPS
PUBLIC_API_URL=/api zerven -config examples/local-dev/zerven.json -port 3000
```

---

**Prepared by: Lwanga Nyambare**
