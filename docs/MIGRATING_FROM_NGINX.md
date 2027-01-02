# Migrating From Standalone NGINX to `zerven` (VMs, Bare-Metal & Containers)

`zerven` replaces **standalone NGINX** for static sites, Single-Page Applications (SPAs), and multi-domain `/api/` reverse-proxy gateways—collapsing typical `nginx.conf` virtual-host files into a single zero-dependency static binary and a declarative `zerven.json`.

### Automated Conversion & 4-State Directive Audit (`zerven from-nginx`)

`zerven from-nginx` parses your NGINX AST (including nested `include` files such as `sites-enabled/*`, `proxy_params`, and Certbot's `options-ssl-nginx.conf`) and classifies each parsed block header and directive into four explicit states—**`CONVERTED`**, **`CONVERTED WITH DIFFERENCE`**, **`MANUAL REVIEW`**, and **`NOT APPLICABLE`**—comparing the four bucket totals against an independent AST node count:

```bash
# Audit & generate zerven.json (-strict exits with code 2 and writes no file if any MANUAL REVIEW items exist)
zerven from-nginx -strict -out /etc/zerven/zerven.json /etc/nginx/nginx.conf
sudo zerven validate -strict -config /etc/zerven/zerven.json
```

> **What `0 manual-review items` means:** It means no unhandled directives were encountered under the auditor's rules. Always inspect **`CONVERTED WITH DIFFERENCE`** notes (such as single-port primary listener selection, companion `"http-redirect-addr": ":80"` port-80→HTTPS `308` redirect + `"acme-webroot"` translation, `stderr` log destination, Go stdlib TLS 1.2/1.3 cipher defaults, and outbound upstream `Host` alignment) before cutting over live traffic.

**Flagged for `MANUAL REVIEW`:** dynamic modules (`load_module`), embedded scripting (`lua_*`, `*_by_lua_block`, `js_*`, `perl`), `if` / `map` / `geo` / `split_clients` control flow, regex (`~`, `~*`) and `@named` locations, Unix-socket *listeners* (`listen unix:...`; Unix-socket *upstreams* `server unix:/run/app.sock` and `proxy_pass http://unix:/run/app.sock` convert cleanly), incompatible multi-port active listeners, duplicate active `server_name` blocks, external/credential auth rules (`auth_basic` → migrate via `zerven hash-password` + `"basic-auth"`, `auth_request`, mTLS; IP/CIDR `allow`/`deny` rules convert cleanly to `"ip-acl"`), response disk caching (`proxy_cache*`), FastCGI/uWSGI/gRPC (`fastcgi_pass`), cookie/custom-key sticky upstream sessions (`sticky`, `hash`; `ip_hash`, `weight=N`, and `backup` convert cleanly), dynamic `$variable` headers, and any unrecognized NGINX directive.

### Middleware & Custom Logic Boundary

Common middleware (rate limiting, 600k-iteration PBKDF2 Basic Auth, regex rewrites, request-body caps, CORS, security headers, and compression) is built in and configured declaratively. Custom logic runs in your own upstream process over HTTP. `zerven` does not load plugins or run scripts inside the server; if you need Lua-level programmability inside the server, stay on NGINX or OpenResty.

---

## 1. Side-by-Side Rosetta Stone (`nginx.conf` → `zerven.json`)

### Before: Typical Standalone `/etc/nginx/sites-enabled/app.conf`
```nginx
limit_req_zone $binary_remote_addr zone=api_limit:10m rate=30r/s;

upstream backend_pool {
    least_conn;
    server 127.0.0.1:8001;
    server 127.0.0.1:8002;
}

server {
    listen 443 ssl http2;
    server_name app.example.com;

    ssl_certificate     /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;
    client_max_body_size 10m;

    root /var/www/app/dist;
    index index.html;

    location /assets/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
        try_files $uri =404;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /api/ {
        limit_req zone=api_limit burst=60 nodelay;
        proxy_pass http://backend_pool/;
        include proxy_params;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
    }
}

server {
    listen 443 ssl http2;
    server_name docs.example.com;
    ssl_certificate     /etc/letsencrypt/live/docs.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/docs.example.com/privkey.pem;
    root /var/www/docs;
}
```

### After: Generated `/etc/zerven/zerven.json`
```json
{
  "log-format": "json",
  "rate": 30,
  "burst": 60,
  "max-body-bytes": 10485760,
  "lb-strategy": "least-conn",
  "sites": {
    "app.example.com": {
      "root": "/var/www/app/dist",
      "spa": true,
      "immutable": ["/assets/"],
      "tls-cert": "/etc/letsencrypt/live/app.example.com/fullchain.pem",
      "tls-key": "/etc/letsencrypt/live/app.example.com/privkey.pem",
      "proxy": ["strip:/api/=http://127.0.0.1:8001,http://127.0.0.1:8002"]
    },
    "docs.example.com": {
      "root": "/var/www/docs",
      "tls-cert": "/etc/letsencrypt/live/docs.example.com/fullchain.pem",
      "tls-key": "/etc/letsencrypt/live/docs.example.com/privkey.pem"
    }
  }
}
```

---

## 2. Linux VM Deployment, Certbot Keys & `SIGHUP` Reload (`systemd >= 247`)

Certbot creates `/etc/letsencrypt/live/<domain>/privkey.pem` as `0600 root:root` inside `0700` directories. When you generate a `systemd` unit with `zerven service -config /etc/zerven/zerven.json`, `zerven` automatically emits `systemd` **`LoadCredential=`** directives (requires **`systemd >= 247`** — Ubuntu 22.04+, Debian 11+, RHEL 9+) for every configured `tls-cert` and `tls-key` so PID 1 securely hands the PEM credentials to the unprivileged `DynamicUser=yes` service in RAM without running `zerven` as `root` or weakening `/etc/letsencrypt` permissions. Ensure `/etc/zerven/zerven.json` itself is `0644` (`root:root`) and stores only PBKDF2-hashed `"basic-auth"` entries:

```bash
# 1. Pre-flight check your configuration (use sudo when validating root-owned Certbot keys)
sudo zerven validate -config /etc/zerven/zerven.json

# 2. Generate & install hardened non-root systemd unit (DynamicUser=yes + CAP_NET_BIND_SERVICE + LoadCredential=)
sudo zerven service -config /etc/zerven/zerven.json -addr :443 -out /etc/systemd/system/zerven.service
sudo systemctl daemon-reload
sudo systemctl enable --now zerven

#    Or pass -socket to emit zerven.socket + zerven.service using systemd LISTEN_FDS socket activation
#    (binds :443 and optional :80 in PID 1 with zero Linux capabilities — CapabilityBoundingSet= empty — and zero-drop restarts):
#    sudo zerven service -socket -config /etc/zerven/zerven.json -addr :443 -out /etc/systemd/system/zerven.service
#    sudo systemctl daemon-reload && sudo systemctl enable --now zerven.socket

# 3. Reload routes / virtual hosts via SIGHUP (retiring runtime drains in-flight requests for up to 30s;
#    switching between plain HTTP and HTTPS requires 'systemctl restart zerven' to recreate the listener)
sudo zerven validate -config /etc/zerven/zerven.json && sudo systemctl reload zerven

# 4. Certbot renewal hook when using systemd LoadCredential= (so PID 1 refreshes credentials):
printf '#!/bin/sh\nsystemctl restart zerven\n' | sudo tee /etc/letsencrypt/renewal-hooks/deploy/zerven.sh >/dev/null
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/zerven.sh
```

*(Alternative: if the service user has direct read permission on the PEM files via `ssl-cert` group / POSIX ACLs instead of `LoadCredential=`, `zerven` detects file `mtime`/size changes directly and hot-swaps renewed certificates on the next TLS handshake without a restart.)*

---

## 3. Command Cheat Sheet (`nginx` → `zerven`)

| Common NGINX Operation | `zerven` Equivalent |
| :--- | :--- |
| `nginx -t` | `zerven validate -strict -config /etc/zerven/zerven.json` |
| `systemctl reload nginx` (`SIGHUP`) | `systemctl reload zerven` (`kill -HUP <pid>`) |
| `try_files $uri /index.html;` | `"spa": true` (or `-spa`) |
| `proxy_pass http://127.0.0.1:8000/;` *(strip prefix)* | `"proxy": ["strip:/api/=http://127.0.0.1:8000"]` |
| `proxy_pass http://unix:/run/gunicorn.sock:/;` | `"proxy": ["strip:/api/=unix:/run/gunicorn.sock"]` |
| `proxy_pass http://127.0.0.1:8000;` *(keep prefix)* | `"proxy": ["/api/=http://127.0.0.1:8000"]` |
| `proxy_read_timeout 180s;` | `"proxy-timeout": "3m0s"` (or `-proxy-timeout 3m`) |
| `ip_hash;` | `"lb-strategy": "ip-hash"` (or `-lb-strategy ip-hash`) |
| `server 127.0.0.1:8001 weight=9;` / `server 127.0.0.1:8009 backup;` | `"proxy": ["/api/=http://127.0.0.1:8001;weight=9,http://127.0.0.1:8009;backup"]` |
| `allow 10.0.0.0/8; deny all;` | `"ip-acl": ["allow 10.0.0.0/8", "deny all"]` (or `"/admin/=allow ..."`) |
| `limit_conn perip 20;` / `limit_conn perserver 500;` | `"max-conns-per-ip": 20` / `"max-conns": 500` |
| `stub_status;` | `"metrics": true` (or `-metrics`, Prometheus `/metrics`) |
| `error_page 500 502 503 504 /50x.html;` | Automatic `*os.Root`-confined `/50x.html` for HTML browser clients |
| `listen 80; location /.well-known/acme-challenge/ { root /var/www/certbot; } return 301 https://...;` | `"http-redirect-addr": ":80", "acme-webroot": "/var/www/certbot"` |
| `client_max_body_size 10m;` | `"max-body-bytes": 10485760` (or `-max-body-bytes`) |
| `set_real_ip_from 10.0.0.0/8;` | `"trusted-proxies": ["10.0.0.0/8"]` (or `-trusted-proxies`) |
| `autoindex on;` | `"list": true` (or `-list`) |
| `rewrite ^/old/(.*)$ /new/$1 permanent;` | `"rewrite": ["^/old/(.*)$=/new/$1:301"]` |
