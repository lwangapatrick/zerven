# Migrating From Standalone NGINX to `zerven` (VMs, Bare-Metal & Containers)

`zerven` replaces **standalone NGINX** for static sites, Single-Page Applications (SPAs), and multi-domain `/api/` reverse-proxy gateways—collapsing 45+ lines of fragile `nginx.conf` directives into a single `3.4 MB` zero-dependency binary and ~10 lines of `zerven.json`.

### 10-Second Automated Conversion & Zero-Silent-Drop Audit (`zerven from-nginx`)

`zerven from-nginx` accounts for **every directive** in your NGINX configuration across four explicit states—**`CONVERTED`**, **`CONVERTED WITH DIFFERENCE`**, **`MANUAL REVIEW`**, and **`NOT APPLICABLE`**—and verifies the four counts add up to `100%` of directives found so nothing is ever silently dropped:

```bash
# Audit & generate zerven.json (pass -strict in CI to fail with exit code 2 if any MANUAL REVIEW items exist)
zerven from-nginx -strict -out /etc/zerven/zerven.json /etc/nginx/sites-enabled/*.conf
zerven validate -config /etc/zerven/zerven.json
```

**Flagged for `MANUAL REVIEW` (never silently ignored):** dynamic modules (`load_module`), embedded scripting (`lua_*`, `js_*`, `perl`), `if` / `map` / `geo` control flow, access-control & auth rules (`auth_basic` → use `zerven hash-password` + `"basic-auth"`, `auth_request`, `allow`/`deny`, mTLS), response disk caching (`proxy_cache*`), FastCGI/uWSGI/gRPC (`fastcgi_pass`), sticky upstream sessions (`ip_hash`, `sticky`), custom response/upstream headers, and any unrecognized NGINX directive.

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

    root /var/www/app/dist;
    index index.html;

    # Easy to forget: without this, missing /assets/*.js chunks return 200 HTML!
    location /assets/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
        try_files $uri =404;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }

    # Trailing-slash proxy_pass + WebSocket upgrade + unbuffered SSE boilerplate
    location /api/ {
        limit_req zone=api_limit burst=60 nodelay;
        proxy_pass http://backend_pool/;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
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

### After: Equivalent `/etc/zerven/zerven.json`
```json
{
  "log-format": "json",
  "rate": 30,
  "burst": 60,
  "lb-strategy": "least-conn",
  "sites": {
    "app.example.com": {
      "root": "/var/www/app/dist",
      "spa": true,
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

### What `zerven` Gives You Automatically (Zero Extra Boilerplate)
- **Automatic Certbot TLS Renewal:** `zerven` checks `-tls-cert` / `-tls-key` file modification times and hot-swaps renewed Let's Encrypt PEM files in RAM with **zero downtime and zero Certbot post-renewal hooks**.
- **WebSockets (`101`) & Unbuffered SSE Out of the Box:** No manual `Upgrade` or `proxy_buffering off` headers required.
- **Chunk-Safe `-spa` Routing:** Missing `/assets/*.js`, `/favicon.ico`, or `/sw.js` files return strict `404` instead of `200 OK` HTML.
- **Pre-Compressed `.br` / `.zst` / `.gz` Sidecars:** Run `zerven -precompress /var/www/app/dist` during deploy for zero-CPU static serving without compiling `ngx_brotli`.

---

## 2. Linux VM Deployment & Zero-Downtime Reload (`systemd`)

```bash
# 1. Pre-flight check your configuration (equivalent to 'nginx -t')
zerven validate -config /etc/zerven/zerven.json

# 2. Generate & install a hardened non-root systemd unit (binds :443 via CAP_NET_BIND_SERVICE)
sudo zerven service -config /etc/zerven/zerven.json -addr :443 -out /etc/systemd/system/zerven.service
sudo systemctl daemon-reload
sudo systemctl enable --now zerven

# 3. Zero-downtime configuration reload via SIGHUP (validates before swapping!)
zerven validate -config /etc/zerven/zerven.json && sudo systemctl reload zerven
```

---

## 3. Command Cheat Sheet (`nginx` → `zerven`)

| Common NGINX Operation | `zerven` Equivalent |
| :--- | :--- |
| `nginx -t` | `zerven validate -config /etc/zerven/zerven.json` |
| `systemctl reload nginx` (`SIGHUP`) | `systemctl reload zerven` (`kill -HUP <pid>`) |
| `try_files $uri /index.html;` | `"spa": true` (or `-spa`) |
| `proxy_pass http://127.0.0.1:8000/;` *(strip prefix)* | `"proxy": ["strip:/api/=http://127.0.0.1:8000"]` |
| `proxy_pass http://127.0.0.1:8000;` *(keep prefix)* | `"proxy": ["/api/=http://127.0.0.1:8000"]` |
| `autoindex on;` | `"list": true` (or `-list`) |
| `rewrite ^/old/(.*)$ /new/$1 permanent;` | `"rewrite": ["^/old/(.*)$=/new/$1:301"]` |

---

**Prepared by: Lwanga Nyambare**
