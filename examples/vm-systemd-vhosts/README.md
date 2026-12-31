# Example: Linux VM & Bare-Metal Multi-Domain Server (`systemd` + Certbot TLS)

Replaces `/etc/nginx/sites-enabled/*.conf` on an Ubuntu, Debian, or RHEL/Rocky VM with a single `zerven` process hosting multiple virtual-hosted domains on `:443`:

1. **Convert an existing NGINX site (or copy `zerven.json`):**
   ```bash
   zerven from-nginx /etc/nginx/sites-enabled/*.conf -out /etc/zerven/zerven.json
   zerven validate -config /etc/zerven/zerven.json
   ```
2. **Pre-compress SPA assets during deploy (`.gz` + `.br`/`.zst`):**
   ```bash
   zerven -precompress /var/www/app/dist
   ```
3. **Install & start the hardened non-root `systemd` unit (`DynamicUser=yes` + `CAP_NET_BIND_SERVICE`):**
   ```bash
   sudo zerven service -config /etc/zerven/zerven.json -addr :443 -out /etc/systemd/system/zerven.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now zerven
   ```
4. **Zero-downtime route reload (`SIGHUP`):**
   ```bash
   zerven validate -config /etc/zerven/zerven.json && sudo systemctl reload zerven
   ```
   *(Note: Certbot certificate renewals on disk are detected and hot-swapped in RAM automatically—no post-renewal hook required.)*

---

**Prepared by: Lwanga Nyambare**
