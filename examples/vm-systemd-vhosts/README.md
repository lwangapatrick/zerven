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
4. **Validate & reload routes (`SIGHUP`):**
   ```bash
   sudo zerven validate -config /etc/zerven/zerven.json && sudo systemctl reload zerven
   ```
   *(Note: `zerven service -config ...` automatically emits `systemd` `LoadCredential=` directives for `0600 root:root` Certbot keys; add a 1-line `/etc/letsencrypt/renewal-hooks/deploy/zerven.sh` running `systemctl restart zerven` so PID 1 refreshes credentials on renewal.)*
