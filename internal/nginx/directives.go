package nginx

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/proxy"
)

func auditServerBlock(res *NginxImportResult, sb nginxStmt, upstreams map[string]parsedUpstream, connZones map[string]string, httpDefaults exportedJSONConfig) (sv nginxServerIR, isHTTPSRedirectStub bool, stubACMEWebroot string, stubACMEItemIdx int) {
	sv.listenerKeys = make(map[string]bool)
	sv.tlsCertItemIdx = -1
	sv.tlsKeyItemIdx = -1
	sv.file = sb.File
	sv.line = sb.Line

	if isPurePort80HTTPSRedirectStub(sb.Block) {
		acmeDir, acmeIdx := auditPort80RedirectStubTree(res, sb)
		return sv, true, acmeDir, acmeIdx
	}

	// Inherit HTTP-level `root`, `quiet`, and `proxy-timeout` immediately; TLS certificates are resolved
	// below ONLY after inspecting the server's parsed `listen` directives so plain
	// `listen 80;` blocks never accidentally inherit `tls-cert` and boot HTTPS on port 80!
	sv.cfg.Root = httpDefaults.Root
	sv.cfg.Quiet = httpDefaults.Quiet
	sv.cfg.ProxyTimeout = httpDefaults.ProxyTimeout
	if len(httpDefaults.IPACL) > 0 {
		sv.cfg.IPACL = append([]string(nil), httpDefaults.IPACL...)
	}

	sv.serverItemIdx = len(res.Items)
	res.addItem(sb.File, sb.Line, sb.Args, NginxStatusConverted, "virtual-host", "parsed server block")
	for _, st := range sb.Block {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "server_name":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block on server_name", "nested directive")
				continue
			}
			sv.serverNameFile, sv.serverNameLine = st.File, st.Line
			for _, h := range st.Args[1:] {
				sv.hosts = append(sv.hosts, strings.TrimSpace(h))
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, strings.Join(sv.hosts, ","), "mapped server_name to virtual host")
		case "location":
			auditLocationBlock(res, st, &sv.cfg, upstreams, connZones, &sv)
		default:
			auditCommonDirective(res, st, &sv.cfg, "/", "", upstreams, connZones, &sv)
		}
	}

	for _, ln := range sv.listeners {
		sv.listenerKeys[ln.tupleKey()] = true
		if ln.hasSSL {
			sv.hasSSLListener = true
		}
		if ln.hasDefaultServer {
			sv.hasDefaultServer = true
		}
	}

	if len(sv.listeners) > 0 && !sv.hasSSLListener {
		// Server explicitly listens only on plain HTTP (no `ssl` parameter on any `listen` line).
		// Do NOT attach `tls-cert` / `tls-key`, and flag any explicit server-level `ssl_certificate` as MANUAL REVIEW!
		sv.cfg.TLSCert = ""
		sv.cfg.TLSKey = ""
		if sv.explicitTLSCert != "" && sv.tlsCertItemIdx >= 0 {
			upgradeItemToManualReview(res, sv.tlsCertItemIdx,
				"ssl_certificate configured on plain HTTP server without 'listen ... ssl' — add 'ssl' to listen or remove certificate so port does not switch to HTTPS")
		}
		if sv.explicitTLSKey != "" && sv.tlsKeyItemIdx >= 0 {
			upgradeItemToManualReview(res, sv.tlsKeyItemIdx,
				"ssl_certificate_key configured on plain HTTP server without 'listen ... ssl' — add 'ssl' to listen or remove key")
		}
	} else {
		cert := sv.explicitTLSCert
		if cert == "" {
			cert = httpDefaults.TLSCert
		}
		key := sv.explicitTLSKey
		if key == "" {
			key = httpDefaults.TLSKey
		}
		sv.cfg.TLSCert = cert
		sv.cfg.TLSKey = key
		if (cert == "") != (key == "") {
			idx := sv.tlsCertItemIdx
			if idx < 0 {
				idx = sv.tlsKeyItemIdx
			}
			if idx < 0 {
				idx = sv.serverItemIdx
			}
			upgradeItemToManualReview(res, idx,
				"ssl_certificate and ssl_certificate_key must both be provided together")
		}
		if len(sv.listeners) == 0 {
			if cert != "" && key != "" {
				sv.listenerKeys["*:443+ssl"] = true
				sv.hasSSLListener = true
			} else {
				sv.listenerKeys["*:80+plain"] = true
			}
		}
	}

	return sv, false, "", -1
}

func isHTTPSRedirectReturnStmt(st nginxStmt) bool {
	return st.Block == nil && len(st.Args) >= 3 && st.Args[0] == "return" &&
		(st.Args[1] == "301" || st.Args[1] == "302" || st.Args[1] == "307" || st.Args[1] == "308") &&
		strings.HasPrefix(st.Args[2], "https://")
}

func isPureACMEChallengeLocationBlock(st nginxStmt) bool {
	if st.Block == nil || len(st.Args) < 2 {
		return false
	}
	locPrefix, locMod := parseLocationHeader(st.Args[1:])
	if locMod != "" && locMod != "^~" {
		return false
	}
	if locPrefix != "/.well-known/acme-challenge/" && locPrefix != "/.well-known/acme-challenge" {
		return false
	}
	hasRoot := false
	for _, inner := range st.Block {
		if len(inner.Args) == 0 {
			continue
		}
		if inner.Block != nil {
			return false
		}
		switch inner.Args[0] {
		case "root":
			if len(inner.Args) != 2 || strings.TrimSpace(inner.Args[1]) == "" || strings.Contains(inner.Args[1], "$") {
				return false
			}
			hasRoot = true
		case "default_type", "allow":
			// Standard Certbot / Let's Encrypt ACME challenge snippet directives (`default_type "text/plain";`, `allow all;`).
			if inner.Args[0] == "allow" && (len(inner.Args) != 2 || inner.Args[1] != "all") {
				return false
			}
		case "try_files":
			if !isStrict404TryFiles(inner.Args[1:]) {
				return false
			}
		default:
			return false
		}
	}
	return hasRoot
}

func isPureRootHTTPSRedirectLocationBlock(st nginxStmt) bool {
	if st.Block == nil || len(st.Args) < 2 {
		return false
	}
	locPrefix, locMod := parseLocationHeader(st.Args[1:])
	if locMod != "" || locPrefix != "/" {
		return false
	}
	hasReturn := false
	for _, inner := range st.Block {
		if len(inner.Args) == 0 {
			continue
		}
		if isHTTPSRedirectReturnStmt(inner) {
			hasReturn = true
		} else {
			return false
		}
	}
	return hasReturn
}

func isPurePort80HTTPSRedirectStub(stmts []nginxStmt) bool {
	hasHTTPSReturn := false
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "listen":
			for _, a := range st.Args[1:] {
				if a == "ssl" || a == "quic" || strings.HasPrefix(a, "unix:") {
					return false
				}
			}
			host, port := parseListenHostPort(st.Args[1:])
			if port != "" && port != "80" {
				return false
			}
			if host != "" && host != "*" && host != "0.0.0.0" && host != "::" && host != "[::]" {
				return false
			}
		case "server_name":
			if st.Block != nil {
				return false
			}
		case "access_log", "error_log", "server_tokens":
			if st.Block != nil {
				return false
			}
		case "return":
			if st.Block != nil {
				return false
			}
			if isHTTPSRedirectReturnStmt(st) {
				hasHTTPSReturn = true
			} else if len(st.Args) == 2 && st.Args[1] == "404" {
				// Certbot appends `return 404; # managed by Certbot` after `if ($host = ...) { return 301 https://...; }`
			} else {
				return false
			}
		case "location":
			if isPureACMEChallengeLocationBlock(st) {
				continue
			}
			if isPureRootHTTPSRedirectLocationBlock(st) {
				hasHTTPSReturn = true
				continue
			}
			return false
		case "if":
			// Only accept Certbot's `if ($host = <domain>) { return 301 https://...; }` check.
			if len(st.Block) == 0 || !strings.Contains(strings.Join(st.Args[1:], " "), "$host") {
				return false
			}
			for _, inner := range st.Block {
				if isHTTPSRedirectReturnStmt(inner) {
					hasHTTPSReturn = true
				} else {
					return false
				}
			}
		default:
			return false
		}
	}
	return hasHTTPSReturn
}

func auditLocationBlock(res *NginxImportResult, locStmt nginxStmt, cfg *exportedJSONConfig, upstreams map[string]parsedUpstream, connZones map[string]string, sv *nginxServerIR) {
	locPrefix, locMod := parseLocationHeader(locStmt.Args[1:])
	if locPrefix == "" || locStmt.Block == nil {
		auditManualSubtree(res, locStmt, "malformed location block", "child directive inside malformed location block")
		return
	}
	if strings.HasPrefix(locPrefix, "@") {
		auditManualSubtree(res, locStmt,
			fmt.Sprintf("named internal location %q has no zerven equivalent", locPrefix),
			fmt.Sprintf("child directive inside named location %q requires manual migration", locPrefix))
		return
	}
	if locMod == "~" || locMod == "~*" {
		auditManualSubtree(res, locStmt,
			fmt.Sprintf("regex location %q (%s) cannot be translated safely without human review (zerven matches prefix locations + RE2 rewrites)", locPrefix, locMod),
			fmt.Sprintf("child directive inside regex location %q requires manual migration", locPrefix))
		return
	}
	if locMod == "=" {
		res.addItem(locStmt.File, locStmt.Line, locStmt.Args, NginxStatusConvertedWithDiff, locPrefix,
			"NGINX exact-match ('location =') evaluated inside prefix/rewrite model — verify route precedence if prefixes overlap")
	} else {
		res.addItem(locStmt.File, locStmt.Line, locStmt.Args, NginxStatusConverted, locPrefix, "parsed prefix location block")
	}
	for _, lst := range locStmt.Block {
		if len(lst.Args) == 0 {
			continue
		}
		if lst.Args[0] == "location" {
			auditLocationBlock(res, lst, cfg, upstreams, connZones, sv)
			continue
		}
		auditCommonDirective(res, lst, cfg, locPrefix, locMod, upstreams, connZones, sv)
	}
}

func parseListenHostPort(args []string) (host, port string) {
	if len(args) == 0 {
		return "", ""
	}
	first := strings.TrimSpace(args[0])
	if strings.HasPrefix(first, "unix:") {
		return first, ""
	}
	if strings.HasPrefix(first, "[") {
		if h, p, err := net.SplitHostPort(first); err == nil {
			return "[" + h + "]", p
		}
		return first, ""
	}
	if strings.Contains(first, ":") {
		if h, p, err := net.SplitHostPort(first); err == nil {
			return h, p
		}
	}
	if _, err := strconv.Atoi(first); err == nil {
		return "*", first
	}
	return first, ""
}

func auditListenDirective(res *NginxImportResult, st nginxStmt, sv *nginxServerIR) {
	if len(st.Args) < 2 {
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed listen directive")
		return
	}
	if strings.HasPrefix(st.Args[1], "unix:") {
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("Unix domain socket listener %q is not supported by zerven TCP listener", st.Args[1]))
		return
	}
	hasDefaultServer := false
	hasSSL := false
	for _, a := range st.Args[1:] {
		if a == "quic" || strings.Contains(a, "http3") {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "HTTP/3 QUIC listener is not supported in Go stdlib net/http (HTTP/1.1 & HTTP/2 only)")
			return
		}
		if a == "proxy_protocol" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "PROXY protocol listener framing is not supported by zerven")
			return
		}
		if a == "ssl" {
			hasSSL = true
		}
		if a == "default_server" || a == "default" {
			hasDefaultServer = true
		}
	}
	host, port := parseListenHostPort(st.Args[1:])
	if port == "" {
		if hasSSL {
			port = "443"
		} else {
			port = "80"
		}
	}
	nonWildcardHost := host != "" && host != "*" && host != "0.0.0.0" && host != "::" && host != "[::]"
	bindScope := "*"
	if nonWildcardHost {
		bindScope = strings.ToLower(host)
	}
	modeTag := "plain"
	if hasSSL {
		modeTag = "ssl"
	}

	itemIdx := len(res.Items)
	if sv != nil {
		sv.listeners = append(sv.listeners, nginxListenerIR{
			bindScope:        bindScope,
			port:             port,
			hasSSL:           hasSSL,
			hasDefaultServer: hasDefaultServer,
			itemIdx:          itemIdx,
		})
	}

	// Never silently infer TLS from port 443 when `ssl` is omitted in NGINX!
	if port == "443" && !hasSSL {
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, ":443",
			"listen on port 443 without 'ssl' serves plain HTTP in NGINX — add 'ssl' explicitly or confirm plain-HTTP intent manually")
		return
	}
	if nonWildcardHost {
		targetAddr := net.JoinHostPort(strings.Trim(host, "[]"), port)
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("-addr %s", targetAddr),
			fmt.Sprintf("interface-specific bind address %q is not stored in zerven.json — pass '-addr %s' (or systemd ExecStart -addr) to preserve bind scope", host, targetAddr))
		return
	}
	if hasDefaultServer {
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf(":%s", port),
			"default_server catch-all semantics differ: when named 'sites' are configured without a top-level root/proxy, zerven returns 421 Misdirected Request for unknown Host headers")
		return
	}
	target := ":" + port
	res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, target,
		fmt.Sprintf("listener (%s, %s) is selected via '-addr %s' or systemd ExecStart rather than zerven.json", target, modeTag, target))
}

func auditCommonDirective(res *NginxImportResult, st nginxStmt, cfg *exportedJSONConfig, locPrefix, locMod string, upstreams map[string]parsedUpstream, connZones map[string]string, sv *nginxServerIR) {
	if len(st.Args) == 0 {
		return
	}
	name := st.Args[0]

	if name == "if" {
		auditManualSubtree(res, st,
			"NGINX 'if (...)' conditional block has subtle side effects and no declarative zerven equivalent — translate intent manually",
			"directive inside NGINX 'if (...)' block requires manual migration")
		return
	}
	if strings.Contains(name, "_by_lua") || strings.HasPrefix(name, "lua_") || strings.HasPrefix(name, "js_") || strings.HasPrefix(name, "perl") {
		auditManualSubtree(res, st,
			fmt.Sprintf("embedded scripting directive %q (Lua/njs/Perl) cannot be translated declaratively", name),
			"directive inside embedded scripting block")
		return
	}
	if st.Block != nil {
		auditManualSubtree(res, st,
			fmt.Sprintf("unrecognized block directive %q — flagged so no nested behaviour is silently dropped", name),
			fmt.Sprintf("child directive inside unrecognized block %q", name))
		return
	}

	if strings.HasPrefix(name, "fastcgi_") || strings.HasPrefix(name, "uwsgi_") || strings.HasPrefix(name, "scgi_") || strings.HasPrefix(name, "grpc_") {
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("%q requires an HTTP upstream adapter (zerven proxies HTTP/1.1, HTTP/2, WebSocket & SSE, not FastCGI/uWSGI/gRPC)", name))
		return
	}
	if strings.HasPrefix(name, "proxy_cache") {
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("upstream response caching directive %q has no zerven equivalent — stale or private cache semantics require human decision", name))
		return
	}

	switch name {
	case "listen":
		auditListenDirective(res, st, sv)

	case "root":
		if cfg != nil && len(st.Args) >= 2 && locPrefix == "/" && locMod == "" {
			cfg.Root = st.Args[1]
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("root=%q", cfg.Root), "static document root")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("per-location root inside %q maps to <root>%s... in NGINX and cannot be promoted safely to site-wide root", locPrefix, locPrefix))
		}

	case "alias":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"NGINX 'alias' path remapping differs from 'root' and requires manual directory/rewrite layout review")

	case "index":
		onlyHTML := true
		for _, idx := range st.Args[1:] {
			if idx != "index.html" && idx != "index.htm" {
				onlyHTML = false
			}
		}
		if onlyHTML {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "zerven resolves index.html automatically")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "non-HTML index file (e.g. index.php) is not served automatically by zerven")
		}

	case "autoindex":
		if cfg != nil && len(st.Args) >= 2 && st.Args[1] == "on" && locPrefix == "/" {
			cfg.List = true
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "list=true", "enabled HTML directory listing")
		} else if len(st.Args) >= 2 && st.Args[1] == "off" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "directory listing is disabled by default in zerven")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "per-subpath autoindex toggle is global per site in zerven")
		}

	case "gzip":
		if cfg != nil && len(st.Args) >= 2 && st.Args[1] == "off" {
			f := false
			cfg.Gzip = &f
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "gzip=false", "disabled response compression for site")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip=true",
				"zerven enables pooled gzip + .br/.zst/.gz sidecar serving by default")
		}

	case "gzip_types", "gzip_min_length", "gzip_vary", "gzip_proxied", "gzip_comp_level":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip",
			"zerven uses built-in compressible MIME types (>= 1 KB) and pre-compressed sidecars")

	case "ssl_certificate":
		if cfg != nil && len(st.Args) >= 2 {
			if sv != nil {
				sv.explicitTLSCert = st.Args[1]
				sv.tlsCertItemIdx = len(res.Items)
			} else {
				cfg.TLSCert = st.Args[1]
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("tls-cert=%q", st.Args[1]),
				"zerven reloads renewed PEM files on mtime/size change (or via systemd LoadCredential + restart hook when keys are root-only)")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed ssl_certificate directive")
		}

	case "ssl_certificate_key":
		if cfg != nil && len(st.Args) >= 2 {
			if sv != nil {
				sv.explicitTLSKey = st.Args[1]
				sv.tlsKeyItemIdx = len(res.Items)
			} else {
				cfg.TLSKey = st.Args[1]
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("tls-key=%q", st.Args[1]),
				"paired TLS private key (use 'zerven service -config ...' for LoadCredential access to 0600 root-owned Certbot keys)")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed ssl_certificate_key directive")
		}

	case "ssl_protocols", "ssl_prefer_server_ciphers", "ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets", "ssl_ciphers", "ssl_dhparam":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "TLS 1.2/1.3",
			"policy difference: Go crypto/tls enforces modern ECDHE TLS 1.2 & TLS 1.3 cipher suites automatically and ignores custom OpenSSL cipher strings/DH params; verify if strict cipher pinning is required")

	case "ssl_stapling", "ssl_stapling_verify", "ssl_trusted_certificate":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("custom TLS staple/trust directive %q is not configurable in zerven.json — confirm Go stdlib TLS defaults meet compliance needs", name))

	case "ssl_verify_client", "ssl_client_certificate":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"mTLS client-certificate authentication is not built into zerven — terminate mTLS at your edge proxy")

	case "try_files":
		if cfg != nil && slicesContainsIndexFallback(st.Args[1:]) {
			cfg.SPA = true
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "spa=true",
				"enabled SPA fallback to /index.html with strict 404 on missing static assets (.js, .css, .ico, /assets/*)")
		} else if isStrict404TryFiles(st.Args[1:]) {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "strict-404",
				"strict 404 on missing files is zerven's default static behaviour")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"custom try_files fallback chain (non-index.html target) requires manual review")
		}

	case "limit_req":
		if cfg != nil {
			if b := extractBurstArg(st.Args[1:]); b > 0 {
				if b > cfg.Burst {
					cfg.Burst = b
				}
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("burst=%d", b),
					"mapped burst allowance to site-wide per-IP token bucket (nodelay/delay queue & per-location zone semantics differ from NGINX)")
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "rate",
			"uses site-wide per-IP token-bucket rate limit from limit_req_zone")

	case "limit_conn":
		if cfg != nil && len(st.Args) == 3 {
			zoneName := strings.TrimSpace(st.Args[1])
			nConns, nErr := strconv.Atoi(strings.TrimSpace(st.Args[2]))
			keyExpr := connZones[zoneName]
			if nErr == nil && nConns > 0 && keyExpr != "" {
				if keyExpr == "$server_name" {
					if nConns > cfg.MaxConns {
						cfg.MaxConns = nConns
					}
					res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("max-conns=%d", nConns),
						"mapped $server_name limit_conn to site-wide active stream concurrency cap ('max-conns')")
				} else {
					if nConns > cfg.MaxConnsPerIP {
						cfg.MaxConnsPerIP = nConns
					}
					res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("max-conns-per-ip=%d", nConns),
						"mapped per-client limit_conn to IPv4 / IPv6-/64 active stream concurrency cap ('max-conns-per-ip')")
				}
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"limit_conn references an undeclared or unsupported limit_conn_zone — configure 'max-conns' / 'max-conns-per-ip' manually")

	case "limit_conn_status", "limit_req_status":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "429/503",
			"zerven returns 429 Too Many Requests for per-IP rate/connection caps and 503 Service Unavailable for site-wide max-conns")

	case "open_file_cache", "open_file_cache_valid", "open_file_cache_min_uses", "open_file_cache_errors":
		res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "StaticAssetCache",
			"zerven maintains a built-in *os.Root metadata, sidecar, ETag & hot-bytes RAM cache with instant timestamp invalidation")

	case "stub_status":
		if cfg != nil && (len(st.Args) == 1 || (len(st.Args) == 2 && st.Args[1] == "on")) {
			cfg.Metrics = true
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "metrics=true",
				"enabled zero-dependency Prometheus /metrics endpoint (restricted to loopback or -basic-auth) in place of NGINX stub_status")
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "unrecognized stub_status syntax")

	case "proxy_next_upstream":
		hasNonIdempotent := false
		for _, a := range st.Args[1:] {
			if a == "non_idempotent" {
				hasNonIdempotent = true
			}
		}
		if hasNonIdempotent {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"proxy_next_upstream 'non_idempotent' retries POST/mutating requests — zerven restricts automatic failover to bodyless idempotent GET/HEAD/OPTIONS")
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "idempotent-retry",
			"zerven retries bodyless idempotent GET/HEAD/OPTIONS requests on transport errors and HTTP 502/503/504 with max_fails=2 passive hysteresis")

	case "proxy_next_upstream_tries", "proxy_next_upstream_timeout":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "idempotent-retry",
			"zerven bounds failover attempts to at most once per configured backend within proxy-timeout")

	case "rewrite":
		if cfg != nil {
			if rule, ambiguous := convertNginxRewrite(st.Args[1:]); !ambiguous && rule != "" {
				cfg.Rewrite = append(cfg.Rewrite, rule)
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("rewrite=%q", rule), "translated regex rewrite rule")
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"ambiguous or flag-dependent rewrite rule — verify capture groups and ordering manually")

	case "return":
		if cfg != nil && locPrefix != "/" && !strings.ContainsAny(locPrefix, "$()*+?[]") && len(st.Args) >= 3 &&
			(st.Args[1] == "301" || st.Args[1] == "302" || st.Args[1] == "307" || st.Args[1] == "308") &&
			!strings.Contains(st.Args[2], "$") {
			quoted := regexp.QuoteMeta(locPrefix)
			if locMod == "=" {
				rule := fmt.Sprintf("^%s$=%s:%s", quoted, st.Args[2], st.Args[1])
				cfg.Rewrite = append(cfg.Rewrite, rule)
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("rewrite=%q", rule), "translated exact-location static redirect return")
				return
			}
			rule := fmt.Sprintf("^%s.*$=%s:%s", quoted, st.Args[2], st.Args[1])
			cfg.Rewrite = append(cfg.Rewrite, rule)
			status := NginxStatusConverted
			note := "translated prefix-location static redirect return"
			if !strings.HasSuffix(locPrefix, "/") {
				status = NginxStatusConvertedWithDiff
				note = "translated NGINX non-slash prefix redirect (matches " + locPrefix + "* string prefix; add trailing '/' if segment boundary intended)"
			}
			res.addItem(st.File, st.Line, st.Args, status, fmt.Sprintf("rewrite=%q", rule), note)
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"NGINX 'return' directive (custom status body or dynamic $variable redirect) requires manual decision")

	case "proxy_pass":
		if cfg == nil || len(st.Args) < 2 {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed proxy_pass directive")
			return
		}
		pRule, failReason := convertProxyPass(locPrefix, st.Args[1], upstreams)
		if failReason != "" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", failReason)
			return
		}
		cfg.Proxy = append(cfg.Proxy, pRule)
		res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("proxy=%q", pRule),
			"confirm upstream address & WebSocket/SSE expectations")

	case "proxy_http_version":
		res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "zerven uses HTTP/1.1 & HTTP/2 upstream pooling automatically")

	case "proxy_buffering", "proxy_request_buffering":
		if len(st.Args) >= 2 && st.Args[1] == "off" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "zerven flushes SSE & streaming responses immediately (FlushInterval = -1)")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "", "zerven streams proxied responses unbuffered rather than buffering to temp disk files")
		}

	case "proxy_set_header":
		if len(st.Args) >= 2 && isBuiltinProxyHeader(st.Args[1]) {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, st.Args[1],
				fmt.Sprintf("zerven sets %s automatically (outbound Host aligns to upstream target while client Host is preserved in X-Forwarded-Host, and X-Real-IP / X-Forwarded-For are set safely)", st.Args[1]))
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"custom upstream header injection has no zerven.json equivalent — verify if backend requires this header")
		}

	case "proxy_redirect":
		if len(st.Args) == 2 && st.Args[1] == "default" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
				"zerven rewrites upstream Location headers matching proxy target URLs automatically")
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"custom or disabled proxy_redirect rule requires manual verification against zerven's default Location rewriting")

	case "proxy_read_timeout":
		if cfg != nil && len(st.Args) == 2 {
			if dur, ok := parseNginxDuration(st.Args[1]); ok && dur > 0 {
				mergeMaxDurationString(&cfg.ProxyTimeout, dur)
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("proxy-timeout=%q", dur.String()),
					"translated to site 'proxy-timeout' upstream response-header deadline; active response body chunks use 60s sliding idle deadlines")
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"could not parse proxy_read_timeout duration — configure 'proxy-timeout' manually")

	case "proxy_send_timeout", "proxy_connect_timeout":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "",
			"zerven uses 5s dial timeout & 60s sliding per-chunk write deadlines on proxied streams; verify if custom connect/send timeout enforcement is required")

	case "add_header", "expires":
		joined := strings.ToLower(strings.Join(st.Args[1:], " "))
		isExpiresOneYear := name == "expires" && len(st.Args) >= 2 && (strings.EqualFold(st.Args[1], "max") || strings.EqualFold(st.Args[1], "1y") || strings.EqualFold(st.Args[1], "365d"))
		isCacheControlHeader := name == "add_header" && len(st.Args) >= 3 && strings.EqualFold(strings.TrimSpace(st.Args[1]), "Cache-Control")
		isCacheImmutable := isCacheControlHeader && (strings.Contains(joined, "immutable") || strings.Contains(joined, "max-age=31536000"))
		if cfg != nil && locPrefix != "/" && (isExpiresOneYear || isCacheImmutable) {
			imm := ensureTrailingSlash(locPrefix)
			cfg.Immutable = appendUniqueStr(cfg.Immutable, imm)
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("immutable=%q", imm), "mapped 1-year immutable asset prefix")
			return
		}
		if name == "add_header" && cfg != nil && (len(st.Args) == 3 || (len(st.Args) == 4 && st.Args[3] == "always")) &&
			!strings.Contains(st.Args[1], "$") && !strings.Contains(st.Args[2], "$") {
			canonName, normVal, hErr := httpx.ValidateAndNormalizeHeaderPair(st.Args[1] + ": " + st.Args[2])
			if hErr == nil && normVal != "" {
				rule := canonName + ": " + normVal
				prefixValid := true
				if locPrefix != "" && locPrefix != "/" {
					if rp, pErr := ingress.ParseRoutePrefix(locPrefix); pErr == nil {
						rule = rp.Clean() + "/=" + rule
					} else {
						prefixValid = false
					}
				}
				if prefixValid {
					cfg.Header = appendUniqueStr(cfg.Header, rule)
					res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("header=%q", rule),
						"translated response header rule (verify status-code scope vs NGINX non-'always' add_header inheritance)")
					return
				}
			}
		}
		if name == "add_header" && len(st.Args) >= 2 && isBuiltinSecurityHeader(st.Args[1]) {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, st.Args[1],
				"zerven emits baseline security headers automatically; spot-check exact header value if customized")
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"custom response header / cache expiry rule contains dynamic variables or unsupported header name — review manually")

	case "access_log":
		if cfg != nil && len(st.Args) >= 2 && st.Args[1] == "off" {
			cfg.Quiet = true
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "quiet=true", "disabled access logs")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, `log-format="json"`,
				"zerven writes access logs to stderr instead of custom file paths")
		}

	case "error_log", "log_not_found":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "stderr", "errors and 404 status codes are recorded on stderr access logs")

	case "auth_basic", "auth_basic_user_file":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "basic-auth",
			"do NOT drop authentication: generate PBKDF2 hashes with 'zerven hash-password <user>' and add to \"basic-auth\" in zerven.json")

	case "allow", "deny":
		if cfg != nil && len(st.Args) == 2 {
			if locPrefix != "/" && (locMod == "=" || !strings.HasSuffix(locPrefix, "/")) {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
					fmt.Sprintf("NGINX %q inside non-slash or exact location %q has string-prefix/exact semantics whereas zerven '/prefix/=' matches path segments — add a trailing '/' (%q) or review sibling paths manually",
						name, locPrefix, ensureTrailingSlash(locPrefix)))
				return
			}
			target := strings.TrimSpace(st.Args[1])
			if !strings.HasPrefix(strings.ToLower(target), "unix:") {
				rule := name + " " + target
				prefixOK := true
				if locPrefix != "" && locPrefix != "/" {
					if rp, pErr := ingress.ParseRoutePrefix(locPrefix); pErr == nil {
						rule = rp.Clean() + "/=" + rule
					} else {
						prefixOK = false
					}
				}
				if prefixOK {
					if _, aclErr := ingress.ParseIPAccessControl([]string{rule}); aclErr == nil {
						// In NGINX, a server block's own allow/deny list replaces (rather than appends to) http-level allow/deny rules.
						if sv != nil && locPrefix == "/" && locMod == "" && !sv.sawServerIPACL {
							var scopedOnly []string
							for _, existing := range cfg.IPACL {
								if strings.HasPrefix(existing, "/") {
									scopedOnly = append(scopedOnly, existing)
								}
							}
							cfg.IPACL = scopedOnly
							sv.sawServerIPACL = true
						}
						cfg.IPACL = append(cfg.IPACL, rule)
						res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("ip-acl=%q", rule),
							"translated ordered IPv4/IPv6/CIDR access rule (evaluated against resolved ClientIdentity honoring trusted-proxies)")
						return
					}
				}
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("unsupported %q target (zerven supports IPv4, IPv6, CIDR, or 'all')", name))

	case "auth_request", "satisfy":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("access-control directive %q is NOT translated — enforce subrequest/combined auth at your upstream API before switching", name))

	case "client_max_body_size":
		if cfg != nil && len(st.Args) >= 2 {
			if nBytes, ok := parseNginxByteSize(st.Args[1]); ok {
				mergeServerMaxBodyOverride(&cfg.MaxBodyBytes, nBytes)
				status := NginxStatusConverted
				note := "enforced request body size cap on reverse-proxied requests"
				if locPrefix != "/" {
					status = NginxStatusConvertedWithDiff
					note = "mapped location client_max_body_size into site-wide max-body-bytes (widest route cap in server block wins)"
				}
				res.addItem(st.File, st.Line, st.Args, status, fmt.Sprintf("max-body-bytes=%d", nBytes), note)
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"could not parse client_max_body_size — configure 'max-body-bytes' manually")

	case "error_page":
		if len(st.Args) == 3 && st.Args[1] == "404" && st.Args[2] == "/404.html" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "/404.html",
				"zerven serves /404.html with HTTP 404 automatically in non-SPA static mode (or /index.html in -spa mode)")
			return
		}
		if isSupported50xErrorPageDirective(st.Args[1:]) {
			target := st.Args[len(st.Args)-1]
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, target,
				"zerven serves *os.Root-confined /50x.html (/502.html, /503.html, /504.html) automatically on upstream gateway failures when browser Accept prefers text/html")
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"custom error_page template is not configurable (zerven serves /404.html in static mode, /50x.html on gateway errors for HTML clients, or /index.html in -spa mode)")

	case "server_tokens", "charset":
		res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "handled automatically by zerven defaults")

	default:
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("unrecognized NGINX directive %q — flagged by default so no behaviour is silently dropped", name))
	}
}

func parseNginxByteSize(raw string) (int64, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, false
	}
	if s == "0" {
		return 0, true
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 'k':
		mult = 1024
		s = s[:len(s)-1]
	case 'm':
		mult = 1024 * 1024
		s = s[:len(s)-1]
	case 'g':
		mult = 1024 * 1024 * 1024
		s = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	if n > 0 && mult > (1<<62)/n {
		return 0, false
	}
	return n * mult, true
}

func isBuiltinProxyHeader(hdr string) bool {
	switch strings.ToLower(strings.TrimSpace(hdr)) {
	case "host", "x-real-ip", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "upgrade", "connection":
		return true
	}
	return false
}

func isBuiltinSecurityHeader(hdr string) bool {
	switch strings.ToLower(strings.TrimSpace(hdr)) {
	case "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "strict-transport-security":
		return true
	}
	return false
}

func isSupported50xErrorPageDirective(args []string) bool {
	if len(args) < 2 {
		return false
	}
	target := args[len(args)-1]
	switch target {
	case "/50x.html", "/502.html", "/503.html", "/504.html":
	default:
		return false
	}
	has5xx := false
	for _, code := range args[:len(args)-1] {
		switch code {
		case "500", "502", "503", "504":
			has5xx = true
		default:
			return false
		}
	}
	return has5xx
}

func isStrict404TryFiles(args []string) bool {
	if len(args) == 0 {
		return false
	}
	return args[len(args)-1] == "=404"
}

func parseLocationHeader(args []string) (prefix, modifier string) {
	if len(args) == 1 {
		return args[0], ""
	}
	if len(args) >= 2 {
		return args[1], args[0]
	}
	return "", ""
}

func slicesContainsIndexFallback(args []string) bool {
	if len(args) == 0 {
		return false
	}
	last := args[len(args)-1]
	return strings.HasSuffix(last, "/index.html") || last == "index.html"
}

func extractBurstArg(args []string) int {
	for _, a := range args {
		if strings.HasPrefix(a, "burst=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "burst=")); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func parseNginxRate(raw string) float64 {
	if strings.HasSuffix(raw, "r/s") {
		if v, err := strconv.ParseFloat(strings.TrimSuffix(raw, "r/s"), 64); err == nil {
			return v
		}
	}
	if strings.HasSuffix(raw, "r/m") {
		if v, err := strconv.ParseFloat(strings.TrimSuffix(raw, "r/m"), 64); err == nil {
			return v / 60.0
		}
	}
	return 0
}

func convertNginxRewrite(args []string) (rule string, ambiguous bool) {
	if len(args) < 2 {
		return "", true
	}
	regex, replacement := args[0], args[1]
	if strings.Contains(replacement, "$host") || strings.Contains(replacement, "$scheme") || strings.Contains(replacement, "$request_uri") {
		return "", true
	}
	codeSuffix := ""
	if len(args) >= 3 {
		switch args[2] {
		case "permanent":
			codeSuffix = ":301"
		case "redirect":
			codeSuffix = ":302"
		case "last", "break":
			codeSuffix = ""
		default:
			return "", true
		}
	}
	return regex + "=" + replacement + codeSuffix, false
}

func parseNginxDuration(raw string) (time.Duration, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		if secs <= 0 || secs > 86400*365 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(s, "d"), 10, 64)
		if err != nil || days <= 0 || days > 365 {
			return 0, false
		}
		return time.Duration(days) * 24 * time.Hour, true
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

func mergeMaxDurationString(dst *string, next time.Duration) {
	if next <= 0 {
		return
	}
	if *dst != "" {
		if prev, err := time.ParseDuration(*dst); err == nil && prev >= next {
			return
		}
	}
	*dst = next.String()
}

func convertProxyPass(locPrefix, rawTarget string, upstreams map[string]parsedUpstream) (rule, failReason string) {
	if strings.Contains(rawTarget, "$") {
		return "", fmt.Sprintf("dynamic variable proxy_pass %q in location %q requires manual routing decision", rawTarget, locPrefix)
	}
	if strings.HasPrefix(rawTarget, "http://unix:") {
		rest := strings.TrimPrefix(rawTarget, "http://unix:")
		rawURI := ""
		if colonIdx := strings.IndexByte(rest, ':'); colonIdx >= 0 {
			rawURI = rest[colonIdx+1:]
		}
		parsedUnix, uErr := proxy.ParseUpstreamTarget(rawTarget, 0)
		if uErr != nil || parsedUnix.HasQuery {
			return "", fmt.Sprintf("invalid Unix domain socket proxy_pass %q", rawTarget)
		}
		hasReplacementURI := rawURI != "" && locPrefix != "/"
		stripPrefix := hasReplacementURI && rawURI == "/"

		unixSpec := "unix:" + parsedUnix.SocketPath
		if hasReplacementURI && rawURI != "/" {
			unixSpec += ":" + strings.TrimRight(rawURI, "/")
		}
		normLoc := locPrefix
		if normLoc != "/" && !strings.HasSuffix(normLoc, "/") && strings.HasSuffix(rawURI, "/") {
			normLoc += "/"
		}
		prefixMod := ""
		if stripPrefix || (hasReplacementURI && rawURI != "/") {
			prefixMod = "strip:"
		}
		return fmt.Sprintf("%s%s=%s", prefixMod, normLoc, unixSpec), ""
	}

	u, err := url.Parse(rawTarget)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Sprintf("invalid or unsupported proxy_pass URL %q", rawTarget)
	}

	hasReplacementURI := u.Path != "" && locPrefix != "/"
	stripPrefix := hasReplacementURI && u.Path == "/"

	var targets []string
	if up, ok := upstreams[u.Host]; ok && len(up.servers) > 0 {
		for _, srv := range up.servers {
			baseSrv := srv
			modTail := ""
			if semi := strings.IndexByte(srv, ';'); semi >= 0 {
				baseSrv = srv[:semi]
				modTail = srv[semi:]
			}
			if u.Scheme == "https" && strings.HasPrefix(baseSrv, "http://") {
				baseSrv = "https://" + strings.TrimPrefix(baseSrv, "http://")
			}
			if hasReplacementURI && u.Path != "/" {
				if strings.HasPrefix(baseSrv, "unix:") {
					baseUnix, pErr := proxy.ParseUpstreamTarget(baseSrv, 0)
					if pErr == nil {
						joined := strings.TrimRight(baseUnix.TargetURL.Path, "/") + "/" + strings.TrimLeft(strings.TrimRight(u.Path, "/"), "/")
						baseSrv = "unix:" + baseUnix.SocketPath + ":" + joined
					}
				} else {
					baseSrv = strings.TrimRight(baseSrv, "/") + u.Path
				}
			}
			targets = append(targets, baseSrv+modTail)
		}
	} else {
		base := u.Scheme + "://" + u.Host
		if hasReplacementURI && u.Path != "/" {
			base += strings.TrimRight(u.Path, "/")
		}
		targets = []string{base}
	}

	normLoc := locPrefix
	if normLoc != "/" && !strings.HasSuffix(normLoc, "/") && strings.HasSuffix(u.Path, "/") {
		normLoc += "/"
	}

	prefixMod := ""
	if stripPrefix || (hasReplacementURI && u.Path != "/") {
		prefixMod = "strip:"
	}
	return fmt.Sprintf("%s%s=%s", prefixMod, normLoc, strings.Join(targets, ",")), ""
}

func ensureTrailingSlash(p string) string {
	if strings.HasSuffix(p, "/") {
		return p
	}
	return p + "/"
}

func appendUniqueStr(list []string, item string) []string {
	for _, x := range list {
		if x == item {
			return list
		}
	}
	return append(list, item)
}
