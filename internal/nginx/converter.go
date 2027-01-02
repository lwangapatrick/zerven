package nginx

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/proxy"
)

type parsedUpstream struct {
	servers  []string
	strategy string
}

type exportedJSONConfig struct {
	Root             string                        `json:"root,omitempty"`
	SPA              bool                          `json:"spa,omitempty"`
	List             bool                          `json:"list,omitempty"`
	Gzip             *bool                         `json:"gzip,omitempty"`
	Header           []string                      `json:"header,omitempty"`
	Quiet            bool                          `json:"quiet,omitempty"`
	LogFormat        string                        `json:"log-format,omitempty"`
	Immutable        []string                      `json:"immutable,omitempty"`
	Proxy            []string                      `json:"proxy,omitempty"`
	ProxyTimeout     string                        `json:"proxy-timeout,omitempty"`
	LBStrategy       string                        `json:"lb-strategy,omitempty"`
	Rewrite          []string                      `json:"rewrite,omitempty"`
	IPACL            []string                      `json:"ip-acl,omitempty"`
	Rate             float64                       `json:"rate,omitempty"`
	Burst            int                           `json:"burst,omitempty"`
	MaxConns         int                           `json:"max-conns,omitempty"`
	MaxConnsPerIP    int                           `json:"max-conns-per-ip,omitempty"`
	Metrics          bool                          `json:"metrics,omitempty"`
	MaxBodyBytes     *int64                        `json:"max-body-bytes,omitempty"`
	TLSCert          string                        `json:"tls-cert,omitempty"`
	TLSKey           string                        `json:"tls-key,omitempty"`
	HTTPRedirectAddr string                        `json:"http-redirect-addr,omitempty"`
	ACMEWebroot      string                        `json:"acme-webroot,omitempty"`
	Sites            map[string]exportedJSONConfig `json:"sites,omitempty"`
}

// nginxListenerIR captures a parsed `listen` directive inside an NGINX `server` block
// without guessing TLS from port numbers.
type nginxListenerIR struct {
	bindScope        string
	port             string
	hasSSL           bool
	hasDefaultServer bool
	itemIdx          int
}

func (l nginxListenerIR) tupleKey() string {
	mode := "plain"
	if l.hasSSL {
		mode = "ssl"
	}
	return fmt.Sprintf("%s:%s+%s", l.bindScope, l.port, mode)
}

type nginxServerIR struct {
	hosts            []string
	serverNameFile   string
	serverNameLine   int
	cfg              exportedJSONConfig
	listeners        []nginxListenerIR
	listenerKeys     map[string]bool
	hasSSLListener   bool
	hasDefaultServer bool
	sawServerIPACL   bool
	explicitTLSCert  string
	explicitTLSKey   string
	tlsCertItemIdx   int
	tlsKeyItemIdx    int
	serverItemIdx    int
	file             string
	line             int
}

func auditManualSubtree(res *NginxImportResult, st nginxStmt, headerNote, childNote string) {
	res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", headerNote)
	for _, ch := range st.Block {
		if len(ch.Args) == 0 {
			continue
		}
		auditManualSubtree(res, ch, childNote, childNote)
	}
}

// auditNotApplicableSubtree classifies a non-HTTP process block (such as `events { ... }`)
// and every child directive inside it as `NOT APPLICABLE`.
func auditNotApplicableSubtree(res *NginxImportResult, st nginxStmt, note string) {
	res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", note)
	for _, ch := range st.Block {
		if len(ch.Args) == 0 {
			continue
		}
		auditNotApplicableSubtree(res, ch, note)
	}
}

func int64Ptr(v int64) *int64 { return &v }

func mergeServerMaxBodyOverride(dst **int64, next int64) {
	if *dst == nil {
		*dst = int64Ptr(next)
		return
	}
	// Within a single server block, if one location sets 0 (unlimited) or a larger body cap, preserve the wider route allowance.
	if **dst == 0 || next == 0 {
		*dst = int64Ptr(0)
		return
	}
	if next > **dst {
		*dst = int64Ptr(next)
	}
}

func convertNginxAST(ast []nginxStmt, baseDir string, inStack map[string]bool) (*NginxImportResult, error) {
	res := &NginxImportResult{}
	initialASTNodes := countASTStatements(ast)
	incState := &includeExpandState{
		baseDir: baseDir,
		inStack: inStack,
	}

	expandedAST, err := expandNginxIncludes(res, ast, incState, 0)
	if err != nil {
		return nil, err
	}

	// Compute TotalDirectives strictly from raw parsed AST statement counts (root AST + included file ASTs + per-file glob skip rows).
	res.TotalDirectives = initialASTNodes + incState.parsedIncludeNodes + incState.extraFileDiagNodes

	var httpStmts []nginxStmt
	for _, st := range expandedAST {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "http":
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "unwrapped HTTP configuration context")
			if st.Block != nil {
				httpStmts = append(httpStmts, st.Block...)
			}
		case "events":
			auditNotApplicableSubtree(res, st, "Go runtime manages goroutine scheduling, epoll/kqueue & connection concurrency automatically")
		case "worker_processes", "worker_rlimit_nofile", "pid", "user", "daemon", "pcre_jit":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block syntax on process directive", "nested directive inside unexpected block")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "Go runtime & systemd manage process lifecycle and worker scheduling automatically")
			}
		case "error_log":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block on error_log", "nested directive inside error_log")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "", "zerven writes operational logs to stderr for systemd/container capture; check log-shipping assumptions")
			}
		case "load_module":
			auditManualSubtree(res, st, "dynamic NGINX C module has no zerven equivalent — verify what behaviour this module provides", "nested directive inside load_module")
		case "stream", "mail":
			auditManualSubtree(res, st, fmt.Sprintf("NGINX %q subsystem (L4 TCP/UDP or mail proxy) is outside zerven's HTTP scope", st.Args[0]),
				fmt.Sprintf("child directive inside unsupported %q block requires manual migration", st.Args[0]))
		default:
			httpStmts = append(httpStmts, st)
		}
	}

	upstreams := make(map[string]parsedUpstream)
	connZones := make(map[string]string)
	var globalRate float64
	httpMaxBody := nginxDefaultClientMaxBytes // Preserve NGINX's 1m default when omitted rather than opening unlimited 0!
	var globalGzip *bool
	var httpDefaults exportedJSONConfig
	globalStrategy := ""
	rateZones := 0
	var serverBlocks []nginxStmt

	for _, st := range httpStmts {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "upstream":
			if len(st.Args) >= 2 && st.Block != nil {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, st.Args[1], fmt.Sprintf("parsed upstream pool %q", st.Args[1]))
				up := auditUpstreamBlock(res, st, st.Block)
				upstreams[st.Args[1]] = up
				if up.strategy != "" && globalStrategy == "" {
					globalStrategy = up.strategy
				}
			} else {
				auditManualSubtree(res, st, "malformed upstream block", "child directive inside malformed upstream block")
			}
		case "limit_req_zone":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block on limit_req_zone", "nested directive")
				continue
			}
			rateZones++
			rVal := 0.0
			for _, a := range st.Args[1:] {
				if strings.HasPrefix(a, "rate=") {
					rVal = parseNginxRate(strings.TrimPrefix(a, "rate="))
				}
			}
			if rateZones > 1 {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
					"multiple limit_req_zone definitions detected — zerven supports one token-bucket rate per site; choose per-site rates manually")
			} else if rVal > 0 {
				globalRate = rVal
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("rate=%v", rVal),
					"translated to per-IP token-bucket rate limit across site (verify key & zone semantics vs NGINX shared memory)")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "could not parse rate= from limit_req_zone")
			}
		case "server":
			if st.Block != nil {
				serverBlocks = append(serverBlocks, st)
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed server directive without '{ ... }' block")
			}
		case "sendfile", "tcp_nopush", "tcp_nodelay", "types_hash_max_size", "default_type", "keepalive_timeout", "server_tokens", "charset":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block syntax", "nested directive")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "handled automatically by Go net/http & zerven defaults (no version banner emitted)")
			}
		case "types":
			auditNotApplicableSubtree(res, st, "MIME type mappings are built directly into zerven")
		case "gzip":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block on gzip", "nested directive")
			} else if len(st.Args) >= 2 && st.Args[1] == "off" {
				f := false
				globalGzip = &f
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "gzip=false", "preserved explicit 'gzip off' across server")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip=true",
					"zerven serves pre-compressed .br/.zst/.gz sidecars ('zerven -precompress') + pooled live gzip")
			}
		case "gzip_vary", "gzip_proxied", "gzip_comp_level", "gzip_buffers", "gzip_http_version", "gzip_min_length", "gzip_types":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block syntax", "nested directive")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip",
					"zerven uses built-in compressible MIME types (>= 1 KB) and pre-compressed sidecars")
			}
		case "access_log", "log_format", "error_log":
			if st.Block != nil {
				auditManualSubtree(res, st, "unexpected block syntax", "nested directive")
			} else if st.Args[0] == "access_log" && len(st.Args) >= 2 && st.Args[1] == "off" {
				httpDefaults.Quiet = true
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "quiet=true", "inherited HTTP-level 'access_log off' across sites")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, `log-format="json"`,
					"zerven writes structured JSON or text access logs to stderr rather than custom file paths/formats; verify downstream log collectors")
			}
		case "client_max_body_size":
			if st.Block == nil && len(st.Args) >= 2 {
				if nBytes, ok := parseNginxByteSize(st.Args[1]); ok {
					httpMaxBody = nBytes
					res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("max-body-bytes=%d", nBytes),
						"enforced request body cap on reverse-proxied requests (0 disables limit)")
					continue
				}
			}
			auditManualSubtree(res, st, "could not parse client_max_body_size value", "nested directive")
		case "root":
			if st.Block == nil && len(st.Args) >= 2 {
				httpDefaults.Root = st.Args[1]
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("root=%q", httpDefaults.Root),
					"HTTP-level default document root inherited by server blocks without their own root")
			} else {
				auditManualSubtree(res, st, "malformed HTTP-level root directive", "nested directive")
			}
		case "ssl_certificate":
			if st.Block == nil && len(st.Args) >= 2 {
				httpDefaults.TLSCert = st.Args[1]
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("tls-cert=%q", httpDefaults.TLSCert),
					"HTTP-level TLS certificate inherited only by SSL-enabled server blocks without their own ssl_certificate")
			} else {
				auditManualSubtree(res, st, "malformed HTTP-level ssl_certificate directive", "nested directive")
			}
		case "ssl_certificate_key":
			if st.Block == nil && len(st.Args) >= 2 {
				httpDefaults.TLSKey = st.Args[1]
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("tls-key=%q", httpDefaults.TLSKey),
					"HTTP-level TLS private key inherited only by SSL-enabled server blocks without their own ssl_certificate_key")
			} else {
				auditManualSubtree(res, st, "malformed HTTP-level ssl_certificate_key directive", "nested directive")
			}
		case "index", "ssl_protocols", "ssl_prefer_server_ciphers", "ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets", "ssl_ciphers", "ssl_dhparam",
			"proxy_http_version", "proxy_buffering", "proxy_request_buffering", "proxy_set_header", "proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout",
			"proxy_next_upstream", "proxy_next_upstream_tries", "proxy_next_upstream_timeout",
			"open_file_cache", "open_file_cache_valid", "open_file_cache_min_uses", "open_file_cache_errors",
			"allow", "deny":
			auditCommonDirective(res, st, &httpDefaults, "/", "", upstreams, connZones, nil)
		case "map", "geo", "split_clients":
			auditManualSubtree(res, st,
				fmt.Sprintf("%s dynamic variable mapping has no declarative zerven equivalent — review dependent routes manually", st.Args[0]),
				fmt.Sprintf("mapping entry inside %q requires manual review", st.Args[0]))
		case "proxy_cache_path", "fastcgi_cache_path":
			auditManualSubtree(res, st, "zerven does not implement upstream response disk caching — keep a CDN/cache in front if required", "nested cache directive")
		case "limit_conn_zone":
			if st.Block != nil || len(st.Args) < 3 {
				auditManualSubtree(res, st, "malformed limit_conn_zone directive", "nested directive")
				continue
			}
			keyExpr := strings.TrimSpace(st.Args[1])
			zoneName := ""
			for _, a := range st.Args[2:] {
				if strings.HasPrefix(a, "zone=") {
					rest := strings.TrimPrefix(a, "zone=")
					zoneName, _, _ = strings.Cut(rest, ":")
				}
			}
			if zoneName != "" && (keyExpr == "$binary_remote_addr" || keyExpr == "$remote_addr" || keyExpr == "$server_name") {
				connZones[zoneName] = keyExpr
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("conn-zone=%q", zoneName),
					"registered connection-limit zone for limit_conn translation to 'max-conns-per-ip' or 'max-conns'")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
					"custom limit_conn_zone key expression has no zerven equivalent (supported keys: $binary_remote_addr, $remote_addr, $server_name)")
			}
		default:
			auditManualSubtree(res, st,
				fmt.Sprintf("HTTP-level directive %q outside a 'server { ... }' block is not inherited automatically — move into target server block(s) or review manually", st.Args[0]),
				fmt.Sprintf("nested directive inside HTTP-level %q requires manual review", st.Args[0]))
		}
	}

	if len(serverBlocks) == 0 {
		return nil, errors.New("no 'server { ... }' blocks found in nginx configuration")
	}

	var servers []nginxServerIR
	activeListeners := make(map[string]bool)
	anySSLListener := false
	anyActiveTLSCertPair := false
	sawPort80RedirectStub := false
	capturedACMEWebroot := ""
	capturedACMEItemIdx := -1
	acmeWebrootConflict := false
	var defaultServerItemIndices []int

	for _, sb := range serverBlocks {
		sv, skipAsHTTPSRedirect, stubACME, stubACMEIdx := auditServerBlock(res, sb, upstreams, connZones, httpDefaults)
		if skipAsHTTPSRedirect {
			sawPort80RedirectStub = true
			if stubACME != "" {
				if capturedACMEWebroot == "" {
					capturedACMEWebroot = stubACME
					capturedACMEItemIdx = stubACMEIdx
				} else if capturedACMEWebroot != stubACME {
					acmeWebrootConflict = true
					upgradeItemToManualReview(res, stubACMEIdx,
						fmt.Sprintf("conflicting port-80 ACME webroot %q (already saw %q) — zerven supports one listener-wide 'acme-webroot'", stubACME, capturedACMEWebroot))
				}
			}
			continue
		}
		for lKey := range sv.listenerKeys {
			activeListeners[lKey] = true
		}
		if sv.hasSSLListener {
			anySSLListener = true
		}
		if sv.cfg.TLSCert != "" && sv.cfg.TLSKey != "" {
			anyActiveTLSCertPair = true
		}
		for _, ln := range sv.listeners {
			if ln.hasDefaultServer {
				defaultServerItemIndices = append(defaultServerItemIndices, ln.itemIdx)
			}
		}
		servers = append(servers, sv)
	}

	if len(servers) == 0 {
		return nil, errors.New("only HTTP->HTTPS redirect stub blocks were found; provide at least one active server block")
	}

	// Never silently downgrade `listen ... ssl` without any certificate pair to plain HTTP!
	if anySSLListener && !anyActiveTLSCertPair {
		for _, sv := range servers {
			for _, ln := range sv.listeners {
				if ln.hasSSL && ln.itemIdx >= 0 {
					upgradeItemToManualReview(res, ln.itemIdx,
						"listen ... ssl requires ssl_certificate and ssl_certificate_key; without them zerven would start plain HTTP instead of TLS")
				}
			}
		}
	}

	// Detect duplicate `default_server` flags across active servers.
	if len(defaultServerItemIndices) > 1 {
		for _, itemIdx := range defaultServerItemIndices[1:] {
			upgradeItemToManualReview(res, itemIdx,
				"multiple active server blocks declare 'default_server' — consolidate to at most one default server manually")
		}
	}

	// Compare full listener tuples (bind-IP + port + TLS mode) and upgrade ALL conflicting active `listen` directives!
	if len(activeListeners) > 1 {
		var llist []string
		for lk := range activeListeners {
			llist = append(llist, lk)
		}
		sort.Strings(llist)
		markMultiListenerManualReview(res, servers, llist)
	}

	var out exportedJSONConfig
	out.LogFormat = "json"
	out.Rate = globalRate
	out.MaxBodyBytes = int64Ptr(httpMaxBody)
	out.Gzip = globalGzip
	out.Quiet = httpDefaults.Quiet
	out.LBStrategy = globalStrategy
	out.ProxyTimeout = httpDefaults.ProxyTimeout
	for _, sv := range servers {
		if sv.cfg.Metrics {
			out.Metrics = true
			sv.cfg.Metrics = false
		}
	}
	if sawPort80RedirectStub && anyActiveTLSCertPair {
		out.HTTPRedirectAddr = ":80"
		if capturedACMEWebroot != "" && !acmeWebrootConflict {
			out.ACMEWebroot = capturedACMEWebroot
		}
	} else if capturedACMEWebroot != "" && capturedACMEItemIdx >= 0 && !anyActiveTLSCertPair {
		upgradeItemToManualReview(res, capturedACMEItemIdx,
			"port-80 ACME HTTP-01 webroot requires an active HTTPS server block with ssl_certificate and ssl_certificate_key")
	}

	namedHostsCount := 0
	for _, sv := range servers {
		for _, h := range sv.hosts {
			if h != "_" && h != "localhost" && h != "" {
				namedHostsCount++
			}
		}
	}

	applyCatchAllFields := func(dst *exportedJSONConfig, src exportedJSONConfig) {
		dst.Root = src.Root
		dst.SPA = src.SPA
		dst.List = src.List
		if src.Gzip != nil {
			dst.Gzip = src.Gzip
		}
		dst.Header = src.Header
		if src.Quiet {
			dst.Quiet = true
		}
		dst.Immutable = src.Immutable
		dst.Proxy = src.Proxy
		if src.ProxyTimeout != "" {
			if d, err := time.ParseDuration(src.ProxyTimeout); err == nil {
				mergeMaxDurationString(&dst.ProxyTimeout, d)
			}
		}
		dst.Rewrite = src.Rewrite
		dst.IPACL = src.IPACL
		if src.Burst > dst.Burst {
			dst.Burst = src.Burst
		}
		if src.MaxConns > dst.MaxConns {
			dst.MaxConns = src.MaxConns
		}
		if src.MaxConnsPerIP > dst.MaxConnsPerIP {
			dst.MaxConnsPerIP = src.MaxConnsPerIP
		}
		if src.MaxBodyBytes != nil {
			dst.MaxBodyBytes = int64Ptr(*src.MaxBodyBytes)
		}
		if dst.TLSCert == "" {
			dst.TLSCert = src.TLSCert
		}
		if dst.TLSKey == "" {
			dst.TLSKey = src.TLSKey
		}
	}

	if len(servers) == 1 && namedHostsCount <= 1 {
		applyCatchAllFields(&out, servers[0].cfg)
		res.Summary = append(res.Summary, fmt.Sprintf("generated single-site zerven.json (root=%q spa=%v proxies=%d rewrites=%d)",
			out.Root, out.SPA, len(out.Proxy), len(out.Rewrite)))
	} else {
		out.Sites = make(map[string]exportedJSONConfig)
		seenDefaultCatchAll := false
		for _, sv := range servers {
			if sv.cfg.Burst > out.Burst {
				out.Burst = sv.cfg.Burst
			}
			targetFile, targetLine := sv.serverNameFile, sv.serverNameLine
			if targetLine == 0 {
				targetFile, targetLine = sv.file, sv.line
			}

			// Never invent synthetic `site-N.local` hostnames when `server_name` is omitted in multi-server configs!
			if len(sv.hosts) == 0 {
				if sv.hasDefaultServer && !seenDefaultCatchAll {
					seenDefaultCatchAll = true
					applyCatchAllFields(&out, sv.cfg)
				} else {
					upgradeItemToManualReview(res, sv.serverItemIdx,
						"server block in multi-server configuration omits 'server_name' — specify an explicit server_name or '_' catch-all manually")
				}
				continue
			}

			for _, h := range sv.hosts {
				if h == "_" || h == "" {
					if seenDefaultCatchAll {
						markDirectiveAtLocationManualReview(res, targetFile, targetLine, "multiple catch-all ('_') server blocks detected — consolidate default server routes manually")
						continue
					}
					seenDefaultCatchAll = true
					applyCatchAllFields(&out, sv.cfg)
					continue
				}
				normH, nErr := httpx.NormalizeSitePattern(h)
				if nErr != nil {
					markDirectiveAtLocationManualReview(res, targetFile, targetLine, fmt.Sprintf("regex or non-standard server_name %q is not supported in zerven sites (%v)", h, nErr))
					continue
				}
				if _, dup := out.Sites[normH]; dup {
					markDirectiveAtLocationManualReview(res, targetFile, targetLine,
						fmt.Sprintf("multiple active server blocks define server_name %q — consolidate into one server block manually to avoid ambiguous routing", h))
					continue
				}
				out.Sites[normH] = sv.cfg
			}
		}
		res.Summary = append(res.Summary, fmt.Sprintf("generated multi-domain zerven.json (%d virtual hosts, %d upstream pools)", len(out.Sites), len(upstreams)))
	}

	// Non-circular runtime invariant check: bucket sum and item count MUST match independent AST node count!
	sum := res.ConvertedCount + res.ConvertedDiffCount + res.ManualReviewCount + res.NotApplicableCount
	if sum != res.TotalDirectives || len(res.Items) != res.TotalDirectives {
		return nil, fmt.Errorf("internal auditor accounting mismatch: buckets=%d items=%d independent_ast_total=%d",
			sum, len(res.Items), res.TotalDirectives)
	}

	jsonBytes, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	res.JSONBytes = append(jsonBytes, '\n')
	return res, nil
}

// upgradeItemToManualReview upgrades an existing `NginxReportItem` in-place to
// `MANUAL REVIEW` while adjusting the bucket counters so `TotalDirectives`
// remains strictly equal to the AST node count.
func upgradeItemToManualReview(res *NginxImportResult, idx int, newNote string) {
	if idx < 0 || idx >= len(res.Items) {
		return
	}
	old := res.Items[idx].Status
	if old == NginxStatusManualReview {
		res.Items[idx].Note = newNote
		return
	}
	switch old {
	case NginxStatusConverted:
		res.ConvertedCount--
	case NginxStatusConvertedWithDiff:
		res.ConvertedDiffCount--
	case NginxStatusNotApplicable:
		res.NotApplicableCount--
	}
	res.Items[idx].Status = NginxStatusManualReview
	res.Items[idx].Note = newNote
	res.ManualReviewCount++
}

func markMultiListenerManualReview(res *NginxImportResult, servers []nginxServerIR, listeners []string) {
	msg := fmt.Sprintf("incompatible active listeners %v across server blocks (differing in port, bind IP, or TLS mode) — a single zerven instance binds one listener; split across separate units or an edge proxy", listeners)
	upgraded := 0
	for _, sv := range servers {
		if len(sv.listeners) == 0 {
			upgradeItemToManualReview(res, sv.serverItemIdx, msg)
			upgraded++
			continue
		}
		for _, ln := range sv.listeners {
			if ln.itemIdx >= 0 {
				upgradeItemToManualReview(res, ln.itemIdx, msg)
				upgraded++
			}
		}
	}
	if upgraded == 0 {
		for i := len(res.Items) - 1; i >= 0; i-- {
			if res.Items[i].Directive == "server" {
				upgradeItemToManualReview(res, i, msg)
				return
			}
		}
	}
}

func markDirectiveAtLocationManualReview(res *NginxImportResult, file string, line int, msg string) {
	base := filepath.Base(file)
	if base == "" || base == "." {
		base = "nginx.conf"
	}
	for i := len(res.Items) - 1; i >= 0; i-- {
		if res.Items[i].File == base && res.Items[i].Line == line {
			upgradeItemToManualReview(res, i, msg)
			return
		}
	}
	for i := len(res.Items) - 1; i >= 0; i-- {
		if res.Items[i].Directive == "server" {
			upgradeItemToManualReview(res, i, msg)
			return
		}
	}
}

func auditUpstreamBlock(res *NginxImportResult, parent nginxStmt, stmts []nginxStmt) parsedUpstream {
	var up parsedUpstream
	poolName := parent.Args[1]
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		if st.Block != nil {
			auditManualSubtree(res, st, fmt.Sprintf("unexpected nested block %q inside upstream %q", st.Args[0], poolName), "nested directive inside upstream")
			continue
		}
		switch st.Args[0] {
		case "least_conn":
			up.strategy = "least-conn"
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, `lb-strategy="least-conn"`,
				fmt.Sprintf("upstream %q uses least-conn balancing", poolName))
		case "ip_hash":
			up.strategy = "ip-hash"
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, `lb-strategy="ip-hash"`,
				fmt.Sprintf("upstream %q uses IPv4 / IPv6-/64 ip-hash session affinity with healthy ring failover", poolName))
		case "hash", "sticky", "random":
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("upstream %q session-affinity directive %q has no zerven equivalent (supported: round-robin, least-conn, ip-hash)", poolName, st.Args[0]))
		case "keepalive", "keepalive_requests", "keepalive_timeout":
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
				"zerven pools up to 128 idle keep-alive connections per upstream host automatically")
		case "server":
			if len(st.Args) < 2 {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed upstream server entry")
				continue
			}
			rawAddr := st.Args[1]
			isDown := false
			isBackup := false
			weight := 1
			hasUnsupportedOpts := false
			badWeight := false
			for _, opt := range st.Args[2:] {
				switch {
				case opt == "down":
					isDown = true
				case opt == "backup":
					isBackup = true
				case strings.HasPrefix(opt, "weight="):
					w, wErr := strconv.Atoi(strings.TrimPrefix(opt, "weight="))
					if wErr != nil || w < 1 || w > proxy.MaxUpstreamWeight {
						badWeight = true
					} else {
						weight = w
					}
				default:
					hasUnsupportedOpts = true
				}
			}
			if badWeight {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
					fmt.Sprintf("invalid upstream weight parameter in %q (expected 1..%d)", strings.Join(st.Args, " "), proxy.MaxUpstreamWeight))
				continue
			}
			if isDown {
				res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
					fmt.Sprintf("omitted server %q marked 'down' in upstream %q", rawAddr, poolName))
				continue
			}
			modSuffix := ""
			if weight > 1 {
				modSuffix += fmt.Sprintf(";weight=%d", weight)
			}
			if isBackup {
				modSuffix += ";backup"
			}
			if strings.HasPrefix(rawAddr, "unix:") {
				parsedUnix, uErr := proxy.ParseUpstreamTarget(rawAddr, 0)
				if uErr != nil || parsedUnix.HasQuery {
					res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
						fmt.Sprintf("invalid Unix socket upstream %q in pool %q", rawAddr, poolName))
					continue
				}
				unixSpec := "unix:" + parsedUnix.SocketPath
				if parsedUnix.TargetURL.Path != "" {
					unixSpec += ":" + parsedUnix.TargetURL.Path
				}
				unixSpec += modSuffix
				up.servers = append(up.servers, unixSpec)
				if hasUnsupportedOpts {
					res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, unixSpec,
						"custom max_fails/fail_timeout parameters use zerven's built-in max_fails=2 hysteresis and '-lb-health-path' probes")
				} else {
					res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, unixSpec,
						fmt.Sprintf("added Unix domain socket backend to upstream pool %q", poolName))
				}
				continue
			}
			addr := rawAddr
			if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
				addr = "http://" + addr
			}
			addr += modSuffix
			up.servers = append(up.servers, addr)
			if hasUnsupportedOpts {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, addr,
					"custom max_fails/fail_timeout parameters use zerven's built-in max_fails=2 hysteresis and '-lb-health-path' probes")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, addr,
					fmt.Sprintf("added backend to upstream pool %q", poolName))
			}
		default:
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("unrecognized upstream directive %q — review manually", st.Args[0]))
		}
	}
	return up
}

func auditPort80RedirectStubTree(res *NginxImportResult, sb nginxStmt) (acmeWebroot string, acmeItemIdx int) {
	acmeItemIdx = -1
	res.addItem(sb.File, sb.Line, sb.Args, NginxStatusConvertedWithDiff, `http-redirect-addr=":80"`,
		"translated port-80 HTTP->HTTPS redirect block into companion '-http-redirect-addr :80' 308 listener when paired with active HTTPS server(s)")
	var visit func(stmts []nginxStmt)
	visit = func(stmts []nginxStmt) {
		for _, st := range stmts {
			if len(st.Args) == 0 {
				continue
			}
			if st.Block == nil && st.Args[0] == "root" && len(st.Args) == 2 {
				acmeWebroot = st.Args[1]
				acmeItemIdx = len(res.Items)
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("acme-webroot=%q", acmeWebroot),
					"mapped /.well-known/acme-challenge/ root to *os.Root-confined 'acme-webroot'")
				continue
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "port-80->https",
				"handled by companion '-http-redirect-addr :80' 308 redirect & RFC 8555 ACME HTTP-01 listener")
			if len(st.Block) > 0 {
				visit(st.Block)
			}
		}
	}
	visit(sb.Block)
	return acmeWebroot, acmeItemIdx
}
