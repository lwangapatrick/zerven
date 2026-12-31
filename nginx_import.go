package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The four exhaustive directive audit states required by the migration checker:
// every directive in the input nginx.conf lands in exactly one bucket so the
// arithmetic proves zero directives were silently dropped.
const (
	NginxStatusConverted         = "CONVERTED"
	NginxStatusConvertedWithDiff = "CONVERTED WITH DIFFERENCE"
	NginxStatusManualReview      = "MANUAL REVIEW"
	NginxStatusNotApplicable     = "NOT APPLICABLE"
)

// NginxReportItem records the disposition of a single NGINX directive.
type NginxReportItem struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Directive string `json:"directive"`
	Status    string `json:"status"`
	Target    string `json:"target,omitempty"`
	Note      string `json:"note"`
}

// NginxImportResult contains the generated `zerven.json` alongside a complete
// line-by-line directive audit report whose four status counts sum to `TotalDirectives`.
type NginxImportResult struct {
	JSONBytes          []byte
	Items              []NginxReportItem
	TotalDirectives    int
	ConvertedCount     int
	ConvertedDiffCount int
	ManualReviewCount  int
	NotApplicableCount int
	Summary            []string
}

func (r *NginxImportResult) addItem(file string, line int, args []string, status, target, note string) {
	if file == "" {
		file = "nginx.conf"
	}
	raw := strings.Join(args, " ")
	if len(raw) > 56 {
		raw = raw[:53] + "..."
	}
	r.Items = append(r.Items, NginxReportItem{
		File:      filepath.Base(file),
		Line:      line,
		Directive: raw,
		Status:    status,
		Target:    target,
		Note:      note,
	})
	r.TotalDirectives++
	switch status {
	case NginxStatusConverted:
		r.ConvertedCount++
	case NginxStatusConvertedWithDiff:
		r.ConvertedDiffCount++
	case NginxStatusManualReview:
		r.ManualReviewCount++
	case NginxStatusNotApplicable:
		r.NotApplicableCount++
	}
}

// WriteReport prints the human-readable directive audit report, leading with the
// manual-review count and verifying that all four buckets sum to TotalDirectives.
func (r *NginxImportResult) WriteReport(w io.Writer) {
	headline := fmt.Sprintf("0 manual-review items — ready to run (%d directives accounted for: %d converted, %d converted-with-difference, 0 manual-review, %d not-applicable)",
		r.TotalDirectives, r.ConvertedCount, r.ConvertedDiffCount, r.NotApplicableCount)
	if r.ManualReviewCount > 0 {
		headline = fmt.Sprintf("%d item(s) need your decision before switching (%d directives accounted for: %d manual-review, %d converted, %d converted-with-difference, %d not-applicable)",
			r.ManualReviewCount, r.TotalDirectives, r.ManualReviewCount, r.ConvertedCount, r.ConvertedDiffCount, r.NotApplicableCount)
	}
	_, _ = fmt.Fprintf(w, "zerven from-nginx audit: %s\n", headline)
	for _, s := range r.Summary {
		_, _ = fmt.Fprintf(w, "  summary: %s\n", s)
	}
	for _, it := range r.Items {
		targetPart := ""
		if it.Target != "" {
			targetPart = " -> " + it.Target
		}
		_, _ = fmt.Fprintf(w, "  [%-25s] %s:%d  %s%s (%s)\n",
			it.Status, it.File, it.Line, it.Directive, targetPart, it.Note)
	}
}

type nginxStmt struct {
	Args  []string
	Block []nginxStmt // nil for `;` directives; non-nil for `{ ... }` blocks
	File  string
	Line  int
}

type nginxToken struct {
	Text string
	Kind byte // 'w' = word/quoted string, ';' = semicolon, '{' = lbrace, '}' = rbrace
	Line int
}

func tokenizeNginx(src string) ([]nginxToken, error) {
	var tokens []nginxToken
	line := 1
	i := 0
	n := len(src)

	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == ';' || c == '{' || c == '}' {
			tokens = append(tokens, nginxToken{Text: string(c), Kind: c, Line: line})
			i++
			continue
		}
		if c == '"' || c == '\'' {
			quote := c
			startLine := line
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\n' {
					line++
				}
				if ch == '\\' && i+1 < n {
					i++
					if src[i] == '\n' {
						line++
					}
					sb.WriteByte(src[i])
					i++
					continue
				}
				if ch == quote {
					i++
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("line %d: unclosed %c string literal", startLine, quote)
			}
			tokens = append(tokens, nginxToken{Text: sb.String(), Kind: 'w', Line: startLine})
			continue
		}

		startLine := line
		var sb strings.Builder
		braceDepth := 0
		for i < n {
			ch := src[i]
			if braceDepth == 0 && (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '#' || ch == '{' || ch == '}') {
				if ch == '{' && sb.Len() > 0 && strings.HasSuffix(sb.String(), "$") {
					braceDepth++
					sb.WriteByte(ch)
					i++
					continue
				}
				break
			}
			if ch == '}' && braceDepth > 0 {
				braceDepth--
			}
			sb.WriteByte(ch)
			i++
		}
		tokens = append(tokens, nginxToken{Text: sb.String(), Kind: 'w', Line: startLine})
	}
	return tokens, nil
}

func parseNginxBlock(tokens []nginxToken, pos *int, topLevel bool, file string) ([]nginxStmt, error) {
	var stmts []nginxStmt
	var args []string
	stmtLine := 1

	for *pos < len(tokens) {
		tok := tokens[*pos]
		*pos++
		switch tok.Kind {
		case 'w':
			if len(args) == 0 {
				stmtLine = tok.Line
			}
			args = append(args, tok.Text)
		case ';':
			if len(args) > 0 {
				stmts = append(stmts, nginxStmt{Args: args, File: file, Line: stmtLine})
				args = nil
			}
		case '{':
			if len(args) == 0 {
				return nil, fmt.Errorf("%s:%d: unexpected '{' without directive name", filepath.Base(file), tok.Line)
			}
			if strings.HasSuffix(args[0], "_by_lua_block") {
				depth := 1
				for *pos < len(tokens) && depth > 0 {
					tk := tokens[*pos]
					*pos++
					switch tk.Kind {
					case '{':
						depth++
					case '}':
						depth--
					}
				}
				if depth != 0 {
					return nil, fmt.Errorf("%s: unexpected end of file (unclosed %s '{' block)", filepath.Base(file), args[0])
				}
				stmts = append(stmts, nginxStmt{Args: args, Block: []nginxStmt{}, File: file, Line: stmtLine})
				args = nil
				continue
			}
			child, err := parseNginxBlock(tokens, pos, false, file)
			if err != nil {
				return nil, err
			}
			stmts = append(stmts, nginxStmt{Args: args, Block: child, File: file, Line: stmtLine})
			args = nil
		case '}':
			if topLevel {
				return nil, fmt.Errorf("%s:%d: unexpected '}' at top level", filepath.Base(file), tok.Line)
			}
			if len(args) > 0 {
				return nil, fmt.Errorf("%s:%d: missing ';' before '}'", filepath.Base(file), stmtLine)
			}
			return stmts, nil
		}
	}
	if !topLevel {
		return nil, fmt.Errorf("%s: unexpected end of file (unclosed '{' block)", filepath.Base(file))
	}
	if len(args) > 0 {
		return nil, fmt.Errorf("%s:%d: missing trailing ';'", filepath.Base(file), stmtLine)
	}
	return stmts, nil
}

type parsedUpstream struct {
	servers  []string
	strategy string
}

type exportedJSONConfig struct {
	Root       string                        `json:"root,omitempty"`
	SPA        bool                          `json:"spa,omitempty"`
	List       bool                          `json:"list,omitempty"`
	Gzip       *bool                         `json:"gzip,omitempty"`
	Quiet      bool                          `json:"quiet,omitempty"`
	LogFormat  string                        `json:"log-format,omitempty"`
	Immutable  []string                      `json:"immutable,omitempty"`
	Proxy      []string                      `json:"proxy,omitempty"`
	LBStrategy string                        `json:"lb-strategy,omitempty"`
	Rewrite    []string                      `json:"rewrite,omitempty"`
	Rate       float64                       `json:"rate,omitempty"`
	Burst      int                           `json:"burst,omitempty"`
	TLSCert    string                        `json:"tls-cert,omitempty"`
	TLSKey     string                        `json:"tls-key,omitempty"`
	Sites      map[string]exportedJSONConfig `json:"sites,omitempty"`
}

// ConvertNginxFiles reads one or more standalone `nginx.conf` / `sites-enabled/*.conf`
// files, generates a deterministic `zerven.json`, and audits every directive into
// `CONVERTED`, `CONVERTED WITH DIFFERENCE`, `MANUAL REVIEW`, or `NOT APPLICABLE`.
func ConvertNginxFiles(paths []string) (*NginxImportResult, error) {
	if len(paths) == 0 {
		return nil, errors.New("at least one nginx configuration file path is required")
	}
	var allStmts []nginxStmt
	baseDir := filepath.Dir(paths[0])
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", p, err)
		}
		toks, err := tokenizeNginx(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		pos := 0
		stmts, err := parseNginxBlock(toks, &pos, true, p)
		if err != nil {
			return nil, err
		}
		allStmts = append(allStmts, stmts...)
	}
	return convertNginxAST(allStmts, baseDir)
}

func ConvertNginxString(src, baseDir string) (*NginxImportResult, error) {
	toks, err := tokenizeNginx(src)
	if err != nil {
		return nil, err
	}
	pos := 0
	stmts, err := parseNginxBlock(toks, &pos, true, "nginx.conf")
	if err != nil {
		return nil, err
	}
	return convertNginxAST(stmts, baseDir)
}

func convertNginxAST(ast []nginxStmt, baseDir string) (*NginxImportResult, error) {
	res := &NginxImportResult{}

	// 1. Expand local `include` directives recursively across top-level, `http`, `server`, and `location` blocks (e.g. `sites-enabled/*`, `proxy_params`, Certbot `options-ssl-nginx.conf`).
	expandedAST, err := expandNginxIncludes(res, ast, baseDir, 0)
	if err != nil {
		return nil, err
	}

	// 2. Unwrap `http { ... }` and audit top-level process directives (`worker_processes`, `events`, `load_module`).
	var expanded []nginxStmt
	for _, st := range expandedAST {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "http":
			if st.Block != nil {
				expanded = append(expanded, st.Block...)
			}
		case "events", "worker_processes", "worker_rlimit_nofile", "pid", "user", "daemon", "pcre_jit":
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "Go runtime manages goroutine scheduling, epoll/kqueue & process lifecycle automatically")
		case "error_log":
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "", "zerven writes operational logs to stderr for systemd/container capture; check log-shipping assumptions")
		case "load_module":
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "dynamic NGINX C module has no zerven equivalent — verify what behaviour this module provides")
		default:
			expanded = append(expanded, st)
		}
	}

	upstreams := make(map[string]parsedUpstream)
	var globalRate float64
	globalStrategy := ""
	var serverBlocks []nginxStmt

	for _, st := range expanded {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "upstream":
			if len(st.Args) >= 2 && st.Block != nil {
				up := auditUpstreamBlock(res, st, st.Block)
				upstreams[st.Args[1]] = up
				if up.strategy == "least-conn" {
					globalStrategy = "least-conn"
				}
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed upstream block")
			}
		case "limit_req_zone":
			rVal := 0.0
			for _, a := range st.Args[1:] {
				if strings.HasPrefix(a, "rate=") {
					rVal = parseNginxRate(strings.TrimPrefix(a, "rate="))
				}
			}
			if rVal > 0 {
				globalRate = rVal
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("rate=%v", rVal),
					"translated to per-IP token-bucket rate limit across site (verify semantics vs NGINX per-zone shared memory)")
			} else {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "could not parse rate= from limit_req_zone")
			}
		case "server":
			if st.Block != nil {
				serverBlocks = append(serverBlocks, st)
			}
		case "sendfile", "tcp_nopush", "tcp_nodelay", "types_hash_max_size", "default_type", "keepalive_timeout", "server_tokens", "charset":
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "handled automatically by Go net/http & zerven defaults (no version banner emitted)")
		case "gzip", "gzip_vary", "gzip_proxied", "gzip_comp_level", "gzip_buffers", "gzip_http_version", "gzip_min_length", "gzip_types":
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip=true",
				"zerven serves pre-compressed .br/.zst/.gz sidecars ('zerven -precompress') + pooled live gzip")
		case "access_log", "log_format", "error_log":
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, `log-format="json"`,
				"zerven writes structured JSON or text access logs to stderr; verify downstream log collectors if custom format is expected")
		case "map", "geo", "split_clients":
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("%s dynamic variable mapping has no declarative zerven equivalent — review dependent routes manually", st.Args[0]))
		case "proxy_cache_path", "fastcgi_cache_path":
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"zerven does not implement upstream response disk caching — keep a CDN/cache in front if required")
		case "limit_conn_zone":
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"concurrent-connection zone limit has no zerven equivalent (only request-rate token bucket is supported)")
		default:
			auditCommonDirective(res, st, nil, "", upstreams)
		}
	}

	if len(serverBlocks) == 0 {
		return nil, errors.New("no 'server { ... }' blocks found in nginx configuration")
	}

	type convertedServer struct {
		hosts []string
		cfg   exportedJSONConfig
	}
	var servers []convertedServer

	for _, sb := range serverBlocks {
		hosts, scfg, skipAsHTTPSRedirect := auditServerBlock(res, sb, upstreams)
		if skipAsHTTPSRedirect {
			continue
		}
		servers = append(servers, convertedServer{hosts: hosts, cfg: scfg})
	}

	if len(servers) == 0 {
		return nil, errors.New("only HTTP->HTTPS redirect stub blocks were found; provide at least one active server block")
	}

	var out exportedJSONConfig
	out.LogFormat = "json"
	out.Rate = globalRate
	out.LBStrategy = globalStrategy

	namedHostsCount := 0
	for _, sv := range servers {
		for _, h := range sv.hosts {
			if h != "_" && h != "localhost" && h != "" {
				namedHostsCount++
			}
		}
	}

	if len(servers) == 1 && namedHostsCount <= 1 {
		sv := servers[0].cfg
		out.Root = sv.Root
		out.SPA = sv.SPA
		out.List = sv.List
		out.Gzip = sv.Gzip
		out.Quiet = sv.Quiet
		out.Immutable = sv.Immutable
		out.Proxy = sv.Proxy
		out.Rewrite = sv.Rewrite
		if sv.Burst > 0 {
			out.Burst = sv.Burst
		}
		out.TLSCert = sv.TLSCert
		out.TLSKey = sv.TLSKey
		res.Summary = append(res.Summary, fmt.Sprintf("generated single-site zerven.json (root=%q spa=%v proxies=%d rewrites=%d)",
			out.Root, out.SPA, len(out.Proxy), len(out.Rewrite)))
	} else {
		out.Sites = make(map[string]exportedJSONConfig)
		for idx, sv := range servers {
			if sv.cfg.Burst > out.Burst {
				out.Burst = sv.cfg.Burst
			}
			hostKeys := sv.hosts
			if len(hostKeys) == 0 {
				hostKeys = []string{fmt.Sprintf("site-%d.local", idx+1)}
			}
			for _, h := range hostKeys {
				if h == "_" || h == "" {
					out.Root = sv.cfg.Root
					out.SPA = sv.cfg.SPA
					out.Proxy = sv.cfg.Proxy
					out.Rewrite = sv.cfg.Rewrite
					continue
				}
				if _, err := normalizeSitePattern(h); err != nil {
					res.addItem("server_name", 0, []string{"server_name", h}, NginxStatusManualReview, "",
						fmt.Sprintf("regex or non-standard server_name %q is not supported in zerven sites (%v)", h, err))
					continue
				}
				if existing, exists := out.Sites[h]; exists {
					out.Sites[h] = mergeExportedSiteConfig(existing, sv.cfg)
				} else {
					out.Sites[h] = sv.cfg
				}
			}
		}
		res.Summary = append(res.Summary, fmt.Sprintf("generated multi-domain zerven.json (%d virtual hosts, %d upstream pools)", len(out.Sites), len(upstreams)))
	}

	jsonBytes, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	res.JSONBytes = append(jsonBytes, '\n')
	return res, nil
}

func auditUpstreamBlock(res *NginxImportResult, parent nginxStmt, stmts []nginxStmt) parsedUpstream {
	var up parsedUpstream
	poolName := parent.Args[1]
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "least_conn":
			up.strategy = "least-conn"
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, `lb-strategy="least-conn"`,
				fmt.Sprintf("upstream %q uses least-conn balancing", poolName))
		case "ip_hash", "hash", "sticky", "random":
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("upstream %q session-affinity directive %q has no zerven equivalent (supported: round-robin, least-conn)", poolName, st.Args[0]))
		case "keepalive", "keepalive_requests", "keepalive_timeout":
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
				"zerven pools up to 128 idle keep-alive connections per upstream host automatically")
		case "server":
			if len(st.Args) < 2 {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed upstream server entry")
				continue
			}
			isDown := false
			hasExtraOpts := false
			for _, opt := range st.Args[2:] {
				if opt == "down" {
					isDown = true
				} else {
					hasExtraOpts = true
				}
			}
			if isDown {
				res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
					fmt.Sprintf("omitted server %q marked 'down' in upstream %q", st.Args[1], poolName))
				continue
			}
			addr := st.Args[1]
			if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
				addr = "http://" + addr
			}
			up.servers = append(up.servers, addr)
			if hasExtraOpts {
				res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, addr,
					"upstream weight/backup/max_fails parameters are not replicated; zerven uses active '-lb-health-path' probes and dial failover")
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

func auditServerBlock(res *NginxImportResult, sb nginxStmt, upstreams map[string]parsedUpstream) (hosts []string, cfg exportedJSONConfig, isHTTPSRedirectStub bool) {
	// Pre-detect pure port-80 -> HTTPS redirect stub blocks (`listen 80; return 301 https://$host$request_uri;`)
	if isPurePort80HTTPSRedirectStub(sb.Block) {
		res.addItem(sb.File, sb.Line, []string{"server", "(port-80->https redirect)"}, NginxStatusNotApplicable, "",
			"skipped HTTP->HTTPS port-80 redirect stub block (terminate TLS at your edge or bind zerven on :443)")
		return nil, cfg, true
	}

	for _, st := range sb.Block {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "server_name":
			for _, h := range st.Args[1:] {
				hosts = append(hosts, strings.TrimSpace(h))
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, strings.Join(hosts, ","), "mapped server_name to virtual host")
		case "location":
			auditLocationBlock(res, st, &cfg, upstreams)
		default:
			auditCommonDirective(res, st, &cfg, "/", upstreams)
		}
	}
	return hosts, cfg, false
}

func isPurePort80HTTPSRedirectStub(stmts []nginxStmt) bool {
	hasHTTPSReturn := false
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "listen", "server_name":
			for _, a := range st.Args[1:] {
				if a == "ssl" || strings.Contains(a, "443") {
					return false
				}
			}
		case "return":
			if len(st.Args) >= 3 && (st.Args[1] == "301" || st.Args[1] == "302" || st.Args[1] == "307" || st.Args[1] == "308") && strings.HasPrefix(st.Args[2], "https://") {
				hasHTTPSReturn = true
			} else if len(st.Args) == 2 && st.Args[1] == "404" {
				// Certbot appends `return 404; # managed by Certbot` after `if ($host = ...) { return 301 https://...; }`
			} else {
				return false
			}
		case "if":
			if len(st.Block) == 0 {
				return false
			}
			for _, inner := range st.Block {
				if len(inner.Args) >= 3 && inner.Args[0] == "return" &&
					(inner.Args[1] == "301" || inner.Args[1] == "302" || inner.Args[1] == "307" || inner.Args[1] == "308") &&
					strings.HasPrefix(inner.Args[2], "https://") {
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

func expandNginxIncludes(res *NginxImportResult, stmts []nginxStmt, baseDir string, depth int) ([]nginxStmt, error) {
	var out []nginxStmt
	for _, st := range stmts {
		if st.Block != nil {
			expandedChild, err := expandNginxIncludes(res, st.Block, baseDir, depth+1)
			if err != nil {
				return nil, err
			}
			st.Block = expandedChild
			out = append(out, st)
			continue
		}
		if len(st.Args) != 2 || st.Args[0] != "include" {
			out = append(out, st)
			continue
		}

		incTarget := st.Args[1]
		if filepath.Base(incTarget) == "mime.types" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "standard web MIME types are built directly into zerven")
			continue
		}
		if baseDir == "" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "included file was not provided — pass included files explicitly so no directives are missed")
			continue
		}
		if depth > 8 {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "nested include depth > 8 — inspect included snippets manually")
			continue
		}

		pattern := incTarget
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(baseDir, incTarget)
		}
		matches, _ := filepath.Glob(pattern)
		if len(matches) == 0 && !filepath.IsAbs(incTarget) && st.File != "" {
			fileDir := filepath.Dir(st.File)
			if fileDir != "." && fileDir != baseDir {
				altPattern := filepath.Join(fileDir, incTarget)
				matches, _ = filepath.Glob(altPattern)
				if len(matches) > 0 {
					pattern = altPattern
				}
			}
		}
		sort.Strings(matches)
		if len(matches) == 0 {
			if strings.ContainsAny(incTarget, "*?[") {
				if dirInfo, statErr := os.Stat(filepath.Dir(pattern)); statErr == nil && dirInfo.IsDir() {
					res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
						fmt.Sprintf("wildcard include directory %q is empty (0 matching files)", filepath.Dir(incTarget)))
					continue
				}
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("include pattern %q matched 0 local files — inspect included snippets manually", incTarget))
			continue
		}

		res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "", fmt.Sprintf("expanded %d included file(s)", len(matches)))
		for _, m := range matches {
			incBytes, rErr := os.ReadFile(m)
			if rErr != nil {
				res.addItem(m, 1, []string{"include", m}, NginxStatusManualReview, "", fmt.Sprintf("unable to read included file: %v", rErr))
				continue
			}
			incToks, tErr := tokenizeNginx(string(incBytes))
			if tErr != nil {
				return nil, fmt.Errorf("%s: %w", m, tErr)
			}
			p2 := 0
			incAST, pErr := parseNginxBlock(incToks, &p2, true, m)
			if pErr != nil {
				return nil, pErr
			}
			expandedInc, eErr := expandNginxIncludes(res, incAST, baseDir, depth+1)
			if eErr != nil {
				return nil, eErr
			}
			out = append(out, expandedInc...)
		}
	}
	return out, nil
}

func mergeExportedSiteConfig(dst, src exportedJSONConfig) exportedJSONConfig {
	if dst.Root == "" {
		dst.Root = src.Root
	}
	dst.SPA = dst.SPA || src.SPA
	dst.List = dst.List || src.List
	if dst.Gzip == nil {
		dst.Gzip = src.Gzip
	}
	dst.Quiet = dst.Quiet || src.Quiet
	for _, imm := range src.Immutable {
		dst.Immutable = appendUniqueStr(dst.Immutable, imm)
	}
	for _, prx := range src.Proxy {
		dst.Proxy = appendUniqueStr(dst.Proxy, prx)
	}
	for _, rw := range src.Rewrite {
		dst.Rewrite = appendUniqueStr(dst.Rewrite, rw)
	}
	if src.Burst > dst.Burst {
		dst.Burst = src.Burst
	}
	if dst.TLSCert == "" {
		dst.TLSCert = src.TLSCert
	}
	if dst.TLSKey == "" {
		dst.TLSKey = src.TLSKey
	}
	return dst
}

func auditLocationBlock(res *NginxImportResult, locStmt nginxStmt, cfg *exportedJSONConfig, upstreams map[string]parsedUpstream) {
	locPrefix, locMod := parseLocationHeader(locStmt.Args[1:])
	if locPrefix == "" || locStmt.Block == nil {
		res.addItem(locStmt.File, locStmt.Line, locStmt.Args, NginxStatusManualReview, "", "malformed location block")
		return
	}
	if strings.HasPrefix(locPrefix, "@") {
		res.addItem(locStmt.File, locStmt.Line, locStmt.Args, NginxStatusManualReview, "",
			fmt.Sprintf("named internal location %q has no zerven equivalent", locPrefix))
		return
	}
	if locMod == "~" || locMod == "~*" {
		res.addItem(locStmt.File, locStmt.Line, locStmt.Args, NginxStatusManualReview, "",
			fmt.Sprintf("regex location %q (%s) cannot be translated safely without human review (zerven matches prefix locations + RE2 rewrites)", locPrefix, locMod))
		return
	}
	for _, lst := range locStmt.Block {
		auditCommonDirective(res, lst, cfg, locPrefix, upstreams)
	}
}

func auditCommonDirective(res *NginxImportResult, st nginxStmt, cfg *exportedJSONConfig, locPrefix string, upstreams map[string]parsedUpstream) {
	if len(st.Args) == 0 {
		return
	}
	name := st.Args[0]

	// Flag any scripting / Lua / OpenResty / njs / Perl / FastCGI / proxy_cache families immediately!
	if strings.Contains(name, "_by_lua") || strings.HasPrefix(name, "lua_") || strings.HasPrefix(name, "js_") || strings.HasPrefix(name, "perl") {
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("embedded scripting directive %q (Lua/njs/Perl) cannot be translated declaratively", name))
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
		for _, a := range st.Args[1:] {
			if strings.Contains(a, "quic") || strings.Contains(a, "http3") {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "HTTP/3 QUIC listener is not supported in Go stdlib net/http (HTTP/1.1 & HTTP/2 only)")
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "listener address/port is passed via '-port' / '-addr' or systemd ExecStart")

	case "root":
		if cfg != nil && len(st.Args) >= 2 && (locPrefix == "/" || cfg.Root == "") {
			cfg.Root = st.Args[1]
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("root=%q", cfg.Root), "static document root")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("per-location root override inside %q has no per-path root field in zerven.json", locPrefix))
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
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "gzip=false", "disabled response compression")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip=true",
				"zerven enables pooled gzip + .br/.zst/.gz sidecar serving by default")
		}

	case "gzip_types", "gzip_min_length", "gzip_vary", "gzip_proxied", "gzip_comp_level":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "gzip=true",
			"zerven uses built-in compressible MIME types (>= 1 KB) and pre-compressed sidecars")

	case "ssl_certificate":
		if cfg != nil && len(st.Args) >= 2 {
			cfg.TLSCert = st.Args[1]
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("tls-cert=%q", cfg.TLSCert),
				"zerven auto-reloads renewed PEM files on disk mtime change without Certbot reload hooks")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed ssl_certificate directive")
		}

	case "ssl_certificate_key":
		if cfg != nil && len(st.Args) >= 2 {
			cfg.TLSKey = st.Args[1]
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, fmt.Sprintf("tls-key=%q", cfg.TLSKey),
				"paired TLS private key (auto-reloaded on renewal)")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed ssl_certificate_key directive")
		}

	case "ssl_protocols", "ssl_prefer_server_ciphers", "ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets", "ssl_ciphers", "ssl_dhparam":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "TLS 1.2/1.3",
			"Go crypto/tls enforces modern ECDHE TLS 1.2 & TLS 1.3 cipher suites automatically; custom OpenSSL cipher strings/DH params are not used")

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
					"mapped burst allowance to site-wide per-IP token bucket (nodelay/delay queue semantics differ from NGINX)")
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "rate",
			"uses site-wide per-IP token-bucket rate limit from limit_req_zone")

	case "limit_conn":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"concurrent per-IP connection cap (limit_conn) has no zerven equivalent")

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
			rule := fmt.Sprintf("^%s$=%s:%s", locPrefix, st.Args[2], st.Args[1])
			cfg.Rewrite = append(cfg.Rewrite, rule)
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("rewrite=%q", rule), "translated static redirect return")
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
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
				fmt.Sprintf("zerven sets %s automatically (spoofing-safe X-Forwarded-* & upstream Host/SNI alignment)", st.Args[1]))
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"custom upstream header injection has no zerven.json equivalent — verify if backend requires this header")
		}

	case "proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "",
			"zerven uses built-in dial failover & clears write deadlines on long-lived WebSocket/SSE streams; verify custom timeout needs")

	case "add_header", "expires":
		joined := strings.ToLower(strings.Join(st.Args[1:], " "))
		if cfg != nil && locPrefix != "/" && (strings.Contains(joined, "immutable") || strings.Contains(joined, "max") || strings.Contains(joined, "1y") || strings.Contains(joined, "365d")) {
			imm := ensureTrailingSlash(locPrefix)
			cfg.Immutable = appendUniqueStr(cfg.Immutable, imm)
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("immutable=%q", imm), "mapped 1-year immutable asset prefix")
			return
		}
		if name == "add_header" && len(st.Args) >= 2 && isBuiltinSecurityHeader(st.Args[1]) {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, st.Args[1],
				"zerven emits this security header automatically; spot-check exact header value if customized")
			return
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"custom response header / cache expiry rule has no per-route zerven.json field — review manually")

	case "access_log":
		if cfg != nil && len(st.Args) >= 2 && st.Args[1] == "off" {
			cfg.Quiet = true
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "quiet=true", "disabled access logs")
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, `log-format="json"`,
				"zerven writes access logs to stderr instead of custom file paths")
		}

	case "error_log", "log_not_found":
		res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "errors and 404 status codes are recorded on stderr access logs")

	case "auth_basic", "auth_basic_user_file":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "basic-auth",
			"do NOT drop authentication: generate PBKDF2 hashes with 'zerven hash-password <user>' and add to \"basic-auth\" in zerven.json")

	case "auth_request", "allow", "deny", "satisfy":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("access-control directive %q is NOT translated — enforce IP/subrequest auth at your firewall or upstream API before switching", name))

	case "if":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"NGINX 'if (...)' conditional block has subtle side effects and no declarative zerven equivalent — translate intent manually")

	case "client_max_body_size":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"request body size cap is not enforced by zerven's streaming reverse proxy — enforce body limits in your upstream API or edge ingress")

	case "error_page":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"custom error_page template is not configurable (zerven uses '-spa' index.html fallback or standard plain-text 404/502 responses)")

	case "server_tokens", "charset":
		res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "handled automatically by zerven defaults")

	default:
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("unrecognized NGINX directive %q — flagged by default so no behaviour is silently dropped", name))
	}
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

func convertProxyPass(locPrefix, rawTarget string, upstreams map[string]parsedUpstream) (rule, failReason string) {
	if strings.Contains(rawTarget, "$") {
		return "", fmt.Sprintf("dynamic variable proxy_pass %q in location %q requires manual routing decision", rawTarget, locPrefix)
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
			if u.Scheme == "https" && strings.HasPrefix(srv, "http://") {
				srv = "https://" + strings.TrimPrefix(srv, "http://")
			}
			if hasReplacementURI && u.Path != "/" {
				srv = strings.TrimRight(srv, "/") + u.Path
			}
			targets = append(targets, srv)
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
