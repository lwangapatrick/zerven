package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// NginxImportResult contains the generated `zerven.json` bytes alongside a
// human-readable migration summary and any manual-review warnings.
type NginxImportResult struct {
	JSONBytes []byte
	Summary   []string
	Warnings  []string
}

type nginxStmt struct {
	Args  []string
	Block []nginxStmt // nil for `;` directives; non-nil for `{ ... }` blocks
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

		// Bare word (note: `${var}` inside unquoted Nginx words contains `{` and `}`, so keep `${...}` attached)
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

func parseNginxBlock(tokens []nginxToken, pos *int, topLevel bool) ([]nginxStmt, error) {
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
				stmts = append(stmts, nginxStmt{Args: args, Line: stmtLine})
				args = nil
			}
		case '{':
			if len(args) == 0 {
				return nil, fmt.Errorf("line %d: unexpected '{' without directive name", tok.Line)
			}
			child, err := parseNginxBlock(tokens, pos, false)
			if err != nil {
				return nil, err
			}
			stmts = append(stmts, nginxStmt{Args: args, Block: child, Line: stmtLine})
			args = nil
		case '}':
			if topLevel {
				return nil, fmt.Errorf("line %d: unexpected '}' at top level", tok.Line)
			}
			if len(args) > 0 {
				return nil, fmt.Errorf("line %d: missing ';' before '}'", stmtLine)
			}
			return stmts, nil
		}
	}
	if !topLevel {
		return nil, errors.New("unexpected end of file: unclosed '{' block")
	}
	if len(args) > 0 {
		return nil, fmt.Errorf("line %d: missing trailing ';'", stmtLine)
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
// files and translates `upstream`, `server`, `location`, `try_files`, `proxy_pass`,
// `rewrite`, `limit_req_zone`, and `ssl_certificate` directives into a validated
// `zerven.json` document.
func ConvertNginxFiles(paths []string) (*NginxImportResult, error) {
	if len(paths) == 0 {
		return nil, errors.New("at least one nginx configuration file path is required")
	}
	var combined strings.Builder
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", p, err)
		}
		combined.WriteString("\n")
		combined.Write(b)
		combined.WriteString("\n")
	}
	return ConvertNginxString(combined.String(), filepath.Dir(paths[0]))
}

func ConvertNginxString(src, baseDir string) (*NginxImportResult, error) {
	tokens, err := tokenizeNginx(src)
	if err != nil {
		return nil, err
	}
	pos := 0
	ast, err := parseNginxBlock(tokens, &pos, true)
	if err != nil {
		return nil, err
	}

	// Flatten optional outer `http { ... }` block if the user passed `/etc/nginx/nginx.conf`.
	var topStmts []nginxStmt
	var warnings []string
	for _, st := range ast {
		if len(st.Args) == 1 && st.Args[0] == "http" && st.Block != nil {
			topStmts = append(topStmts, st.Block...)
		} else {
			topStmts = append(topStmts, st)
		}
	}

	// Expand simple local `include` globs when files exist on disk.
	var expanded []nginxStmt
	for _, st := range topStmts {
		if st.Block == nil && len(st.Args) == 2 && st.Args[0] == "include" && baseDir != "" {
			pattern := st.Args[1]
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(baseDir, pattern)
			}
			matches, _ := filepath.Glob(pattern)
			if len(matches) == 0 {
				warnings = append(warnings, fmt.Sprintf("line %d: skipped include %q (no matching local files)", st.Line, st.Args[1]))
				continue
			}
			for _, m := range matches {
				if incBytes, rErr := os.ReadFile(m); rErr == nil {
					if incToks, tErr := tokenizeNginx(string(incBytes)); tErr == nil {
						p2 := 0
						if incAST, pErr := parseNginxBlock(incToks, &p2, true); pErr == nil {
							expanded = append(expanded, incAST...)
						}
					}
				}
			}
			continue
		}
		expanded = append(expanded, st)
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
				up := parseUpstreamBlock(st.Block)
				upstreams[st.Args[1]] = up
				if up.strategy == "least-conn" {
					globalStrategy = "least-conn"
				}
			}
		case "limit_req_zone":
			for _, a := range st.Args[1:] {
				if strings.HasPrefix(a, "rate=") {
					if r := parseNginxRate(strings.TrimPrefix(a, "rate=")); r > 0 {
						globalRate = r
					}
				}
			}
		case "server":
			if st.Block != nil {
				serverBlocks = append(serverBlocks, st)
			}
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
		hosts, scfg, skipAsHTTPSRedirect, sWarns := convertServerBlock(sb.Block, upstreams)
		warnings = append(warnings, sWarns...)
		if skipAsHTTPSRedirect {
			warnings = append(warnings, fmt.Sprintf("line %d: skipped port-80 HTTP->HTTPS redirect stub server block (serve HTTPS directly on :443)", sb.Line))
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
	var summary []string

	// Single unnamed / single-domain server -> flat zerven.json; multi-domain -> "sites" map!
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
		out.Immutable = sv.Immutable
		out.Proxy = sv.Proxy
		out.Rewrite = sv.Rewrite
		if sv.Burst > 0 {
			out.Burst = sv.Burst
		}
		out.TLSCert = sv.TLSCert
		out.TLSKey = sv.TLSKey
		summary = append(summary, fmt.Sprintf("converted 1 server block (root=%q spa=%v proxies=%d rewrites=%d)",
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
					// Attach catch-all `server_name _;` as top-level fallback site
					out.Root = sv.cfg.Root
					out.SPA = sv.cfg.SPA
					out.Proxy = sv.cfg.Proxy
					out.Rewrite = sv.cfg.Rewrite
					continue
				}
				if _, err := normalizeSitePattern(h); err != nil {
					warnings = append(warnings, fmt.Sprintf("skipped unsupported server_name pattern %q (%v)", h, err))
					continue
				}
				out.Sites[h] = sv.cfg
			}
		}
		summary = append(summary, fmt.Sprintf("converted %d virtual host(s) into \"sites\" (upstreams=%d)", len(out.Sites), len(upstreams)))
	}

	jsonBytes, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	jsonBytes = append(jsonBytes, '\n')
	return &NginxImportResult{
		JSONBytes: jsonBytes,
		Summary:   summary,
		Warnings:  warnings,
	}, nil
}

func parseUpstreamBlock(stmts []nginxStmt) parsedUpstream {
	var up parsedUpstream
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "least_conn":
			up.strategy = "least-conn"
		case "server":
			if len(st.Args) >= 2 {
				skip := false
				for _, opt := range st.Args[2:] {
					if opt == "down" {
						skip = true
					}
				}
				if !skip {
					addr := st.Args[1]
					if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
						addr = "http://" + addr
					}
					up.servers = append(up.servers, addr)
				}
			}
		}
	}
	return up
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

func convertServerBlock(stmts []nginxStmt, upstreams map[string]parsedUpstream) (hosts []string, cfg exportedJSONConfig, isHTTPSRedirectStub bool, warnings []string) {
	hasContent := false
	has301HTTPSReturn := false

	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		switch st.Args[0] {
		case "server_name":
			for _, h := range st.Args[1:] {
				hosts = append(hosts, strings.TrimSpace(h))
			}
		case "root":
			if len(st.Args) >= 2 {
				cfg.Root = st.Args[1]
				hasContent = true
			}
		case "autoindex":
			if len(st.Args) >= 2 && st.Args[1] == "on" {
				cfg.List = true
				hasContent = true
			}
		case "gzip":
			if len(st.Args) >= 2 && st.Args[1] == "off" {
				f := false
				cfg.Gzip = &f
			}
		case "ssl_certificate":
			if len(st.Args) >= 2 {
				cfg.TLSCert = st.Args[1]
			}
		case "ssl_certificate_key":
			if len(st.Args) >= 2 {
				cfg.TLSKey = st.Args[1]
			}
		case "try_files":
			if slicesContainsIndexFallback(st.Args[1:]) {
				cfg.SPA = true
				hasContent = true
			}
		case "limit_req":
			if b := extractBurstArg(st.Args[1:]); b > cfg.Burst {
				cfg.Burst = b
			}
		case "rewrite":
			if rule, ok := convertNginxRewrite(st.Args[1:]); ok {
				cfg.Rewrite = append(cfg.Rewrite, rule)
				hasContent = true
			}
		case "return":
			if len(st.Args) >= 3 && (st.Args[1] == "301" || st.Args[1] == "308") && strings.HasPrefix(st.Args[2], "https://") {
				has301HTTPSReturn = true
			}
		case "location":
			locPrefix, locMod := parseLocationHeader(st.Args[1:])
			if locPrefix == "" || st.Block == nil {
				continue
			}
			if locMod == "~" || locMod == "~*" {
				// Ignore noisy regex cache headers like `location ~* \.(js|css)$` while warning on custom logic.
				if blockHasProxyOrFastCGI(st.Block) {
					warnings = append(warnings, fmt.Sprintf("line %d: regex location %q requires manual review", st.Line, locPrefix))
				}
				continue
			}
			for _, lst := range st.Block {
				if len(lst.Args) == 0 {
					continue
				}
				switch lst.Args[0] {
				case "root":
					if locPrefix == "/" && cfg.Root == "" && len(lst.Args) >= 2 {
						cfg.Root = lst.Args[1]
						hasContent = true
					}
				case "try_files":
					if slicesContainsIndexFallback(lst.Args[1:]) {
						cfg.SPA = true
						hasContent = true
					}
				case "autoindex":
					if locPrefix == "/" && len(lst.Args) >= 2 && lst.Args[1] == "on" {
						cfg.List = true
						hasContent = true
					}
				case "add_header", "expires":
					joined := strings.ToLower(strings.Join(lst.Args[1:], " "))
					if locPrefix != "/" && (strings.Contains(joined, "immutable") || strings.Contains(joined, "max") || strings.Contains(joined, "1y") || strings.Contains(joined, "365d")) {
						cfg.Immutable = appendUniqueStr(cfg.Immutable, ensureTrailingSlash(locPrefix))
					}
				case "limit_req":
					if b := extractBurstArg(lst.Args[1:]); b > cfg.Burst {
						cfg.Burst = b
					}
				case "rewrite":
					if rule, ok := convertNginxRewrite(lst.Args[1:]); ok {
						cfg.Rewrite = append(cfg.Rewrite, rule)
						hasContent = true
					}
				case "proxy_pass":
					if len(lst.Args) >= 2 {
						pRule, warn := convertProxyPass(locPrefix, lst.Args[1], upstreams, lst.Line)
						if warn != "" {
							warnings = append(warnings, warn)
						}
						if pRule != "" {
							cfg.Proxy = append(cfg.Proxy, pRule)
							hasContent = true
						}
					}
				case "fastcgi_pass":
					warnings = append(warnings, fmt.Sprintf("line %d: skipped fastcgi_pass in location %q (zerven proxies HTTP/HTTPS/WS/SSE upstreams, not PHP-FPM FastCGI)", lst.Line, locPrefix))
				}
			}
		}
	}

	if has301HTTPSReturn && !hasContent {
		return hosts, cfg, true, warnings
	}
	return hosts, cfg, false, warnings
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

func blockHasProxyOrFastCGI(stmts []nginxStmt) bool {
	for _, s := range stmts {
		if len(s.Args) > 0 && (s.Args[0] == "proxy_pass" || s.Args[0] == "fastcgi_pass") {
			return true
		}
	}
	return false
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

func convertNginxRewrite(args []string) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	regex, replacement := args[0], args[1]
	codeSuffix := ""
	if len(args) >= 3 {
		switch args[2] {
		case "permanent":
			codeSuffix = ":301"
		case "redirect":
			codeSuffix = ":302"
		}
	}
	return regex + "=" + replacement + codeSuffix, true
}

func convertProxyPass(locPrefix, rawTarget string, upstreams map[string]parsedUpstream, line int) (rule, warning string) {
	if strings.Contains(rawTarget, "$") {
		return "", fmt.Sprintf("line %d: skipped dynamic variable proxy_pass %q in location %q", line, rawTarget, locPrefix)
	}
	u, err := url.Parse(rawTarget)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Sprintf("line %d: skipped invalid proxy_pass URL %q", line, rawTarget)
	}

	// Nginx rule: if `proxy_pass http://host:port/;` includes a URI component (`u.Path != ""`),
	// Nginx strips `locPrefix` and replaces it with `u.Path`. When `u.Path == ""`, Nginx preserves `locPrefix`.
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
