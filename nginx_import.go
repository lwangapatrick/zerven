package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The four directive audit states reported by `zerven from-nginx`:
// every AST statement node in the parsed configuration (plus expanded `include`
// directives) is counted independently from `addItem` calls so the bucket sum
// verifies true AST coverage rather than circular self-counting.
const (
	NginxStatusConverted         = "CONVERTED"
	NginxStatusConvertedWithDiff = "CONVERTED WITH DIFFERENCE"
	NginxStatusManualReview      = "MANUAL REVIEW"
	NginxStatusNotApplicable     = "NOT APPLICABLE"

	maxNginxIncludeDepth       = 8
	maxNginxIncludeFiles       = 128
	nginxDefaultClientMaxBytes = int64(1 << 20) // NGINX's built-in 1m default client_max_body_size
)

// NginxReportItem records the disposition of a single NGINX directive or block header.
type NginxReportItem struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Directive string `json:"directive"`
	Status    string `json:"status"`
	Target    string `json:"target,omitempty"`
	Note      string `json:"note"`
}

// NginxImportResult contains the generated `zerven.json` alongside a line-by-line
// directive audit report whose four status counts must equal `TotalDirectives`
// (computed independently from the parsed AST).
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
// manual-review count and stating clearly what `0 manual-review items` means.
func (r *NginxImportResult) WriteReport(w io.Writer) {
	headline := fmt.Sprintf("0 manual-review items (%d directives classified: %d converted, %d converted-with-difference, 0 manual-review, %d not-applicable; review CONVERTED WITH DIFFERENCE notes before cutover — not a formal proof of behavioural equivalence)",
		r.TotalDirectives, r.ConvertedCount, r.ConvertedDiffCount, r.NotApplicableCount)
	if r.ManualReviewCount > 0 {
		headline = fmt.Sprintf("%d item(s) need your decision before switching (%d directives classified: %d manual-review, %d converted, %d converted-with-difference, %d not-applicable)",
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

// countASTStatements independently counts every directive and block header in `stmts`.
func countASTStatements(stmts []nginxStmt) int {
	total := 0
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		total++
		if st.Block != nil {
			total += countASTStatements(st.Block)
		}
	}
	return total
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
	Root         string                        `json:"root,omitempty"`
	SPA          bool                          `json:"spa,omitempty"`
	List         bool                          `json:"list,omitempty"`
	Gzip         *bool                         `json:"gzip,omitempty"`
	Quiet        bool                          `json:"quiet,omitempty"`
	LogFormat    string                        `json:"log-format,omitempty"`
	Immutable    []string                      `json:"immutable,omitempty"`
	Proxy        []string                      `json:"proxy,omitempty"`
	LBStrategy   string                        `json:"lb-strategy,omitempty"`
	Rewrite      []string                      `json:"rewrite,omitempty"`
	Rate         float64                       `json:"rate,omitempty"`
	Burst        int                           `json:"burst,omitempty"`
	MaxBodyBytes *int64                        `json:"max-body-bytes,omitempty"`
	TLSCert      string                        `json:"tls-cert,omitempty"`
	TLSKey       string                        `json:"tls-key,omitempty"`
	Sites        map[string]exportedJSONConfig `json:"sites,omitempty"`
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
	explicitTLSCert  string
	explicitTLSKey   string
	tlsCertItemIdx   int
	tlsKeyItemIdx    int
	serverItemIdx    int
	file             string
	line             int
}

// ConvertNginxFiles reads one or more standalone `nginx.conf` / `sites-enabled/*.conf`
// files, generates a deterministic `zerven.json`, and classifies every parsed AST
// directive and block header into `CONVERTED`, `CONVERTED WITH DIFFERENCE`,
// `MANUAL REVIEW`, or `NOT APPLICABLE`.
func ConvertNginxFiles(paths []string) (*NginxImportResult, error) {
	if len(paths) == 0 {
		return nil, errors.New("at least one nginx configuration file path is required")
	}
	var allStmts []nginxStmt
	baseDir := filepath.Dir(paths[0])
	inStack := make(map[string]bool)
	for _, p := range paths {
		if canon, err := filepath.EvalSymlinks(p); err == nil {
			inStack[canon] = true
		} else if abs, err := filepath.Abs(p); err == nil {
			inStack[abs] = true
		}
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
	return convertNginxAST(allStmts, baseDir, inStack)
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
	return convertNginxAST(stmts, baseDir, make(map[string]bool))
}

type includeExpandState struct {
	baseDir            string
	inStack            map[string]bool
	filesIncluded      int
	parsedIncludeNodes int // raw AST statement count across all parsed included files
	extraFileDiagNodes int // extra per-file glob diagnostic rows (e.g. skipped .dpkg-old / cycle / stat error alongside a multi-match glob)
}

func isIgnoredIncludeArtifact(path string) bool {
	base := filepath.Base(path)
	if base == ".DS_Store" || strings.HasPrefix(base, ".#") || strings.HasSuffix(base, "~") {
		return true
	}
	for _, suf := range []string{".bak", ".swp", ".swo", ".orig", ".rpmsave", ".rpmnew", ".dpkg-old", ".dpkg-dist", ".dpkg-new", ".ucf-old", ".ucf-dist", ".ucf-new"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

func expandNginxIncludes(res *NginxImportResult, stmts []nginxStmt, stState *includeExpandState, depth int) ([]nginxStmt, error) {
	var out []nginxStmt
	for _, st := range stmts {
		if len(st.Args) == 0 {
			continue
		}
		if st.Block != nil {
			expandedChild, err := expandNginxIncludes(res, st.Block, stState, depth+1)
			if err != nil {
				return nil, err
			}
			st.Block = expandedChild
			out = append(out, st)
			continue
		}
		if st.Args[0] != "include" {
			out = append(out, st)
			continue
		}
		if len(st.Args) != 2 {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "malformed include directive (expected single path or glob)")
			continue
		}

		incTarget := st.Args[1]
		if filepath.Base(incTarget) == "mime.types" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", "standard web MIME types are built directly into zerven")
			continue
		}
		if stState.baseDir == "" {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", "included file was not provided — pass included files explicitly so no directives are missed")
			continue
		}
		if depth > maxNginxIncludeDepth {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", fmt.Sprintf("nested include depth exceeds %d — inspect included snippets manually", maxNginxIncludeDepth))
			continue
		}

		pattern := incTarget
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(stState.baseDir, incTarget)
		}
		matches, globErr := filepath.Glob(pattern)
		if globErr != nil {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "", fmt.Sprintf("invalid include glob %q: %v", incTarget, globErr))
			continue
		}
		if len(matches) == 0 && !filepath.IsAbs(incTarget) && st.File != "" {
			fileDir := filepath.Dir(st.File)
			if fileDir != "." && fileDir != stState.baseDir {
				altPattern := filepath.Join(fileDir, incTarget)
				if altMatches, altErr := filepath.Glob(altPattern); altErr == nil && len(altMatches) > 0 {
					matches = altMatches
					pattern = altPattern
				}
			}
		}
		sort.Strings(matches)
		isWildcard := strings.ContainsAny(incTarget, "*?[")
		if len(matches) == 0 {
			if isWildcard {
				if dirInfo, statErr := os.Stat(filepath.Dir(pattern)); statErr == nil && dirInfo.IsDir() {
					res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "",
						fmt.Sprintf("wildcard include directory %q exists and is empty (0 matching files)", filepath.Dir(pattern)))
					continue
				}
			}
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				fmt.Sprintf("include pattern %q (resolved %q) matched 0 local files — verify path or missing directory", incTarget, pattern))
			continue
		}

		var validFiles []string
		for _, m := range matches {
			fi, stErr := os.Stat(m)
			if stErr != nil {
				res.addItem(m, 1, []string{"include", m}, NginxStatusManualReview, "", fmt.Sprintf("unable to stat included path: %v", stErr))
				stState.extraFileDiagNodes++
				continue
			}
			if fi.IsDir() {
				if isWildcard {
					res.addItem(m, 1, []string{"include", m}, NginxStatusNotApplicable, "", "skipped subdirectory matched by wildcard include glob")
				} else {
					res.addItem(m, 1, []string{"include", m}, NginxStatusManualReview, "", "include target is a directory rather than a configuration file")
				}
				stState.extraFileDiagNodes++
				continue
			}
			if isWildcard && isIgnoredIncludeArtifact(m) {
				res.addItem(m, 1, []string{"include", m}, NginxStatusNotApplicable, "", "skipped package/editor backup file matched by wildcard include glob")
				stState.extraFileDiagNodes++
				continue
			}
			validFiles = append(validFiles, m)
		}

		if len(validFiles) == 0 {
			res.addItem(st.File, st.Line, st.Args, NginxStatusNotApplicable, "", fmt.Sprintf("wildcard include %q matched 0 configuration files after filtering directories/backups", pattern))
			continue
		}

		res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, "", fmt.Sprintf("expanded %d file(s) from %q", len(validFiles), pattern))

		for _, m := range validFiles {
			canon := m
			if resolved, eErr := filepath.EvalSymlinks(m); eErr == nil {
				canon = resolved
			} else if abs, aErr := filepath.Abs(m); aErr == nil {
				canon = abs
			}
			if stState.inStack[canon] {
				res.addItem(m, 1, []string{"include", m}, NginxStatusManualReview, "", fmt.Sprintf("cyclic include detected for %q — skipped recursion", canon))
				stState.extraFileDiagNodes++
				continue
			}
			if stState.filesIncluded >= maxNginxIncludeFiles {
				res.addItem(m, 1, []string{"include", m}, NginxStatusManualReview, "", fmt.Sprintf("include file count limit (%d) reached — inspect remaining files manually", maxNginxIncludeFiles))
				stState.extraFileDiagNodes++
				continue
			}
			incBytes, rErr := os.ReadFile(m)
			if rErr != nil {
				res.addItem(m, 1, []string{"include", m}, NginxStatusManualReview, "", fmt.Sprintf("unable to read included file: %v", rErr))
				stState.extraFileDiagNodes++
				continue
			}
			stState.filesIncluded++
			incToks, tErr := tokenizeNginx(string(incBytes))
			if tErr != nil {
				return nil, fmt.Errorf("%s: %w", m, tErr)
			}
			p2 := 0
			incAST, pErr := parseNginxBlock(incToks, &p2, true, m)
			if pErr != nil {
				return nil, pErr
			}
			stState.parsedIncludeNodes += countASTStatements(incAST)
			stState.inStack[canon] = true
			expandedInc, eErr := expandNginxIncludes(res, incAST, stState, depth+1)
			delete(stState.inStack, canon)
			if eErr != nil {
				return nil, eErr
			}
			out = append(out, expandedInc...)
		}
	}
	return out, nil
}

// auditManualSubtree classifies a block header AND recursively marks every nested
// directive inside it as `MANUAL REVIEW` so zero child directives disappear from the audit.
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
				if up.strategy == "least-conn" {
					globalStrategy = "least-conn"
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
			"proxy_http_version", "proxy_buffering", "proxy_request_buffering", "proxy_set_header", "proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout":
			auditCommonDirective(res, st, &httpDefaults, "/", upstreams, nil)
		case "map", "geo", "split_clients":
			auditManualSubtree(res, st,
				fmt.Sprintf("%s dynamic variable mapping has no declarative zerven equivalent — review dependent routes manually", st.Args[0]),
				fmt.Sprintf("mapping entry inside %q requires manual review", st.Args[0]))
		case "proxy_cache_path", "fastcgi_cache_path":
			auditManualSubtree(res, st, "zerven does not implement upstream response disk caching — keep a CDN/cache in front if required", "nested cache directive")
		case "limit_conn_zone":
			auditManualSubtree(res, st, "concurrent-connection zone limit has no zerven equivalent (only request-rate token bucket is supported)", "nested directive")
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
	var defaultServerItemIndices []int

	for _, sb := range serverBlocks {
		sv, skipAsHTTPSRedirect := auditServerBlock(res, sb, upstreams, httpDefaults)
		if skipAsHTTPSRedirect {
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
		if src.Quiet {
			dst.Quiet = true
		}
		dst.Immutable = src.Immutable
		dst.Proxy = src.Proxy
		dst.Rewrite = src.Rewrite
		if src.Burst > dst.Burst {
			dst.Burst = src.Burst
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
				normH, nErr := normalizeSitePattern(h)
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
			rawAddr := st.Args[1]
			if strings.HasPrefix(rawAddr, "unix:") {
				res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
					fmt.Sprintf("Unix socket upstream %q in pool %q is not supported by zerven HTTP reverse proxy", rawAddr, poolName))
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
					fmt.Sprintf("omitted server %q marked 'down' in upstream %q", rawAddr, poolName))
				continue
			}
			addr := rawAddr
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

func auditPort80RedirectStubTree(res *NginxImportResult, sb nginxStmt) {
	res.addItem(sb.File, sb.Line, sb.Args, NginxStatusConvertedWithDiff, "port-80->https",
		"omitted port-80 HTTP->HTTPS redirect block (a single zerven process binds one port; enforce HTTP->HTTPS at your edge/firewall or a separate port-80 redirect unit)")
	for _, st := range sb.Block {
		if len(st.Args) == 0 {
			continue
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "port-80->https",
			"part of omitted port-80 HTTP->HTTPS redirect stub")
		for _, inner := range st.Block {
			if len(inner.Args) == 0 {
				continue
			}
			auditNotApplicableSubtree(res, inner, "part of omitted port-80 HTTP->HTTPS redirect stub")
		}
	}
}

func auditServerBlock(res *NginxImportResult, sb nginxStmt, upstreams map[string]parsedUpstream, httpDefaults exportedJSONConfig) (sv nginxServerIR, isHTTPSRedirectStub bool) {
	sv.listenerKeys = make(map[string]bool)
	sv.tlsCertItemIdx = -1
	sv.tlsKeyItemIdx = -1
	sv.file = sb.File
	sv.line = sb.Line

	if isPurePort80HTTPSRedirectStub(sb.Block) {
		auditPort80RedirectStubTree(res, sb)
		return sv, true
	}

	// Inherit HTTP-level `root` and `quiet` immediately; TLS certificates are resolved
	// below ONLY after inspecting the server's parsed `listen` directives so plain
	// `listen 80;` blocks never accidentally inherit `tls-cert` and boot HTTPS on port 80!
	sv.cfg.Root = httpDefaults.Root
	sv.cfg.Quiet = httpDefaults.Quiet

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
			auditLocationBlock(res, st, &sv.cfg, upstreams, &sv)
		default:
			auditCommonDirective(res, st, &sv.cfg, "/", upstreams, &sv)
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

	return sv, false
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
		case "return":
			if st.Block != nil {
				return false
			}
			if len(st.Args) >= 3 && (st.Args[1] == "301" || st.Args[1] == "302" || st.Args[1] == "307" || st.Args[1] == "308") && strings.HasPrefix(st.Args[2], "https://") {
				hasHTTPSReturn = true
			} else if len(st.Args) == 2 && st.Args[1] == "404" {
				// Certbot appends `return 404; # managed by Certbot` after `if ($host = ...) { return 301 https://...; }`
			} else {
				return false
			}
		case "if":
			// Only accept Certbot's `if ($host = <domain>) { return 301 https://...; }` check.
			if len(st.Block) == 0 || !strings.Contains(strings.Join(st.Args[1:], " "), "$host") {
				return false
			}
			for _, inner := range st.Block {
				if inner.Block != nil {
					return false
				}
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

func auditLocationBlock(res *NginxImportResult, locStmt nginxStmt, cfg *exportedJSONConfig, upstreams map[string]parsedUpstream, sv *nginxServerIR) {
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
			auditLocationBlock(res, lst, cfg, upstreams, sv)
			continue
		}
		auditCommonDirective(res, lst, cfg, locPrefix, upstreams, sv)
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

func auditCommonDirective(res *NginxImportResult, st nginxStmt, cfg *exportedJSONConfig, locPrefix string, upstreams map[string]parsedUpstream, sv *nginxServerIR) {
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
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, st.Args[1],
				fmt.Sprintf("zerven sets %s automatically (outbound Host aligns to upstream target while client Host is preserved in X-Forwarded-Host, and X-Real-IP / X-Forwarded-For are set safely)", st.Args[1]))
		} else {
			res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
				"custom upstream header injection has no zerven.json equivalent — verify if backend requires this header")
		}

	case "proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout":
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "",
			"zerven uses 5s dial timeout & 60s sliding per-chunk write deadlines on proxied streams; verify if custom upstream read/write timeout enforcement is required")

	case "add_header", "expires":
		joined := strings.ToLower(strings.Join(st.Args[1:], " "))
		isExpiresOneYear := name == "expires" && len(st.Args) >= 2 && (strings.EqualFold(st.Args[1], "max") || strings.EqualFold(st.Args[1], "1y") || strings.EqualFold(st.Args[1], "365d"))
		isCacheImmutable := strings.Contains(joined, "immutable") || strings.Contains(joined, "max-age=31536000")
		if cfg != nil && locPrefix != "/" && (isExpiresOneYear || isCacheImmutable) {
			imm := ensureTrailingSlash(locPrefix)
			cfg.Immutable = appendUniqueStr(cfg.Immutable, imm)
			res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("immutable=%q", imm), "mapped 1-year immutable asset prefix")
			return
		}
		if name == "add_header" && len(st.Args) >= 2 && isBuiltinSecurityHeader(st.Args[1]) {
			res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, st.Args[1],
				"zerven emits baseline security headers automatically; spot-check exact header value if customized")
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
		res.addItem(st.File, st.Line, st.Args, NginxStatusConvertedWithDiff, "stderr", "errors and 404 status codes are recorded on stderr access logs")

	case "auth_basic", "auth_basic_user_file":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "basic-auth",
			"do NOT drop authentication: generate PBKDF2 hashes with 'zerven hash-password <user>' and add to \"basic-auth\" in zerven.json")

	case "auth_request", "allow", "deny", "satisfy":
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			fmt.Sprintf("access-control directive %q is NOT translated — enforce IP/subrequest auth at your firewall or upstream API before switching", name))

	case "client_max_body_size":
		if cfg != nil && len(st.Args) >= 2 {
			if nBytes, ok := parseNginxByteSize(st.Args[1]); ok {
				mergeServerMaxBodyOverride(&cfg.MaxBodyBytes, nBytes)
				res.addItem(st.File, st.Line, st.Args, NginxStatusConverted, fmt.Sprintf("max-body-bytes=%d", nBytes),
					"enforced request body size cap on reverse-proxied requests")
				return
			}
		}
		res.addItem(st.File, st.Line, st.Args, NginxStatusManualReview, "",
			"could not parse client_max_body_size — configure 'max-body-bytes' manually")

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
