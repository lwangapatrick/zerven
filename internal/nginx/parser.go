package nginx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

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

const maxNginxBlockDepth = 64

func parseNginxBlock(tokens []nginxToken, pos *int, topLevel bool, file string, depth int) ([]nginxStmt, error) {
	if depth > maxNginxBlockDepth {
		return nil, fmt.Errorf("%s: maximum block nesting depth (%d) exceeded", filepath.Base(file), maxNginxBlockDepth)
	}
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
			child, err := parseNginxBlock(tokens, pos, false, file, depth+1)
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
		stmts, err := parseNginxBlock(toks, &pos, true, p, 0)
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
	stmts, err := parseNginxBlock(toks, &pos, true, "nginx.conf", 0)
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
	if depth > maxNginxBlockDepth {
		return nil, fmt.Errorf("maximum include/block nesting depth (%d) exceeded", maxNginxBlockDepth)
	}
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
			incAST, pErr := parseNginxBlock(incToks, &p2, true, m, depth+1)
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
