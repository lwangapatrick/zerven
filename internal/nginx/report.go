package nginx

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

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
