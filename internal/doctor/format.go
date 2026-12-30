package doctor

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// Format writes the report to w as JSON when opts.JSON is true, or as aligned terminal text otherwise.
func Format(w io.Writer, r *Report, opts Options) error {
	if opts.JSON {
		return FormatJSON(w, r)
	}
	return FormatText(w, r, opts)
}

// FormatJSON writes r as pretty-printed JSON.
func FormatJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// FormatText writes a human-readable diagnostic report grouped by category
// with aligned [OK]/[WARN]/[FAIL]/[SKIP] badges and a compact Top Fixes footer.
func FormatText(w io.Writer, r *Report, opts Options) error {
	var b strings.Builder

	header := "tailmesh doctor"
	if r.Redacted {
		header += " (redacted)"
	}
	fmt.Fprintf(&b, "%s\n", header)
	b.WriteString(strings.Repeat("=", len(header)))
	b.WriteByte('\n')

	var catOrder []string
	grouped := make(map[string][]CheckResult)
	for _, c := range r.Checks {
		cat := c.Category
		if cat == "" {
			cat = "General"
		}
		if _, ok := grouped[cat]; !ok {
			catOrder = append(catOrder, cat)
		}
		grouped[cat] = append(grouped[cat], c)
	}

	for _, cat := range catOrder {
		fmt.Fprintf(&b, "\n%s\n", cat)
		for _, c := range grouped[cat] {
			badge := formatBadge(c.Status)
			if opts.Verbose && c.Duration > 0 {
				fmt.Fprintf(&b, "  %s %s (%s)\n", badge, c.Summary, formatDuration(c.Duration))
			} else {
				fmt.Fprintf(&b, "  %s %s\n", badge, c.Summary)
			}
			if c.Detail != "" && (opts.Verbose || c.Status == StatusWARN || c.Status == StatusFAIL) {
				for _, line := range strings.Split(c.Detail, "\n") {
					fmt.Fprintf(&b, "         %s\n", line)
				}
			}
			if opts.Verbose && c.DocURL != "" && (c.Status == StatusWARN || c.Status == StatusFAIL) {
				fmt.Fprintf(&b, "         Docs: %s\n", c.DocURL)
			}
		}
	}

	fmt.Fprintf(&b, "\nSummary: %d ok, %d warn, %d fail, %d skip",
		r.Summary.OK, r.Summary.WARN, r.Summary.FAIL, r.Summary.SKIP)
	if r.Duration > 0 {
		fmt.Fprintf(&b, " (%s)", formatDuration(r.Duration))
	}
	fmt.Fprintf(&b, " [exit %d]\n", r.ExitCode)

	if len(r.TopFixes) > 0 {
		b.WriteString("\nTop Fixes\n")
		for i, fix := range r.TopFixes {
			fmt.Fprintf(&b, "  %d. %s %s\n", i+1, formatBadge(fix.Status), fix.Summary)
			if fix.FixCommand != "" {
				fmt.Fprintf(&b, "     $ %s\n", fix.FixCommand)
			}
			if fix.DocURL != "" {
				fmt.Fprintf(&b, "     Docs: %s\n", fix.DocURL)
			}
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func formatBadge(s Status) string {
	switch s {
	case StatusOK:
		return "[OK]  "
	case StatusWARN:
		return "[WARN]"
	case StatusFAIL:
		return "[FAIL]"
	case StatusSKIP:
		return "[SKIP]"
	default:
		return fmt.Sprintf("[%-4s]", s)
	}
}

func formatDuration(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	return fmt.Sprintf("%dms", d.Milliseconds())
}
