package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/finding"
	"github.com/bitanon/cipherglass/internal/policy"
)

const placesShown = 5

// Text writes the terminal report.
func Text(w io.Writer, c *Context) error {
	paint := func(code, s string) string {
		if !c.Color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	r := c.Result
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("%s  %s", paint("1", r.Project), paint("2", fmt.Sprintf("%s read, policy: %s on %s", plural(r.Files, "file", "files"), c.Policy.Name, c.AsOf.Format("2006-01-02"))))
	p("")
	wrap(w, headline(c), "", 92)

	list := needsWork(c.New())
	if c.Known != nil {
		p("%s new since the baseline.", plural(len(list), "of them is", "of them are"))
	}
	color := map[algo.Severity]string{algo.High: "1;31", algo.Medium: "1;33", algo.Low: "1;36"}
	last := algo.Severity(-1)
	for _, g := range groups(list, c.Policy) {
		if g.Severity != last {
			last = g.Severity
			n := 0
			for _, f := range list {
				if f.Severity == last {
					n++
				}
			}
			p("")
			p("%s", paint(color[last], fmt.Sprintf("%s (%d)", strings.ToUpper(severityTitle[last]), n)))
		}
		p("")
		verdict := ""
		if s := g.Verdict.At(c.AsOf); s != policy.Allowed || g.Verdict.DisallowedAfter != 0 {
			verdict = paint("2", "  "+g.Verdict.String())
		}
		p("  %s  %s%s", paint("1", g.Algorithm.Name), g.Use, verdict)
		wrap(w, g.Reason, "    ", 92)
		shared := g.Findings[0].Note
		for _, f := range g.Findings {
			if f.Note != shared {
				shared = ""
			}
		}
		if shared != "" {
			wrap(w, shared, "    ", 92)
		}
		for i, f := range g.Findings {
			if i == placesShown && !c.All && len(g.Findings) > placesShown+1 {
				p("    %s", paint("2", fmt.Sprintf("... and %d more in %s (--all lists them)", len(g.Findings)-i, plural(g.Files, "file", "files"))))
				break
			}
			p("    %s", paint("36", place(&f)))
			if f.Note != "" && shared == "" {
				wrap(w, f.Note, "      ", 90)
			}
		}
		if g.Advice != "" {
			wrap(w, "Fix: "+g.Advice, "    ", 92)
		}
	}

	safe := map[string]int{}
	var order []string
	for _, f := range c.Shown() {
		if f.Severity == algo.Info {
			if safe[f.Algorithm.Name] == 0 {
				order = append(order, f.Algorithm.Name)
			}
			safe[f.Algorithm.Name]++
		}
	}
	if len(order) > 0 {
		p("")
		p("%s", paint("1;32", "NOTHING TO DO"))
		var parts []string
		for _, n := range order {
			parts = append(parts, fmt.Sprintf("%s (%d)", n, safe[n]))
		}
		wrap(w, strings.Join(parts, ", "), "  ", 94)
	}
	if len(r.Libraries) > 0 {
		p("")
		p("%s", paint("1", "CRYPTOGRAPHIC LIBRARIES"))
		for _, l := range r.Libraries {
			p("  %s %s  %s", l.Name, l.Version, paint("2", strings.TrimSpace(l.File+"  "+l.PostQuantum)))
		}
	}
	p("")
	if n := len(r.Findings) - len(finding.Production(r.Findings)); n > 0 && !c.Tests {
		p("%s", paint("2", plural(n, "finding", "findings")+" in tests, docs and examples left out (--include-tests)."))
	}
	if r.Ignored > 0 {
		p("%s", paint("2", plural(r.Ignored, "finding", "findings")+" turned off by a comment."))
	}
	for _, s := range r.Skipped {
		p("%s", paint("2", fmt.Sprintf("Not read, %s: %s, such as %s", s.Reason, plural(s.Files, "path", "paths"), s.Example)))
	}
	return nil
}

func wrap(w io.Writer, s, indent string, width int) {
	line := indent
	for _, word := range strings.Fields(s) {
		if len(line)+len(word) > width && line != indent {
			fmt.Fprintln(w, strings.TrimRight(line, " "))
			line = indent
		}
		line += word + " "
	}
	fmt.Fprintln(w, strings.TrimRight(line, " "))
}

// Markdown writes a summary for a pull request or a CI job page.
func Markdown(w io.Writer, c *Context) error {
	r := c.Result
	fmt.Fprintf(w, "## Post-quantum readiness: %s\n\n%s\n\n", mdEscape(r.Project), headline(c))
	list := needsWork(c.New())
	if c.Known != nil {
		if len(list) == 0 {
			fmt.Fprint(w, "**No new findings since the baseline.**\n")
			return nil
		}
		fmt.Fprintf(w, "**%d new since the baseline.**\n\n", len(list))
	}
	if len(list) == 0 {
		return nil
	}
	fmt.Fprintf(w, "| Priority | Algorithm | Use | Places | %s |\n| --- | --- | --- | --- | --- |\n", c.Policy.Name)
	gs := groups(list, c.Policy)
	for _, g := range gs {
		var at []string
		for i, f := range g.Findings {
			if i == 3 {
				at = append(at, fmt.Sprintf("and %d more", len(g.Findings)-3))
				break
			}
			at = append(at, "`"+strings.ReplaceAll(place(&f), "`", "'")+"`")
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", severityTitle[g.Severity], mdEscape(g.Algorithm.Name), g.Use, strings.ReplaceAll(strings.Join(at, "<br>"), "|", "\\|"), g.Verdict)
	}
	fmt.Fprint(w, "\n<details><summary>What to do</summary>\n\n")
	seen := map[string]bool{}
	for _, g := range gs {
		if g.Advice != "" && !seen[g.Advice] {
			seen[g.Advice] = true
			fmt.Fprintf(w, "- **%s, %s:** %s\n", mdEscape(g.Algorithm.Name), g.Use, mdEscape(g.Advice))
		}
	}
	fmt.Fprint(w, "\n</details>\n")
	return nil
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "<", "&lt;", "*", "\\*", "_", "\\_", "[", "\\[").Replace(s)
}
