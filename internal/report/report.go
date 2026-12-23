// Package report writes scan results for people and for other tools.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/finding"
	"github.com/bitanon/cipherglass/internal/policy"
)

// Tool names the program in every report. Change it here to rename it.
const Tool = "cipherglass"

// Version is the released version. The release workflow reads this line.
var Version = "0.3.0"

// Context is what a report needs besides the findings.
type Context struct {
	Result *finding.Result
	Policy *policy.Policy
	// AsOf is the day the policy is applied to.
	AsOf time.Time
	// Tests includes findings in tests, docs and examples.
	Tests bool
	// Known holds the IDs of the baseline, or nil without one.
	Known map[string]bool
	// Color turns on terminal colors.
	Color bool
	// All lists every finding in the terminal report.
	All bool
}

// Shown returns the findings the report is about.
func (c *Context) Shown() []finding.Finding {
	if c.Tests {
		return c.Result.Findings
	}
	return finding.Production(c.Result.Findings)
}

// New returns the shown findings that are not in the baseline.
func (c *Context) New() []finding.Finding {
	if c.Known == nil {
		return c.Shown()
	}
	var out []finding.Finding
	for _, f := range c.Shown() {
		if !c.Known[f.ID] {
			out = append(out, f)
		}
	}
	return out
}

// Formats maps a format name to its writer.
var Formats = map[string]func(io.Writer, *Context) error{
	"text": Text, "json": JSON, "sarif": SARIF, "cbom": CBOM, "html": HTML, "markdown": Markdown,
}

// FormatOf picks a format from a file name.
func FormatOf(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.HasSuffix(p, ".cbom.json"), strings.HasSuffix(p, ".cdx.json"), strings.HasSuffix(p, "cbom.json"):
		return "cbom"
	case strings.HasSuffix(p, ".sarif"), strings.HasSuffix(p, ".sarif.json"):
		return "sarif"
	case strings.HasSuffix(p, ".json"):
		return "json"
	case strings.HasSuffix(p, ".html"), strings.HasSuffix(p, ".htm"):
		return "html"
	case strings.HasSuffix(p, ".md"):
		return "markdown"
	case strings.HasSuffix(p, ".txt"):
		return "text"
	}
	return ""
}

// JSON writes the whole result.
func JSON(w io.Writer, c *Context) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(c.Result)
}

// group collects the findings with one algorithm and one use.
type group struct {
	Algorithm algo.Algorithm
	Use       string
	Severity  algo.Severity
	Class     algo.Class
	Threat    algo.Threat
	Reason    string
	Advice    string
	Verdict   policy.Verdict
	Findings  []finding.Finding
	Files     int
}

// groups collects findings by algorithm and use, the most urgent first.
func groups(list []finding.Finding, p *policy.Policy) []*group {
	index := map[string]*group{}
	var out []*group
	for _, f := range list {
		k := fmt.Sprintf("%d|%s|%s|%s", f.Severity, f.Algorithm.Name, f.Use, f.Advice)
		g := index[k]
		if g == nil {
			g = &group{Algorithm: f.Algorithm, Use: f.Use, Severity: f.Severity, Class: f.Class, Threat: f.Threat, Reason: f.Reason, Advice: f.Advice, Verdict: p.Judge(f.Algorithm)}
			index[k] = g
			out = append(out, g)
		}
		g.Findings = append(g.Findings, f)
	}
	for _, g := range out {
		files := map[string]bool{}
		for _, f := range g.Findings {
			files[f.Project+"\x00"+f.File] = true
		}
		g.Files = len(files)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return len(out[i].Findings) > len(out[j].Findings)
	})
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func place(f *finding.Finding) string {
	p := f.File
	if f.Project != "" {
		p = f.Project + "/" + p
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", p, f.Line)
	}
	return p
}

// needsWork reports findings that are not already safe.
func needsWork(list []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range list {
		if f.Severity > algo.Info {
			out = append(out, f)
		}
	}
	return out
}

// headline sums the result up in one or two sentences.
func headline(c *Context) string {
	n := finding.Count(c.Shown())
	work := n.Total - n.BySeverity[algo.Info]
	switch {
	case n.Total == 0:
		return "No cryptography was found."
	case work == 0:
		return plural(n.Total, "use", "uses") + " of cryptography found, and none needs work."
	}
	s := fmt.Sprintf("%s of cryptography found. %s work.", plural(n.Total, "use", "uses"), plural(work, "needs", "need"))
	high, short := 0, 0
	for _, f := range c.Shown() {
		if f.Severity == algo.High {
			high++
			if f.Algorithm.TooShortToday() {
				short++
			}
		}
	}
	switch {
	case high == 0:
	case high == 1 && short == 1:
		s += " Start with the one to do first, where the key is too short even today."
	case high == 1:
		s += " Start with the one to do first. It protects data that an attacker could record today and decrypt later."
	case short == high:
		s += fmt.Sprintf(" Start with the %d to do first, where the keys are too short even today.", high)
	default:
		s += fmt.Sprintf(" Start with the %d to do first. They protect data that an attacker could record today and decrypt later", high)
		if short > 0 {
			s += ", or use keys that are too short even today"
		}
		s += "."
	}
	return s
}

var severityTitle = map[algo.Severity]string{algo.High: "Do first", algo.Medium: "Plan", algo.Low: "Review", algo.Info: "Nothing to do"}
