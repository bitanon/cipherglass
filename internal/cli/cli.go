// Package cli is the command line.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/finding"
	"github.com/bitanon/cipherglass/internal/policy"
	"github.com/bitanon/cipherglass/internal/report"
	"github.com/bitanon/cipherglass/internal/scan"
)

// Exit codes.
const (
	OK     = 0
	Failed = 1 // findings at or above --fail-on
	Error  = 2 // wrong use, or the scan could not run
)

const usage = `%[1]s finds the cryptography in a codebase, shows what a quantum
computer could break, and says what to move to.

Usage:
  %[1]s scan [path] [options]       scan a directory or a file (default: .)
  %[1]s combine a.json b.json ...   join the JSON results of several projects
  %[1]s policies                    list the transition policies
  %[1]s version

Options:
  -o, --output FILE     write a report, and repeat for more than one. The name
                        picks the format: .html .json .sarif .cbom.json .md .txt
  -f, --format NAME     what to print: text (default), json, sarif, cbom, html,
                        markdown or none
      --policy ID       nist (default), cnsa2 or asd
      --as-of DATE      apply the policy to a future day, as YYYY-MM-DD
      --fail-on LEVEL   exit with 1 on findings of this level or higher: high,
                        medium, low, or policy for what the policy does not allow
      --baseline FILE   count only findings that are not in this baseline
      --write-baseline FILE
                        accept the present findings as the baseline
      --exclude GLOB    leave out paths, and repeat for more than one
      --include-tests   include tests, docs and examples in reports and --fail-on
      --include-vendored
                        also scan dependency and build directories
      --no-snippets     leave source lines out of every report
      --name NAME       the project's name in reports
      --all             print every place, and not only the first few

Settings can also be in .cipherglass.json. A comment with
"cipherglass:ignore" and a reason turns off the findings of its line.
Nothing is sent anywhere: the scan only reads files.
`

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

type options struct {
	outputs, exclude                 list
	format, policy, asOf, failOn     string
	baseline, writeBaseline, name    string
	tests, vendored, noSnippets, all bool
}

// Run runs the program and returns its exit code.
func Run(args []string, stdout, stderr io.Writer, color bool) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s: %v\n", report.Tool, err)
		return Error
	}
	if len(args) == 0 {
		fmt.Fprintf(stdout, usage, report.Tool)
		return OK
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintf(stdout, usage, report.Tool)
		return OK
	case "version", "--version":
		fmt.Fprintln(stdout, report.Tool, report.Version)
		return OK
	case "policies":
		for _, p := range policy.All {
			fmt.Fprintf(stdout, "%-7s %s\n        %s\n        %s\n        %s\n", p.ID, p.Name, p.Who, p.Terms, p.Source)
		}
		return OK
	case "scan", "combine":
	default:
		return fail(fmt.Errorf("unknown command %q. Run %s help", args[0], report.Tool))
	}

	o, paths, err := parse(args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(stdout, usage, report.Tool)
		return OK
	}
	if err != nil {
		return fail(err)
	}
	var r *finding.Result
	if args[0] == "scan" {
		r, err = runScan(o, paths)
	} else {
		r, err = combine(o, paths)
	}
	if err != nil {
		return fail(err)
	}
	r.Tool, r.Version = report.Tool, report.Version
	code, err := finish(o, r, stdout, stderr, color)
	if err != nil {
		return fail(err)
	}
	return code
}

// parse reads options and paths in any order.
func parse(args []string) (*options, []string, error) {
	o := &options{}
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Var(&o.outputs, "output", "")
	fs.Var(&o.outputs, "o", "")
	fs.Var(&o.exclude, "exclude", "")
	fs.StringVar(&o.format, "format", "", "")
	fs.StringVar(&o.format, "f", "", "")
	fs.StringVar(&o.policy, "policy", "", "")
	fs.StringVar(&o.asOf, "as-of", "", "")
	fs.StringVar(&o.failOn, "fail-on", "", "")
	fs.StringVar(&o.baseline, "baseline", "", "")
	fs.StringVar(&o.writeBaseline, "write-baseline", "", "")
	fs.StringVar(&o.name, "name", "", "")
	fs.BoolVar(&o.tests, "include-tests", false, "")
	fs.BoolVar(&o.vendored, "include-vendored", false, "")
	fs.BoolVar(&o.noSnippets, "no-snippets", false, "")
	fs.BoolVar(&o.all, "all", false, "")
	var paths []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, nil, err
		}
		if fs.NArg() == 0 {
			return o, paths, nil
		}
		paths = append(paths, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func runScan(o *options, paths []string) (*finding.Result, error) {
	root := "."
	if len(paths) > 1 {
		return nil, errors.New("scan takes one path. Scan each project and join the results with combine")
	}
	if len(paths) == 1 {
		root = paths[0]
	}
	s, err := scan.LoadSettings(root)
	if err != nil {
		return nil, err
	}
	pick := func(flag *string, setting string) {
		if *flag == "" {
			*flag = setting
		}
	}
	pick(&o.name, s.Name)
	pick(&o.policy, s.Policy)
	pick(&o.failOn, s.FailOn)
	if o.baseline == "" && s.Baseline != "" {
		o.baseline = filepath.Join(root, s.Baseline)
	}
	o.tests = o.tests || s.IncludeTests
	return scan.Dir(root, scan.Options{Name: o.name, Exclude: append(s.Exclude, o.exclude...), Vendored: o.vendored, NoSnippets: o.noSnippets, Now: time.Now()})
}

func combine(o *options, paths []string) (*finding.Result, error) {
	if len(paths) == 0 {
		return nil, errors.New("combine needs the JSON results of at least one scan")
	}
	out := &finding.Result{Project: o.name, Date: time.Now().UTC().Format(time.RFC3339), Languages: map[string]int{}, Findings: []finding.Finding{}, Libraries: []finding.Library{}}
	used := map[string]bool{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var r finding.Result
		if err := json.Unmarshal(b, &r); err != nil || r.Tool == "" {
			return nil, fmt.Errorf("%s is not a JSON result of %s scan", p, report.Tool)
		}
		if len(r.Projects) > 0 {
			return nil, fmt.Errorf("%s is already a combined result. Combine the single results instead", p)
		}
		if used[r.Project] {
			return nil, fmt.Errorf("two results are named %q. Give each scan its own --name", r.Project)
		}
		used[r.Project] = true
		out.Projects = append(out.Projects, r.Project)
		for _, f := range r.Findings {
			f.Project = r.Project
			f.ID = r.Project + ":" + f.ID
			if o.noSnippets {
				f.Snippet = ""
			}
			out.Findings = append(out.Findings, f)
		}
		for _, l := range r.Libraries {
			l.Project = r.Project
			out.Libraries = append(out.Libraries, l)
		}
		for k, v := range r.Languages {
			out.Languages[k] += v
		}
		for _, s := range r.Skipped {
			s.Example = r.Project + "/" + s.Example
			out.Skipped = append(out.Skipped, s)
		}
		out.Files += r.Files
		out.Ignored += r.Ignored
	}
	if out.Project == "" {
		out.Project = fmt.Sprintf("%d projects", len(paths))
	}
	finding.Sort(out.Findings)
	return out, nil
}

// entry is one accepted finding. Only the ID counts. The rest makes a change
// to the baseline readable in a review.
type entry struct {
	ID        string `json:"id"`
	Algorithm string `json:"algorithm"`
	Use       string `json:"use"`
	File      string `json:"file"`
}

type baselineFile struct {
	Tool     string  `json:"tool"`
	Accepted []entry `json:"accepted"`
}

func readBaseline(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var f baselineFile
	if err := json.Unmarshal(b, &f); err != nil || f.Tool == "" {
		return nil, fmt.Errorf("%s is not a baseline. Make one with --write-baseline", path)
	}
	known := map[string]bool{}
	for _, e := range f.Accepted {
		known[e.ID] = true
	}
	return known, nil
}

func writeBaseline(path string, found []finding.Finding) error {
	f := baselineFile{Tool: report.Tool, Accepted: []entry{}}
	for _, x := range found {
		if x.Severity > algo.Info {
			f.Accepted = append(f.Accepted, entry{x.ID, x.Algorithm.Name, x.Use, x.File})
		}
	}
	sort.Slice(f.Accepted, func(i, j int) bool {
		a, b := f.Accepted[i], f.Accepted[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.ID < b.ID
	})
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func finish(o *options, r *finding.Result, stdout, stderr io.Writer, color bool) (int, error) {
	if o.policy == "" {
		o.policy = policy.All[0].ID
	}
	p, err := policy.Find(o.policy)
	if err != nil {
		return Error, err
	}
	asOf := time.Now().UTC()
	if o.asOf != "" {
		if asOf, err = time.Parse("2006-01-02", o.asOf); err != nil {
			return Error, fmt.Errorf("--as-of needs a date such as 2031-01-01, not %q", o.asOf)
		}
	}
	var gate func(finding.Finding) bool
	switch o.failOn {
	case "", "none":
	case "policy":
		gate = func(f finding.Finding) bool { return !f.Checksum && p.Judge(f.Algorithm).At(asOf) == policy.Disallowed }
	default:
		level, err := algo.ParseSeverity(o.failOn)
		if err != nil || level == algo.Info {
			return Error, fmt.Errorf("--fail-on takes high, medium, low or policy, not %q", o.failOn)
		}
		gate = func(f finding.Finding) bool { return f.Severity >= level }
	}
	c := &report.Context{Result: r, Policy: p, AsOf: asOf, Tests: o.tests, Color: color, All: o.all}
	if o.baseline != "" {
		if c.Known, err = readBaseline(o.baseline); err != nil {
			return Error, err
		}
	}
	for _, path := range o.outputs {
		format := report.FormatOf(path)
		if format == "" {
			return Error, fmt.Errorf("cannot tell the format of %q. Use .html, .json, .sarif, .cbom.json, .md or .txt", path)
		}
		if err := writeFile(path, format, c); err != nil {
			return Error, err
		}
	}
	if o.format == "" {
		o.format = "text"
	}
	if o.format != "none" {
		write, ok := report.Formats[o.format]
		if !ok {
			return Error, fmt.Errorf("unknown format %q", o.format)
		}
		if err := write(stdout, c); err != nil {
			return Error, err
		}
	}
	if o.writeBaseline != "" {
		if err := writeBaseline(o.writeBaseline, c.Shown()); err != nil {
			return Error, err
		}
		fmt.Fprintf(stderr, "%s: wrote the baseline to %s\n", report.Tool, o.writeBaseline)
	}
	if gate != nil {
		n := 0
		for _, f := range c.New() {
			if gate(f) {
				n++
			}
		}
		if n > 0 {
			noun := "findings"
			if n == 1 {
				noun = "finding"
			}
			fmt.Fprintf(stderr, "%s: failed, because --fail-on %s matches %d %s\n", report.Tool, o.failOn, n, noun)
			return Failed, nil
		}
	}
	return OK, nil
}

func writeFile(path, format string, c *report.Context) error {
	if d := filepath.Dir(path); d != "." {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	plain := *c
	plain.Color, plain.All = false, true
	if err := report.Formats[format](f, &plain); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
