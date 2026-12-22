package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"

	"github.com/dipu-bd/pqc-scanner/internal/algo"
	"github.com/dipu-bd/pqc-scanner/internal/finding"
	"github.com/dipu-bd/pqc-scanner/internal/policy"
)

//go:embed report.html
var page string

// The timeline covers these years.
const firstYear, lastYear = 2026, 2036

type htmlRow struct {
	Name    string
	Count   int
	Verdict string
	// Segments are the shares of the bar, in percent.
	Allowed, Deprecated, Disallowed float64
}

type htmlCert struct {
	Subject, Issuer, Key, Expires, Place string
	CA                                   bool
	Late                                 bool
}

type htmlAlgorithm struct {
	Name, Class, ClassKey, Verdict, Category string
	Count                                    int
}

type htmlProject struct {
	Name                              string
	High, Medium, Low, Safe, PKC, PQC int
}

const placesPerGroup = 300

// HTML writes a report that is one file, works offline and prints well.
func HTML(w io.Writer, c *Context) error {
	shown := c.Shown()
	counts := finding.Count(shown)
	work := groups(needsWork(shown), c.Policy)

	// One timeline row for each family that needs work, or more when the
	// policy treats its key sizes differently.
	var rows []htmlRow
	at := map[string]int{}
	for _, g := range work {
		if g.Class == algo.Review {
			continue
		}
		key := g.Algorithm.Family + "|" + g.Verdict.String()
		if i, ok := at[key]; ok {
			rows[i].Count += len(g.Findings)
			if rows[i].Name != g.Algorithm.Name {
				rows[i].Name = g.Algorithm.Family
				if rows[i].Name == "EC" {
					rows[i].Name = "EC key"
				}
			}
			continue
		}
		at[key] = len(rows)
		rows = append(rows, timeline(g.Algorithm.Name, len(g.Findings), g.Verdict))
	}
	hidden := 0
	if len(rows) > 14 {
		hidden = len(rows) - 14
		rows = rows[:14]
	}
	var years []int
	for y := firstYear; y <= lastYear; y++ {
		years = append(years, y)
	}

	var certs []htmlCert
	for _, f := range shown {
		if f.Certificate == nil || f.Use != "certificate" {
			continue
		}
		v := c.Policy.Judge(f.Algorithm)
		end := v.DeprecatedAfter
		if end == 0 {
			end = v.DisallowedAfter
		}
		day := f.Certificate.NotAfter[:10]
		certs = append(certs, htmlCert{Subject: f.Certificate.Subject, Issuer: f.Certificate.Issuer, Key: f.Algorithm.Name, Expires: day, Place: place(&f), CA: f.Certificate.CA,
			Late: end != 0 && day > fmt.Sprintf("%d-12-31", end)})
	}
	sort.SliceStable(certs, func(i, j int) bool { return certs[i].Expires > certs[j].Expires })

	index := map[string]int{}
	var inventory []htmlAlgorithm
	for _, f := range shown {
		k := f.Algorithm.Name + "|" + string(f.Class)
		if i, ok := index[k]; ok {
			inventory[i].Count++
			continue
		}
		index[k] = len(inventory)
		cat := ""
		switch {
		case f.Category > 0:
			cat = fmt.Sprint(f.Category)
		case f.Category == 0:
			cat = "none"
		}
		inventory = append(inventory, htmlAlgorithm{Name: f.Algorithm.Name, Class: classTitle[f.Class], ClassKey: string(f.Class), Verdict: c.Policy.Judge(f.Algorithm).String(), Category: cat, Count: 1})
	}
	sort.SliceStable(inventory, func(i, j int) bool {
		a, b := inventory[i], inventory[j]
		if a.ClassKey != b.ClassKey {
			return classOrder(a.ClassKey) < classOrder(b.ClassKey)
		}
		return a.Count > b.Count
	})

	var projects []htmlProject
	if len(c.Result.Projects) > 0 {
		by := map[string][]finding.Finding{}
		for _, f := range shown {
			by[f.Project] = append(by[f.Project], f)
		}
		for _, name := range c.Result.Projects {
			n := finding.Count(by[name])
			projects = append(projects, htmlProject{Name: name, High: n.BySeverity[algo.High], Medium: n.BySeverity[algo.Medium], Low: n.BySeverity[algo.Low], Safe: n.BySeverity[algo.Info], PKC: n.PublicKey, PQC: n.PublicKeySafe})
		}
		sort.SliceStable(projects, func(i, j int) bool { return projects[i].High > projects[j].High })
	}

	var langs []string
	for l := range c.Result.Languages {
		langs = append(langs, l)
	}
	sort.Slice(langs, func(i, j int) bool {
		a, b := c.Result.Languages[langs[i]], c.Result.Languages[langs[j]]
		return a > b || a == b && langs[i] < langs[j]
	})

	t, err := template.New("report").Funcs(template.FuncMap{
		"place":    func(f finding.Finding) string { return place(&f) },
		"priority": func(s algo.Severity) string { return severityTitle[s] },
		"plural":   plural,
		"first": func(list []finding.Finding) []finding.Finding {
			return list[:min(len(list), placesPerGroup)]
		},
		"more": func(list []finding.Finding) int { return max(0, len(list)-placesPerGroup) },
		"pct":  func(f float64) template.CSS { return template.CSS(fmt.Sprintf("%.2f%%", f)) },
	}).Parse(page)
	if err != nil {
		return err
	}
	return t.Execute(w, map[string]any{
		"Tool": Tool, "Version": Version, "R": c.Result, "Policy": c.Policy, "Date": c.Result.Date[:10],
		"Headline": headline(c), "High": counts.BySeverity[algo.High], "Medium": counts.BySeverity[algo.Medium], "Low": counts.BySeverity[algo.Low],
		"PublicKey": counts.PublicKey, "PublicKeySafe": counts.PublicKeySafe, "Total": counts.Total,
		"Rows": rows, "Hidden": hidden, "Years": years, "Groups": work, "Certs": certs, "Inventory": inventory, "Projects": projects,
		"Languages": strings.Join(langs, ", "), "TestsLeftOut": map[bool]int{false: len(c.Result.Findings) - len(shown)}[c.Tests],
	})
}

var classTitle = map[algo.Class]string{algo.Vulnerable: "Quantum-vulnerable", algo.Weak: "Weak today", algo.Review: "Not visible", algo.Safe: "No action"}

func classOrder(c string) int {
	for i, x := range algo.Classes {
		if string(x) == c {
			return i
		}
	}
	return len(algo.Classes)
}

func timeline(name string, n int, v policy.Verdict) htmlRow {
	span := float64(lastYear - firstYear + 1)
	at := func(year int) float64 { // the end of a year, as a share of the bar
		return min(100, max(0, float64(year-firstYear+1)/span*100))
	}
	r := htmlRow{Name: name, Count: n, Verdict: v.String()}
	end := 100.0
	if v.DisallowedAfter != 0 {
		end = at(v.DisallowedAfter)
	}
	r.Allowed = end
	if v.DeprecatedAfter != 0 && v.DeprecatedAfter < v.DisallowedAfter {
		r.Allowed = at(v.DeprecatedAfter)
	}
	r.Deprecated = end - r.Allowed
	r.Disallowed = 100 - end
	return r
}
