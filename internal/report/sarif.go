package report

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
)

type m = map[string]any

var sarifRules = []struct {
	id, name, short, full, level, severity string
	match                                  func(algo.Assessment) bool
}{
	{"pqc/harvest-now-decrypt-later", "HarvestNowDecryptLater", "Data protected here can be recorded now and decrypted later",
		"A key exchange or encryption method that a large quantum computer can break. Data captured today is at risk, so these places come first.", "error", "7.5",
		func(r algo.Assessment) bool { return r.Threat == algo.Harvest }},
	{"pqc/future-forgery", "FutureForgery", "Signatures made here can be forged by a quantum computer",
		"A signature algorithm that a large quantum computer can break. It is safe until such a computer exists, so plan the move by how long the signatures must hold.", "warning", "5.0",
		func(r algo.Assessment) bool { return r.Threat == algo.Forgery }},
	{"pqc/quantum-vulnerable-key", "QuantumVulnerableKey", "A quantum computer can recover this key",
		"A public-key pair whose use is not visible at this place. It is urgent if it encrypts data and less so if it signs.", "warning", "5.0",
		func(r algo.Assessment) bool { return r.Threat == algo.KeyUse }},
	{"pqc/weak-today", "WeakToday", "This algorithm is weak without a quantum computer",
		"An algorithm or protocol version with practical attacks on ordinary computers.", "warning", "5.5",
		func(r algo.Assessment) bool { return r.Class == algo.Weak }},
	{"pqc/needs-review", "NeedsReview", "The algorithm used here is not visible",
		"Cryptography is used, but the algorithm is chosen at run time or stored in an encrypted file.", "note", "2.0",
		func(r algo.Assessment) bool { return r.Class == algo.Review }},
}

// SARIF writes the findings that need work for code scanning tools. With a
// baseline, each result says whether it is new.
func SARIF(w io.Writer, c *Context) error {
	rules, index := []m{}, map[string]int{}
	for i, r := range sarifRules {
		index[r.id] = i
		rules = append(rules, m{
			"id": r.id, "name": r.name,
			"shortDescription":     m{"text": r.short},
			"fullDescription":      m{"text": r.full},
			"defaultConfiguration": m{"level": r.level},
			"properties":           m{"security-severity": r.severity, "precision": "high", "tags": []string{"security", "cryptography", "post-quantum"}},
		})
	}
	results := []m{}
	for _, f := range needsWork(c.Shown()) {
		id := ""
		for _, r := range sarifRules {
			if r.match(f.Assessment) {
				id = r.id
				break
			}
		}
		text := f.Algorithm.Name + " used for " + f.Use + ". " + f.Reason
		for _, s := range []string{f.Note, f.Advice} {
			if s != "" {
				text += " " + s
			}
		}
		file := f.File
		if f.Project != "" {
			file = f.Project + "/" + file
		}
		loc := m{"artifactLocation": m{"uri": (&url.URL{Path: file}).EscapedPath()}}
		if strings.Contains(strings.SplitN(file, "/", 2)[0], ":") {
			loc = m{"artifactLocation": m{"uri": "./" + (&url.URL{Path: file}).EscapedPath()}}
		}
		if f.Line > 0 {
			loc["region"] = m{"startLine": f.Line, "startColumn": max(f.Column, 1)}
		}
		res := m{
			"ruleId": id, "ruleIndex": index[id],
			"level":               map[algo.Severity]string{algo.High: "error", algo.Medium: "warning", algo.Low: "note"}[f.Severity],
			"message":             m{"text": text},
			"locations":           []m{{"physicalLocation": loc}},
			"partialFingerprints": m{"cipherglass/v1": f.ID},
			"properties":          m{"algorithm": f.Algorithm.Name, "use": f.Use, "detector": f.Rule},
		}
		if c.Known != nil {
			res["baselineState"] = map[bool]string{true: "unchanged", false: "new"}[c.Known[f.ID]]
		}
		results = append(results, res)
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(m{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []m{{
			"tool":       m{"driver": m{"name": Tool, "version": Version, "rules": rules}},
			"columnKind": "utf16CodeUnits",
			"results":    results,
		}},
	})
}
