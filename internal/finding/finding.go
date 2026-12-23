// Package finding holds the results of a scan.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
)

// Source is the kind of evidence behind a finding.
type Source string

const (
	Code        Source = "code"
	Config      Source = "config"
	Certificate Source = "certificate"
	Key         Source = "key"
)

// Finding is one use of one algorithm at one place.
type Finding struct {
	// ID stays the same when the code moves within its file.
	ID        string         `json:"id"`
	Rule      string         `json:"rule"`
	Algorithm algo.Algorithm `json:"algorithm"`
	algo.Assessment
	// Use says what the code does: "key generation", "signing" and so on.
	Use      string `json:"use"`
	Source   Source `json:"source"`
	Language string `json:"language,omitempty"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
	Reason   string `json:"reason"`
	Advice   string `json:"advice,omitempty"`
	// Note adds what is particular to this place, such as a certificate's
	// expiry date.
	Note string `json:"note,omitempty"`
	// Test marks a test, a document or an example.
	Test bool `json:"test,omitempty"`
	// Project is set when the results of several scans are combined.
	Project string `json:"project,omitempty"`
	// Certificate is set on both findings of a certificate.
	Certificate *CertificateInfo `json:"certificate,omitempty"`
	// Fallback marks a classical algorithm that is offered next to a
	// post-quantum one.
	Fallback bool `json:"fallback,omitempty"`
	// Checksum marks a hash that the code says is not used for security.
	Checksum bool `json:"checksum,omitempty"`
}

// CertificateInfo identifies a certificate.
type CertificateInfo struct {
	Subject   string `json:"subject"`
	Issuer    string `json:"issuer"`
	Serial    string `json:"serial"`
	NotBefore string `json:"notBefore"`
	NotAfter  string `json:"notAfter"`
	CA        bool   `json:"ca,omitempty"`
}

// Library is a dependency that provides cryptography.
type Library struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem"`
	File      string `json:"file"`
	Line      int    `json:"line,omitempty"`
	// PostQuantum says what the library offers for the migration.
	PostQuantum string `json:"postQuantum,omitempty"`
	Project     string `json:"project,omitempty"`
}

// Skipped counts what the scan did not read, by reason.
type Skipped struct {
	Reason string `json:"reason"`
	Files  int    `json:"files"`
	// Example is one of the paths.
	Example string `json:"example,omitempty"`
}

// Result is a whole scan.
type Result struct {
	Tool      string         `json:"tool"`
	Version   string         `json:"version"`
	Project   string         `json:"project"`
	Projects  []string       `json:"projects,omitempty"`
	Date      string         `json:"date"`
	Files     int            `json:"filesScanned"`
	Languages map[string]int `json:"languages"`
	Findings  []Finding      `json:"findings"`
	Libraries []Library      `json:"libraries"`
	Skipped   []Skipped      `json:"skipped,omitempty"`
	// Ignored counts findings turned off by a comment in the code.
	Ignored int `json:"ignored,omitempty"`
}

// Sort orders findings by severity, then place.
func Sort(list []Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := &list[i], &list[j]
		switch {
		case a.Severity != b.Severity:
			return a.Severity > b.Severity
		case a.Project != b.Project:
			return a.Project < b.Project
		case a.File != b.File:
			return a.File < b.File
		case a.Line != b.Line:
			return a.Line < b.Line
		case a.Column != b.Column:
			return a.Column < b.Column
		}
		return a.Algorithm.Name < b.Algorithm.Name
	})
}

// SetIDs gives each finding an ID built from its rule, algorithm, file and
// source line, but not its line number, so that edits elsewhere in the file
// do not make an old finding look new. Equal lines are told apart by order.
func SetIDs(list []Finding, lineOf func(f *Finding) string) {
	seen := map[string]int{}
	for i := range list {
		f := &list[i]
		base := strings.Join([]string{f.Rule, f.Algorithm.Name, f.Use, f.File, strings.Join(strings.Fields(lineOf(f)), " ")}, "\x00")
		n := seen[base]
		seen[base]++
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", base, n)))
		f.ID = hex.EncodeToString(sum[:8])
	}
}

// Counts sums up findings.
type Counts struct {
	Total      int
	ByClass    map[algo.Class]int
	BySeverity map[algo.Severity]int
	// PublicKey and PublicKeySafe count the uses of public-key algorithms,
	// and those among them that are post-quantum.
	PublicKey, PublicKeySafe int
}

// Count sums up findings.
func Count(list []Finding) Counts {
	c := Counts{ByClass: map[algo.Class]int{}, BySeverity: map[algo.Severity]int{}}
	for i := range list {
		f := &list[i]
		c.Total++
		c.ByClass[f.Class]++
		c.BySeverity[f.Severity]++
		if f.Algorithm.IsPublicKey() {
			c.PublicKey++
			if f.Class == algo.Safe {
				c.PublicKeySafe++
			}
		}
	}
	return c
}

// Production returns the findings outside test code.
func Production(list []Finding) []Finding {
	out := make([]Finding, 0, len(list))
	for _, f := range list {
		if !f.Test {
			out = append(out, f)
		}
	}
	return out
}
