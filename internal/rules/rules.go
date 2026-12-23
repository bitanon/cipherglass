// Package rules finds cryptography in source code and configuration. Each
// rule names a library call, and the shared engine reads its arguments.
package rules

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/source"
)

// The uses a finding can have.
const (
	KeyGen      = "key generation"
	KeyImport   = "key loading"
	Sign        = "signing"
	Verify      = "signature check"
	SignVerify  = "signatures"
	Encrypt     = "encryption"
	KeyExchange = "key exchange"
	Hashing     = "hashing"
	MACs        = "message authentication"
	Derive      = "key derivation"
	Password    = "password hashing"
	Tokens      = "token signing"
	TLSConfig   = "TLS configuration"
	SSHConfig   = "SSH configuration"
	CertUse     = "certificate"
)

// Hit is one algorithm found at an offset.
type Hit struct {
	Rule      string
	Algorithm algo.Algorithm
	Use       string
	Offset    int
	Note      string
	// Fallback marks a classical algorithm offered beside a post-quantum one.
	Fallback bool
	// Checksum marks a hash that the code says is not used for security.
	Checksum bool
}

// rule matches a pattern and turns each match into hits.
type rule struct {
	id string
	// needs must match the file's code, usually an import, before the rule
	// runs. It keeps a method that happens to be called "sign" out.
	needs string
	// match runs over the code with string contents blanked out.
	match string
	// inStrings makes match run over the code with its strings instead.
	inStrings bool
	emit      func(c *call)

	reNeeds, reMatch *regexp.Regexp
}

var byLang = map[source.Lang][]*rule{}

func register(rules []rule, langs ...source.Lang) {
	for i := range rules {
		r := &rules[i]
		r.reMatch = regexp.MustCompile(r.match)
		if r.needs != "" {
			r.reNeeds = regexp.MustCompile(r.needs)
		}
		for _, l := range langs {
			byLang[l] = append(byLang[l], r)
		}
	}
}

// Scan runs every rule for the file's language.
func Scan(f *source.File) []Hit {
	var hits []Hit
	needs := map[string]bool{}
	var imports names
	if len(importsByLang[f.Lang]) > 0 {
		imports = importedNames(f)
	}
	for _, r := range byLang[f.Lang] {
		if r.needs != "" {
			ok, done := needs[r.needs]
			if !done {
				ok = r.reNeeds.Match(f.Code) || r.reNeeds.Match(f.Imports)
				needs[r.needs] = ok
			}
			if !ok {
				continue
			}
		}
		text := f.Bare
		if r.inStrings {
			text = f.Code
		}
		for _, m := range r.reMatch.FindAllSubmatchIndex(text, -1) {
			if declares(f.Bare, m[0], m[1]) || constructors[f.Lang] && ownClass(f.Bare, m[0], m[1]) {
				continue
			}
			c := &call{f: f, r: r, m: m, text: text, hits: &hits, names: imports}
			start := len(hits)
			r.emit(c)
			if len(hits) > start && imports.local(text, m[0], m[1]) {
				// The project's own helper: only a named algorithm counts.
				hits = append(hits[:start], slices.DeleteFunc(hits[start:], func(h Hit) bool { return h.Algorithm.Primitive == algo.Unknown })...)
			}
		}
	}
	scanImports(f, imports, &hits)
	return Dedupe(f, hits)
}

// constructors lists the languages where a constructor's declaration looks
// like a call of it.
var constructors = map[source.Lang]bool{source.Dart: true, source.Java: true, source.Kotlin: true, source.Scala: true}

var reDeclares = regexp.MustCompile(`\b(?:def|class|function\*?|func|fun|fn|interface|struct|enum|trait|object)\s+(?:self\.)?$`)

// declares reports whether a match names something that the code defines
// itself, such as "def md5(", or compares with a value.
func declares(text []byte, start, end int) bool {
	for start < end && !isWord(text[start]) {
		start++
	}
	line := start
	for line > 0 && text[line-1] != '\n' {
		line--
	}
	before := text[line:start]
	trimmed := bytes.TrimRight(before, " \t")
	return reDeclares.Match(before) || bytes.HasSuffix(trimmed, []byte("!=")) || bytes.HasSuffix(trimmed, []byte("=="))
}

func isWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// HybridNote explains a classical exchange beside ML-KEM in one file.
const HybridNote = "This file also uses ML-KEM, so this is probably half of a hybrid key exchange or a fallback for older peers."

// MarkHybrids finds classical key exchange in a file that also runs a
// post-quantum one. The two are nearly always combined.
func MarkHybrids(hits []Hit) {
	inCode := func(h *Hit) bool { return h.Use != TLSConfig && h.Use != SSHConfig }
	pq := false
	for i := range hits {
		h := &hits[i]
		pq = pq || inCode(h) && h.Algorithm.IsPostQuantum() && h.Algorithm.Primitive == algo.KEM
	}
	if !pq {
		return
	}
	for i := range hits {
		h := &hits[i]
		if inCode(h) && !h.Algorithm.IsPostQuantum() && h.Algorithm.Primitive == algo.KeyAgreement && h.Algorithm.Family != "DH" && h.Note == "" {
			h.Fallback, h.Note = true, HybridNote
		}
	}
}

// call is one match of a rule.
type call struct {
	f     *source.File
	r     *rule
	m     []int
	text  []byte
	hits  *[]Hit
	path  []string // the groups of an import rule's path
	names names

	parsed bool
	args   []source.Span
	end    int
}

// group returns a capture group of the match.
func (c *call) group(i int) string {
	if 2*i+1 >= len(c.m) || c.m[2*i] < 0 {
		return ""
	}
	return string(c.f.Code[c.m[2*i]:c.m[2*i+1]])
}

// arguments splits the argument list when the match ends at a bracket.
func (c *call) arguments() []source.Span {
	if !c.parsed {
		c.parsed = true
		c.args, c.end = c.f.Args(c.m[1] - 1)
	}
	return c.args
}

func (c *call) arg(i int) string {
	if a := c.arguments(); i < len(a) {
		return c.f.Text(a[i])
	}
	return ""
}

// whole is the span of the argument list, or of the rest of the line.
func (c *call) whole() source.Span {
	c.arguments()
	if c.end > c.m[1] {
		return source.Span{Start: c.m[1] - 1, End: c.end}
	}
	end := c.m[1]
	for end < len(c.f.Bare) && c.f.Bare[end] != '\n' {
		end++
	}
	return source.Span{Start: c.m[1], End: end}
}

func (c *call) str(i int) string { return c.f.Resolve(c.arg(i)).Str }
func (c *call) num(i int) int    { return c.f.Resolve(c.arg(i)).Int }

var reNamedArg = regexp.MustCompile(`^\w+\s*[=:]\s*`)

// anyNum is the first argument that is a plausible key size.
func (c *call) anyNum() int {
	for i := range c.arguments() {
		v := c.f.Resolve(reNamedArg.ReplaceAllString(c.arg(i), ""))
		if n := v.Int; n >= 128 && n <= 16384 && n%8 == 0 {
			return n
		}
	}
	return 0
}

// key reads a named argument anywhere in the call.
func (c *call) key(name string) (source.Value, string) {
	if s, ok := c.f.Key(c.whole(), name); ok {
		t := c.f.Text(s)
		return c.f.Resolve(t), t
	}
	return source.Value{}, ""
}

func (c *call) add(use string, list ...algo.Algorithm) {
	c.addAt(c.m[0], use, "", list...)
}

func (c *call) note(use, note string, list ...algo.Algorithm) {
	c.addAt(c.m[0], use, note, list...)
}

func (c *call) addAt(off int, use, note string, list ...algo.Algorithm) {
	for off < len(c.f.Bare) && (c.f.Bare[off] == ' ' || c.f.Bare[off] == '\n' || c.f.Bare[off] == '\t') {
		off++
	}
	for _, a := range list {
		*c.hits = append(*c.hits, Hit{Rule: c.r.id, Algorithm: a, Use: use, Offset: off, Note: note})
	}
}

// name reports the algorithm written in a string. When expr is not empty
// and cannot be read, the use is reported as one to review.
func (c *call) name(use, expr string, hint algo.Primitive) {
	v := c.f.Resolve(expr)
	if v.IsStr {
		c.add(use, algo.Parse(v.Str, hint)...)
		return
	}
	if expr != "" {
		c.unknown(use)
	}
}

func (c *call) unknown(use string) {
	what := map[string]string{Hashing: "hash", Encrypt: "cipher", KeyGen: "key type", KeyExchange: "key exchange",
		MACs: "MAC", Sign: "signature", SignVerify: "signature", Verify: "signature", Derive: "key derivation", Tokens: "token algorithm"}[use]
	if what == "" {
		what = "algorithm"
	}
	c.note(use, "The algorithm is chosen at run time.", algo.Unresolved(what))
}

// groups reports a list of key exchange groups.
func (c *call) groups(use string, list []algo.Algorithm) {
	start := len(*c.hits)
	c.add(use, list...)
	MarkGroups((*c.hits)[start:])
}

// MarkGroups explains the hits of one key exchange list. Classical groups
// are only a fallback when a post-quantum group is offered with them.
func MarkGroups(hits []Hit) {
	pq := false
	for _, h := range hits {
		pq = pq || h.Algorithm.IsPostQuantum()
	}
	for i := range hits {
		h := &hits[i]
		if h.Algorithm.IsPostQuantum() {
			continue
		}
		if pq {
			h.Fallback = true
			h.Note = "Offered next to a post-quantum group, for peers that do not support one yet."
		} else {
			h.Note = "This list turns off the post-quantum groups that newer TLS and SSH libraries offer by default."
		}
	}
}

// Emitters shared by many rules.

// fixed reports the same algorithm on every match.
func fixed(use string, list ...algo.Algorithm) func(*call) {
	return func(c *call) { c.add(use, list...) }
}

// named reports the algorithm with this name on every match.
func named(use, name string, hint algo.Primitive) func(*call) {
	return fixed(use, algo.Parse(name, hint)...)
}

// argName reads the algorithm from string argument i.
func argName(use string, i int, hint algo.Primitive) func(*call) {
	return func(c *call) { c.name(use, c.arg(i), hint) }
}

// groupName reads the algorithm from capture group 1.
func groupName(use string, hint algo.Primitive) func(*call) {
	return func(c *call) { c.add(use, algo.Parse(c.group(1), hint)...) }
}

// rsaBits reports an RSA key with the first key size among the arguments.
func rsaBits(use string) func(*call) {
	return func(c *call) { c.add(use, algo.NewRSA(algo.PublicKey, c.anyNum())) }
}

// useFor picks the use that fits an algorithm read from a name.
func useFor(a algo.Algorithm) string {
	switch a.Primitive {
	case algo.Signature:
		return SignVerify
	case algo.Encryption, algo.AEAD, algo.BlockCipher, algo.StreamCipher, algo.KeyWrap:
		return Encrypt
	case algo.KeyAgreement, algo.KEM:
		return KeyExchange
	case algo.Hash, algo.XOF:
		return Hashing
	case algo.MAC:
		return MACs
	case algo.KDF:
		return Derive
	}
	return KeyGen
}

func isIdent(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\n(){}\"'")
}

// Dedupe removes repeats on one line: the same algorithm twice, and a vague
// hit ("RSA") beside a precise one ("RSA-2048") of the same family.
func Dedupe(f *source.File, hits []Hit) []Hit {
	byLine := map[int][]int{}
	var lines []int
	for i, h := range hits {
		l, _ := f.Position(h.Offset)
		if byLine[l] == nil {
			lines = append(lines, l)
		}
		byLine[l] = append(byLine[l], i)
	}
	drop := make([]bool, len(hits))
	for _, l := range lines {
		on := byLine[l]
		for x, i := range on {
			for y, j := range on {
				if i == j || drop[j] {
					continue
				}
				a, b := hits[i].Algorithm, hits[j].Algorithm
				if a.Name == b.Name && x > y || lessPrecise(a, b) {
					drop[i] = true
					break
				}
			}
		}
	}
	out := hits[:0:0]
	for i, h := range hits {
		if !drop[i] {
			out = append(out, h)
		}
	}
	return out
}

// lessPrecise reports whether b says all that a says and more.
func lessPrecise(a, b algo.Algorithm) bool {
	switch {
	case a.Primitive == algo.Unknown:
		return b.Primitive != algo.Unknown
	case a.Family == "EC":
		// A bare curve beside the ECDSA or ECDH that uses it.
		if b.Family == "ECDSA" || b.Family == "ECDH" || b.Family == "ECIES" {
			return a.Curve == "" || a.Curve == b.Curve
		}
	case a.Primitive == algo.Hash || a.Primitive == algo.XOF || a.Primitive == algo.Protocol:
		return false
	}
	if a.Family != b.Family || a.Name == b.Name {
		return false
	}
	covers := func(x, y string) bool { return x == "" || x == y }
	return (a.Bits == 0 || a.Bits == b.Bits) && covers(a.Curve, b.Curve) && covers(a.Mode, b.Mode) &&
		covers(a.Padding, b.Padding) && covers(a.Digest, b.Digest)
}
