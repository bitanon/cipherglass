package rules

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/bitanon/cipherglass/internal/source"
)

// importRule matches the full name of a function that a file imports, such
// as "@noble/hashes/sha2#sha256" or "hashlib.md5". The name that the file
// gives it does not matter, and a function of the same name from another
// module does not match.
type importRule struct {
	id   string
	path string
	emit func(c *call)

	rePath *regexp.Regexp
}

var importsByLang = map[source.Lang][]*importRule{}

func registerImports(rules []importRule, langs ...source.Lang) {
	for i := range rules {
		r := &rules[i]
		r.rePath = regexp.MustCompile(r.path)
		for _, l := range langs {
			importsByLang[l] = append(importsByLang[l], r)
		}
	}
}

// names maps each name that a file imports to its full name.
type names map[string]string

var (
	rePyFrom   = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|(?:\\\r?\n|[^\n;(])+)`)
	rePyImport = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w., \t]+)`)
	rePyItem   = regexp.MustCompile(`([\w.]+)(?:\s+as\s+(\w+))?`)

	reJSImport  = regexp.MustCompile(`\bimport\s+(?:type\s+)?(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s*as\s+([\w$]+))?\s*from\s*["']([^"'\n]+)["']`)
	reJSRequire = regexp.MustCompile(`(?:([\w$]+)|\{([^{}]*)\})\s*=\s*(?:[\w$.]+\s*\(\s*)?require\s*\(\s*["']([^"'\n]+)["']\s*\)\)?(?:\s*\.\s*([\w$]+))?`)
	reJSItem    = regexp.MustCompile(`([\w$]+)(?:\s*(?:\bas\b|:)\s*([\w$]+))?`)

	// A call through a chain of names. Compiled code writes (0, mod.fn)(x).
	reCall = regexp.MustCompile(`([\w$]+(?:\s*\??\.\s*[\w$]+)*)\s*\)?\s*\(`)
	reGap  = regexp.MustCompile(`[\s?]+`)
)

// importedNames reads the imports of a Python, JavaScript or TypeScript file.
func importedNames(f *source.File) names {
	n := names{}
	if f.Lang == source.Python {
		for _, m := range rePyFrom.FindAllSubmatch(f.Bare, -1) {
			for _, it := range rePyItem.FindAllSubmatch(m[2], -1) {
				n.set(string(it[1]), string(it[2]), string(m[1])+"."+string(it[1]))
			}
		}
		for _, m := range rePyImport.FindAllSubmatch(f.Bare, -1) {
			for _, it := range rePyItem.FindAllSubmatch(m[1], -1) {
				path := string(it[1])
				if len(it[2]) == 0 {
					// "import a.b" brings in the name a.
					path, _, _ = strings.Cut(path, ".")
				}
				n.set(path, string(it[2]), path)
			}
		}
		return n
	}
	for _, m := range reJSImport.FindAllSubmatch(f.Code, -1) {
		mod := jsModule(string(m[4]))
		n.set(string(m[1]), "", mod+"#")
		n.set(string(m[3]), "", mod+"#")
		n.items(string(m[2]), mod)
	}
	if bytes.Contains(f.Code, []byte("require")) {
		for _, m := range reJSRequire.FindAllSubmatch(f.Code, -1) {
			mod := jsModule(string(m[3]))
			n.set(string(m[1]), "", mod+"#"+string(m[4]))
			n.items(string(m[2]), mod)
		}
	}
	return n
}

func (n names) set(name, alias, full string) {
	if alias != "" {
		name = alias
	}
	if name != "" {
		n[name] = full
	}
}

func (n names) items(list, mod string) {
	for _, it := range reJSItem.FindAllStringSubmatch(strings.ReplaceAll(list, "type ", ""), -1) {
		full := mod + "#" + it[1]
		if it[1] == "default" {
			full = mod + "#"
		}
		n.set(it[1], it[2], full)
	}
}

func jsModule(s string) string {
	return strings.TrimSuffix(strings.TrimPrefix(s, "node:"), ".js")
}

// full is the full name of a call chain, or "" when it starts with a name
// that the file does not import.
func (n names) full(chain string) string {
	head, rest, dotted := strings.Cut(chain, ".")
	base, ok := n[head]
	if !ok {
		return ""
	}
	rest = strings.TrimPrefix(rest, "default.")
	if !dotted || rest == "default" {
		return base
	}
	if strings.HasSuffix(base, "#") {
		return base + rest
	}
	return base + "." + rest
}

// local reports whether a match starts with a name that a JavaScript file
// imports from its own project, such as a helper called createHash.
func (n names) local(code []byte, start, end int) bool {
	if start > 0 && code[start-1] == '.' {
		return false
	}
	for start < end && !isWord(code[start]) {
		if code[start] == '.' {
			return false
		}
		start++
	}
	stop := start
	for stop < end && (isWord(code[stop]) || code[stop] == '$') {
		stop++
	}
	return strings.HasPrefix(n[string(code[start:stop])], ".")
}

// scanImports runs the import rules over every call in the file.
func scanImports(f *source.File, n names, hits *[]Hit) {
	list := importsByLang[f.Lang]
	if len(list) == 0 || len(n) == 0 {
		return
	}
	found := map[string][]*importRule{}
	for _, m := range reCall.FindAllSubmatchIndex(f.Bare, -1) {
		if m[0] > 0 && f.Bare[m[0]-1] == '.' {
			continue
		}
		full := n.full(string(reGap.ReplaceAll(f.Bare[m[2]:m[3]], nil)))
		if full == "" || declares(f.Bare, m[0], m[1]) {
			continue
		}
		rules, done := found[full]
		if !done {
			for _, r := range list {
				if r.rePath.MatchString(full) {
					rules = append(rules, r)
				}
			}
			found[full] = rules
		}
		for _, r := range rules {
			c := &call{f: f, r: &rule{id: r.id}, m: m, text: f.Bare, hits: hits, names: n, path: r.rePath.FindStringSubmatch(full)}
			r.emit(c)
		}
	}
}

// hashName reads a hash that is passed as a function or an object, such as
// hashes.SHA256() or an imported sha256. It returns "" when unknown.
func (c *call) hashName(expr string) string {
	expr = strings.TrimRight(expr, "() ")
	if strings.ContainsAny(expr, "?:([ ") {
		return "" // chosen at run time
	}
	if full := c.names.full(expr); full != "" {
		expr = full
	}
	return knownHash(expr[strings.LastIndexAny(expr, ".#/")+1:])
}

// part returns a capture group of an import rule's path.
func (c *call) part(i int) string {
	if i < len(c.path) {
		return c.path[i]
	}
	return ""
}
