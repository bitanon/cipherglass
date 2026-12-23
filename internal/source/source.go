// Package source reads source files the way a scanner needs them: with
// comments removed, string literals marked, and calls split into arguments.
// It is a lexer and not a parser, so one small implementation covers every
// language and still never mistakes a comment or a string for code.
package source

import (
	"bytes"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Lang is a language or a kind of configuration file.
type Lang string

const (
	Go         Lang = "Go"
	Python     Lang = "Python"
	Java       Lang = "Java"
	Kotlin     Lang = "Kotlin"
	Scala      Lang = "Scala"
	JavaScript Lang = "JavaScript"
	TypeScript Lang = "TypeScript"
	CSharp     Lang = "C#"
	C          Lang = "C"
	CPP        Lang = "C++"
	Rust       Lang = "Rust"
	PHP        Lang = "PHP"
	Ruby       Lang = "Ruby"
	Swift      Lang = "Swift"
	Dart       Lang = "Dart"
	Shell      Lang = "Shell"
	Terraform  Lang = "Terraform"
	YAML       Lang = "YAML"
	JSON       Lang = "JSON"
	Config     Lang = "Config"
	XML        Lang = "XML"
	// Text is anything else that is readable. Only keys and certificates
	// are looked for in it.
	Text Lang = "Text"
)

var byExt = map[string]Lang{
	".go": Go, ".py": Python, ".pyw": Python, ".pyi": Python,
	".java": Java, ".kt": Kotlin, ".kts": Kotlin, ".scala": Scala, ".sc": Scala, ".groovy": Java,
	".js": JavaScript, ".mjs": JavaScript, ".cjs": JavaScript, ".jsx": JavaScript, ".vue": JavaScript, ".svelte": JavaScript,
	".ts": TypeScript, ".mts": TypeScript, ".cts": TypeScript, ".tsx": TypeScript,
	".cs": CSharp, ".c": C, ".h": C, ".m": C, ".mm": CPP,
	".cc": CPP, ".cpp": CPP, ".cxx": CPP, ".hpp": CPP, ".hh": CPP, ".hxx": CPP, ".inl": CPP,
	".rs": Rust, ".php": PHP, ".phtml": PHP, ".rb": Ruby, ".rake": Ruby, ".gemspec": Ruby,
	".swift": Swift, ".dart": Dart,
	".sh": Shell, ".bash": Shell, ".zsh": Shell, ".ksh": Shell, ".mk": Shell, ".ps1": Shell, ".bat": Shell, ".cmd": Shell,
	".tf": Terraform, ".tfvars": Terraform, ".hcl": Terraform,
	".yml": YAML, ".yaml": YAML, ".json": JSON, ".xml": XML, ".config": XML,
	".conf": Config, ".cnf": Config, ".cfg": Config, ".ini": Config, ".properties": Config, ".toml": Config, ".vhost": Config, ".nginx": Config,
}

var byName = map[string]Lang{
	"dockerfile": Shell, "containerfile": Shell, "makefile": Shell, "gnumakefile": Shell, "justfile": Shell,
	"jenkinsfile": Java, "rakefile": Ruby, "gemfile": Ruby,
	"sshd_config": Config, "ssh_config": Config, "java.security": Config,
}

// Detect names the language of a path.
func Detect(path string) Lang {
	base := strings.ToLower(filepath.Base(path))
	if l, ok := byName[base]; ok {
		return l
	}
	if strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "makefile.") {
		return Shell
	}
	// Templates keep the language of the file they produce.
	for _, t := range []string{".j2", ".tmpl", ".template", ".erb", ".example", ".sample", ".dist", ".in"} {
		base = strings.TrimSuffix(base, t)
	}
	if l, ok := byName[base]; ok {
		return l
	}
	if l, ok := byExt[filepath.Ext(base)]; ok {
		return l
	}
	return Text
}

// File is one source file and the two views the rules match against. Both
// views have the same length as Src, so an offset means the same in all.
type File struct {
	Path string
	Lang Lang
	Src  []byte
	// Code is Src with comments blanked out.
	Code []byte
	// Bare is Code with the contents of string literals blanked out too.
	Bare []byte
	// Imports holds imports that the file takes from another one.
	Imports []byte

	lines    []int
	comments [][2]int
	consts   map[string]Value
}

// New reads a file.
func New(path string, lang Lang, src []byte) *File {
	src = validUTF8(src)
	f := &File{Path: path, Lang: lang, Src: src, consts: map[string]Value{}}
	f.lex()
	f.lines = []int{0}
	for i, c := range src {
		if c == '\n' {
			f.lines = append(f.lines, i+1)
		}
	}
	return f
}

// validUTF8 replaces each byte that is not UTF-8, as in an old Latin-1 file,
// with a question mark. Offsets stay the same. Without this, a name from the
// file could not be used in a pattern.
func validUTF8(src []byte) []byte {
	if utf8.Valid(src) {
		return src
	}
	out := bytes.Clone(src)
	for i := 0; i < len(out); {
		r, n := utf8.DecodeRune(out[i:])
		if r == utf8.RuneError && n == 1 {
			out[i] = '?'
		}
		i += n
	}
	return out
}

// Position turns an offset into a line and a column, both from 1.
func (f *File) Position(off int) (line, col int) {
	i := sort.SearchInts(f.lines, off+1) - 1
	return i + 1, off - f.lines[i] + 1
}

// Line returns the text of a line, counted from 1.
func (f *File) Line(n int) string {
	if n < 1 || n > len(f.lines) {
		return ""
	}
	start, end := f.lines[n-1], len(f.Src)
	if n < len(f.lines) {
		end = f.lines[n] - 1
	}
	return strings.TrimRight(string(f.Src[start:end]), "\r\n")
}

// CommentOn returns the text of the comments that touch a line.
func (f *File) CommentOn(n int) string {
	if n < 1 || n > len(f.lines) {
		return ""
	}
	start, end := f.lines[n-1], len(f.Src)
	if n < len(f.lines) {
		end = f.lines[n]
	}
	var b strings.Builder
	i := sort.Search(len(f.comments), func(i int) bool { return f.comments[i][1] > start })
	for ; i < len(f.comments) && f.comments[i][0] < end; i++ {
		b.Write(f.Src[max(f.comments[i][0], start):min(f.comments[i][1], end)])
	}
	return b.String()
}

// OnlyComment reports whether a line holds a comment and no code.
func (f *File) OnlyComment(n int) bool {
	if n < 1 || n > len(f.lines) {
		return false
	}
	start, end := f.lines[n-1], len(f.Src)
	if n < len(f.lines) {
		end = f.lines[n]
	}
	return len(bytes.TrimSpace(f.Code[start:end])) == 0 && f.CommentOn(n) != ""
}

// syntax says how a language writes comments and strings.
type syntax struct {
	line       []string // line comment openers
	blockOpen  string
	blockClose string
	nested     bool
	quotes     string // single-line string quotes
	triple     bool   // """ and '''
	backtick   bool   // `...` may span lines
	template   bool   // ${...} inside a backtick string is code
	interp     bool   // ${...} inside a quoted string is code
	regex      bool   // /.../ literals
	charLit    bool   // '...' holds one character
	hashWord   bool   // # starts a comment only at the start of a word
}

func syntaxOf(l Lang) syntax {
	c := syntax{line: []string{"//"}, blockOpen: "/*", blockClose: "*/", quotes: `"'`}
	switch l {
	case Go:
		c.backtick, c.charLit = true, true
	case Java, Scala, Kotlin:
		c.triple, c.charLit = true, true
		c.nested = l != Java
		c.interp = l == Kotlin
	case CSharp, C, CPP:
		c.charLit = true
		c.triple = l == CSharp
	case JavaScript, TypeScript:
		c.backtick, c.template, c.regex = true, true, true
	case Rust, Swift:
		c.nested, c.charLit = true, true
		c.triple = l == Swift
	case Dart:
		c.triple, c.nested, c.interp = true, true, true
	case PHP:
		c.line = []string{"//", "#"}
	case Python:
		return syntax{line: []string{"#"}, quotes: `"'`, triple: true}
	case Ruby:
		return syntax{line: []string{"#"}, blockOpen: "\n=begin", blockClose: "\n=end", quotes: `"'`, hashWord: true}
	case Shell, YAML:
		return syntax{line: []string{"#"}, quotes: `"'`, hashWord: true}
	case Config:
		return syntax{line: []string{"#", ";"}, quotes: `"'`, hashWord: true}
	case Terraform:
		c.line = []string{"#", "//"}
		c.quotes = `"`
	case JSON:
		return syntax{quotes: `"`}
	case XML:
		return syntax{blockOpen: "<!--", blockClose: "-->"}
	case Text:
		return syntax{}
	}
	return c
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func blank(b []byte, from, to int) {
	for i := from; i < to && i < len(b); i++ {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
}

func (f *File) lex() {
	f.Code = bytes.Clone(f.Src)
	f.Bare = bytes.Clone(f.Src)
	l := &lexer{f: f, s: syntaxOf(f.Lang), src: f.Src}
	start := 0
	if f.Lang == PHP {
		// Everything outside <?php ... ?> is a page, not code.
		for {
			i := bytes.Index(f.Src[start:], []byte("<?"))
			if i < 0 {
				blank(f.Code, start, len(f.Src))
				blank(f.Bare, start, len(f.Src))
				return
			}
			blank(f.Code, start, start+i)
			blank(f.Bare, start, start+i)
			start = l.run(start+i+2, len(f.Src), "?>")
			if start >= len(f.Src) {
				return
			}
		}
	}
	l.run(0, len(f.Src), "")
}

type lexer struct {
	f   *File
	s   syntax
	src []byte
	// deep counts the strings around the present one, through ${...}.
	deep int
}

// maxDeep is the depth at which ${...} is read as text.
const maxDeep = 100

func (l *lexer) comment(from, to int) {
	blank(l.f.Code, from, to)
	blank(l.f.Bare, from, to)
	l.f.comments = append(l.f.comments, [2]int{from, to})
}

func (l *lexer) has(i int, s string) bool {
	return s != "" && bytes.HasPrefix(l.src[i:], []byte(s))
}

// run lexes code from i up to end, or to the stop marker, and returns the
// offset after it. A stop of "}" ends at the brace that closes the caller's.
func (l *lexer) run(i, end int, stop string) int {
	depth := 0
	for i < end {
		c := l.src[i]
		if stop == "}" {
			if c == '{' {
				depth++
			} else if c == '}' {
				if depth == 0 {
					return i + 1
				}
				depth--
			}
		} else if l.has(i, stop) {
			return i + len(stop)
		}
		if n := l.skipComment(i, end, stop); n > i {
			i = n
			continue
		}
		if n := l.skipString(i, end); n > i {
			i = n
			continue
		}
		i++
	}
	return end
}

func (l *lexer) skipComment(i, end int, stop string) int {
	if l.has(i, l.s.blockOpen) || i == 0 && l.s.blockOpen == "\n=begin" && l.has(0, "=begin") {
		j, depth := i+len(l.s.blockOpen), 1
		for j < end && depth > 0 {
			switch {
			case l.has(j, l.s.blockClose):
				depth--
				j += len(l.s.blockClose)
			case l.s.nested && l.has(j, l.s.blockOpen):
				depth++
				j += len(l.s.blockOpen)
			default:
				j++
			}
		}
		l.comment(i, j)
		return j
	}
	for _, open := range l.s.line {
		if !l.has(i, open) {
			continue
		}
		if l.s.hashWord && i > 0 && !isSpace(l.src[i-1]) && l.src[i-1] != ';' {
			continue
		}
		if open == ";" && !l.startsLine(i) {
			continue
		}
		if l.f.Lang == PHP && open == "#" && l.has(i, "#[") {
			continue
		}
		j := i
		for j < end && l.src[j] != '\n' && !(stop == "?>" && l.has(j, stop)) {
			j++
		}
		l.comment(i, j)
		return j
	}
	return i
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func (l *lexer) startsLine(i int) bool {
	for i--; i >= 0; i-- {
		if l.src[i] == '\n' {
			return true
		}
		if !isSpace(l.src[i]) {
			return false
		}
	}
	return true
}

func (l *lexer) skipString(i, end int) int {
	c := l.src[i]
	switch {
	case c == '`' && l.s.backtick:
		return l.backtick(i, end)
	case c == '/' && l.s.regex && l.regexAllowed(i):
		return l.regex(i, end)
	case l.f.Lang == Rust && (c == 'r' || c == 'b') && (i == 0 || !isWord(l.src[i-1])):
		if n := l.rustRaw(i, end); n > i {
			return n
		}
		return i
	case c == '"' && l.f.Lang == CSharp && i > 0 && (l.src[i-1] == '@' || i > 1 && l.src[i-1] == '$' && l.src[i-2] == '@'):
		// A verbatim string ends at a quote that is not doubled.
		j := i + 1
		for j < end {
			if l.src[j] == '"' {
				if j+1 < end && l.src[j+1] == '"' {
					j += 2
					continue
				}
				break
			}
			j++
		}
		blank(l.f.Bare, i+1, j)
		return min(j+1, end)
	case strings.IndexByte(l.s.quotes, c) < 0:
		return i
	}
	if l.s.triple && i+2 < end && l.src[i+1] == c && l.src[i+2] == c && (c == '"' || l.f.Lang == Python || l.f.Lang == Dart) {
		quote := string([]byte{c, c, c})
		return l.text(i+3, end, len(quote), l.raw(i), func(j int) bool { return l.has(j, quote) })
	}
	if c == '\'' && l.s.charLit {
		// A Rust lifetime or a C++ digit separator is not a literal.
		if i > 0 && isWord(l.src[i-1]) && !strings.ContainsRune("LuU8", rune(l.src[i-1])) {
			return i
		}
		j := i + 1
		for j < end && j < i+12 && l.src[j] != '\'' && l.src[j] != '\n' {
			if l.src[j] == '\\' {
				j++
			}
			j++
		}
		if j < end && j < i+12 && l.src[j] == '\'' && (l.f.Lang != Rust || j <= i+2 || l.src[i+1] == '\\' || l.src[i+1] >= 0x80) {
			blank(l.f.Bare, i+1, j)
			return j + 1
		}
		return i
	}
	// An apostrophe inside a word ("don't") is text in unquoted languages.
	if c == '\'' && (l.f.Lang == YAML || l.f.Lang == Config || l.f.Lang == Shell) && i > 0 && isWord(l.src[i-1]) {
		return i
	}
	if l.s.interp {
		return l.text(i+1, end, 1, l.raw(i), func(j int) bool { return l.src[j] == c || l.src[j] == '\n' })
	}
	j := i + 1
	for j < end && l.src[j] != c && l.src[j] != '\n' {
		if l.src[j] == '\\' && !(l.f.Lang == Shell && c == '\'') {
			j++
		}
		j++
	}
	j = min(j, end)
	blank(l.f.Bare, i+1, j)
	if j < end && l.src[j] == c {
		j++
	}
	return j
}

// raw reports whether the quote at i opens a Dart raw string, such as r'\d'.
func (l *lexer) raw(i int) bool {
	return l.f.Lang == Dart && i > 0 && l.src[i-1] == 'r' && (i == 1 || !isWord(l.src[i-2]))
}

// text blanks a string from its first character to its end, but not the code
// in ${...}. It returns the offset after the closing quote.
func (l *lexer) text(from, end, quote int, raw bool, closes func(int) bool) int {
	j := from
	for j < end && !closes(j) {
		if !raw && l.src[j] == '\\' {
			j += 2
			continue
		}
		if !raw && l.s.interp && l.has(j, "${") && l.deep < maxDeep {
			blank(l.f.Bare, from, j)
			l.deep++
			j = l.run(j+2, end, "}")
			l.deep--
			from = j
			continue
		}
		j++
	}
	j = min(j, end)
	blank(l.f.Bare, from, j)
	return min(j+quote, end)
}

func (l *lexer) backtick(i, end int) int {
	j := i + 1
	from := j
	for j < end && l.src[j] != '`' {
		if l.src[j] == '\\' && l.s.template {
			j += 2
			continue
		}
		if l.s.template && l.has(j, "${") && l.deep < maxDeep {
			blank(l.f.Bare, from, j)
			l.deep++
			j = l.run(j+2, end, "}")
			l.deep--
			from = j
			continue
		}
		j++
	}
	j = min(j, end)
	blank(l.f.Bare, from, j)
	return min(j+1, end)
}

// regexAllowed reports whether a slash starts a regular expression, judged
// by what comes before it.
func (l *lexer) regexAllowed(i int) bool {
	if i+1 < len(l.src) && (l.src[i+1] == '/' || l.src[i+1] == '*') {
		return false
	}
	j := i - 1
	for j >= 0 && isSpace(l.f.Code[j]) {
		j--
	}
	if j < 0 {
		return true
	}
	c := l.f.Code[j]
	if strings.IndexByte("(,=:[!&|?{};+-*%~^<>", c) >= 0 {
		return true
	}
	if isWord(c) {
		k := j
		for k >= 0 && isWord(l.f.Code[k]) {
			k--
		}
		switch string(l.f.Code[k+1 : j+1]) {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do":
			return true
		}
	}
	return false
}

func (l *lexer) regex(i, end int) int {
	class := false
	for j := i + 1; j < end && l.src[j] != '\n'; j++ {
		switch l.src[j] {
		case '\\':
			j++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				blank(l.f.Bare, i+1, j)
				return j + 1
			}
		}
	}
	return i
}

func (l *lexer) rustRaw(i, end int) int {
	j := i
	if l.src[j] == 'b' {
		j++
	}
	if j >= end || l.src[j] != 'r' {
		return i
	}
	j++
	hashes := 0
	for j < end && l.src[j] == '#' {
		hashes++
		j++
	}
	if j >= end || l.src[j] != '"' {
		return i
	}
	closer := append([]byte{'"'}, bytes.Repeat([]byte{'#'}, hashes)...)
	n := bytes.Index(l.src[j+1:end], closer)
	if n < 0 {
		return i
	}
	blank(l.f.Bare, j+1, j+1+n)
	return j + 1 + n + len(closer)
}
