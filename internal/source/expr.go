package source

import (
	"regexp"
	"strconv"
	"strings"
)

// Span is a range of offsets in a file.
type Span struct{ Start, End int }

// Text is the span's code, comments removed.
func (f *File) Text(s Span) string {
	return strings.TrimSpace(string(f.Code[s.Start:s.End]))
}

// Args splits the argument list that opens at the bracket at off. end is the
// offset after the closing bracket. An unclosed list gives nil.
func (f *File) Args(off int) (args []Span, end int) {
	if off >= len(f.Bare) || strings.IndexByte("([{", f.Bare[off]) < 0 {
		return nil, off
	}
	depth, start := 0, off+1
	add := func(to int) {
		s := Span{start, to}
		for s.Start < s.End && isSpace(f.Bare[s.Start]) {
			s.Start++
		}
		for s.End > s.Start && isSpace(f.Bare[s.End-1]) {
			s.End--
		}
		if s.End > s.Start {
			args = append(args, s)
		}
	}
	limit := min(len(f.Bare), off+20000)
	for i := off; i < limit; i++ {
		switch f.Bare[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				add(i)
				return args, i + 1
			}
		case ',':
			if depth == 1 {
				add(i)
				start = i + 1
			}
		case '"', '\'', '`':
			// The contents are blank in Bare, so skip to the closing quote.
			q := f.Bare[i]
			for j := i + 1; j < limit && f.Bare[j] != '\n'; j++ {
				if f.Bare[j] == q {
					i = j
					break
				}
				if f.Bare[j] != ' ' {
					break
				}
			}
		}
	}
	return nil, off
}

// Value is what an expression is known to be.
type Value struct {
	Str   string
	Int   int
	IsStr bool
	IsInt bool
}

// Known reports whether the value was resolved.
func (v Value) Known() bool { return v.IsStr || v.IsInt }

var (
	reStrLit = regexp.MustCompile("^(?:[a-zA-Z@$]{0,2})(\"\"\"|'''|\"|'|`)((?s:.*?))(\"\"\"|'''|\"|'|`)$")
	reIntLit = regexp.MustCompile(`^(0[xX][0-9a-fA-F_]+|\d[\d_']*)(?:[uUlLnN]{0,3}|_?[iu](?:8|16|32|64|size))$`)
	reIdent  = regexp.MustCompile(`^(?:[A-Za-z_$][\w$]*(?:\.|::|->))*([A-Za-z_$][\w$]*)$`)
	reSymbol = regexp.MustCompile(`^:([a-z]\w*)$`)
)

// Literal reads a string or integer literal.
func Literal(expr string) Value {
	expr = strings.TrimSpace(expr)
	if m := reIntLit.FindStringSubmatch(expr); m != nil {
		n, err := strconv.ParseInt(strings.NewReplacer("_", "", "'", "").Replace(m[1]), 0, 64)
		if err == nil {
			return Value{Int: int(n), IsInt: true}
		}
	}
	if m := reStrLit.FindStringSubmatch(expr); m != nil && m[1] == m[3] && !strings.Contains(m[2], m[1]) {
		if m[1] == "`" && strings.Contains(m[2], "${") {
			return Value{}
		}
		return Value{Str: m[2], IsStr: true}
	}
	if m := reSymbol.FindStringSubmatch(expr); m != nil {
		return Value{Str: m[1], IsStr: true}
	}
	return Value{}
}

// Resolve reads a literal, or a name that this file gives one literal value.
// A name with two different values stays unknown.
func (f *File) Resolve(expr string) Value {
	expr = strings.TrimSpace(expr)
	if v := Literal(expr); v.Known() {
		return v
	}
	m := reIdent.FindStringSubmatch(expr)
	if m == nil {
		return Value{}
	}
	name := m[1]
	if v, ok := f.consts[name]; ok {
		return v
	}
	v := f.lookup(name)
	f.consts[name] = v
	return v
}

// The longest literal worth reading as an algorithm name or a cipher list.
const maxLiteral = 2000

func (f *File) lookup(name string) Value {
	re := regexp.MustCompile(`(?:^|[^\w$.])(?:self\.|this\.|@{1,2})?` + regexp.QuoteMeta(name) +
		`\s*(?::\s*[\w<>&'\[\]?. ]+?)?\s*(?::=|=|\s)\s*(["'` + "`" + `]|\d)`)
	var found Value
	for _, m := range re.FindAllSubmatchIndex(f.Bare, 50) {
		start := m[2]
		// Whitespace alone joins a name and a value only in #define.
		if !strings.Contains(string(f.Bare[m[0]:start]), "=") {
			line, _ := f.Position(start)
			if !strings.Contains(f.Line(line), "define") {
				continue
			}
		}
		if start > 0 && f.Bare[start-1] == '=' && start > 1 && f.Bare[start-2] == '=' {
			continue // a comparison
		}
		end := start + 1
		if q := f.Bare[start]; q == '"' || q == '\'' || q == '`' {
			for end < len(f.Bare) && f.Bare[end] != q && end-start < maxLiteral {
				end++
			}
			end = min(end+1, len(f.Bare))
		} else {
			for end < len(f.Bare) && (isWord(f.Bare[end])) {
				end++
			}
		}
		v := Literal(string(f.Code[start:end]))
		if !v.Known() {
			return Value{}
		}
		if found.Known() && found != v {
			return Value{}
		}
		found = v
	}
	return found
}

// Key finds the value of a named argument or option inside a span:
// key=value, key: value, "key" => value, .key(value).
func (f *File) Key(s Span, key string) (Span, bool) {
	re := regexp.MustCompile(`(?:^|[^\w$])["']?` + key + `["']?\s*(?:=>|=|:)\s*`)
	// Quoted keys are blank in Bare, so search Code, and check that an
	// unquoted hit is code and not the inside of a string.
	text := f.Code[s.Start:s.End]
	for _, m := range re.FindAllIndex(text, -1) {
		at := s.Start + m[1]
		if at < len(f.Bare) && f.Bare[at-1] == ' ' && f.Code[at-1] != ' ' {
			continue
		}
		op := strings.TrimSpace(string(f.Bare[s.Start+m[0] : at]))
		if op == "" {
			continue // the whole match was inside a string
		}
		return Span{at, f.valueEnd(at, s.End)}, true
	}
	return Span{}, false
}

func (f *File) valueEnd(i, end int) int {
	depth := 0
	for ; i < end; i++ {
		switch f.Bare[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',', ';':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth == 0 && (f.Lang == Python || f.Lang == Terraform || f.Lang == YAML || f.Lang == Ruby) {
				return i
			}
		}
	}
	return end
}

// Strings returns every string literal inside a span.
func (f *File) Strings(s Span) []string {
	var out []string
	for i := s.Start; i < s.End; i++ {
		q := f.Bare[i]
		if q != '"' && q != '\'' && q != '`' {
			continue
		}
		j := i + 1
		for j < s.End && f.Bare[j] != q && f.Bare[j] != '\n' {
			j++
		}
		if j < s.End && f.Bare[j] == q {
			out = append(out, string(f.Code[i+1:j]))
		}
		i = j
	}
	return out
}

var reAssigned = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>?.]+\s*)?=\s*(?:await\s+|new\s+|try[!?]?\s+)?$`)

// AssignedTo names the variable that the expression at off is stored in.
func (f *File) AssignedTo(off int) string {
	from := max(0, off-200)
	if i := strings.LastIndexAny(string(f.Bare[from:off]), ";{}"); i >= 0 {
		from += i + 1
	}
	if m := reAssigned.FindSubmatch(f.Bare[from:off]); m != nil {
		return string(m[1])
	}
	return ""
}
