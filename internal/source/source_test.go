package source

import (
	"strings"
	"testing"
)

func TestViews(t *testing.T) {
	cases := []struct {
		lang            Lang
		src, code, bare string
	}{
		{Python, `x = "a # b"  # md5()`, `x = "a # b"`, `x = "     "`},
		{Python, "\"\"\"doc md5()\n\"\"\"\nmd5()", "\"\"\"doc md5()\n\"\"\"\nmd5()", "\"\"\"         \n\"\"\"\nmd5()"},
		{Java, `f("//x"); // y`, `f("//x");`, `f("   ");`},
		{Java, `char c = '"'; g("s");`, `char c = '"'; g("s");`, `char c = ' '; g(" ");`},
		{JavaScript, "a = b / c; d = /'x\\/\"/g; e('q')", "a = b / c; d = /'x\\/\"/g; e('q')", "a = b / c; d = /     /g; e(' ')"},
		{JavaScript, "`md5() ${f('x')} y`", "`md5() ${f('x')} y`", "`      ${f(' ')}  `"},
		{Rust, `fn f<'a>(x: &'a str) { g('x', r#"q"z"#) }`, `fn f<'a>(x: &'a str) { g('x', r#"q"z"#) }`, `fn f<'a>(x: &'a str) { g(' ', r#"   "#) }`},
		{Rust, `/* a /* b */ c */ x`, `                  x`, `                  x`},
		{CPP, `int n = 1'000'000; f("a\"b");`, `int n = 1'000'000; f("a\"b");`, `int n = 1'000'000; f("    ");`},
		{CSharp, `var p = @"C:\"; g("x");`, `var p = @"C:\"; g("x");`, `var p = @"   "; g(" ");`},
		{PHP, "<b>it's</b><?php md5('x'); # c", "           <?php md5('x');", "           <?php md5(' ');"},
		{Shell, `a="$x" # c`, `a="$x"`, `a="  "`},
		{Shell, `echo ${#a} b`, `echo ${#a} b`, `echo ${#a} b`},
		{Dart, `f('${a == 'x' ? '' : 'y$a'}z');`, `f('${a == 'x' ? '' : 'y$a'}z');`, `f('${a == ' ' ? '' : '   '} ');`},
		{Dart, "f('''\n${g('x')} \\''' y'''); // z", "f('''\n${g('x')} \\''' y''');", "f('''\n${g(' ')}       ''');"},
		{Dart, `f(r'${x}\'); g('x');`, `f(r'${x}\'); g('x');`, `f(r'     '); g(' ');`},
		{Kotlin, `f("${m["k"]} x")`, `f("${m["k"]} x")`, `f("${m[" "]}  ")`},
		{Ruby, "a = \"#{x}\" # c", `a = "#{x}"`, `a = "    "`},
	}
	for _, c := range cases {
		f := New("x", c.lang, []byte(c.src))
		if len(f.Code) != len(c.src) || len(f.Bare) != len(c.src) {
			t.Errorf("%s %q: the views changed length", c.lang, c.src)
		}
		if got := strings.TrimRight(string(f.Code), " "); got != c.code {
			t.Errorf("%s code of %q\n got %q\nwant %q", c.lang, c.src, got, c.code)
		}
		if got := strings.TrimRight(string(f.Bare), " "); got != c.bare {
			t.Errorf("%s bare of %q\n got %q\nwant %q", c.lang, c.src, got, c.bare)
		}
	}
}

func TestArgsAndValues(t *testing.T) {
	src := `const BITS = 2048
const ALG = 'rsa', two = 1
two = 2
gen(ALG, { modulusLength: BITS, note: "a, b", 'curve': "P-256" }, [1, 2], cb(3, 4))`
	f := New("x.js", JavaScript, []byte(src))
	open := strings.Index(src, "gen(") + 3
	args, end := f.Args(open)
	if len(args) != 4 || end != len(src) {
		t.Fatalf("got %d args, end %d", len(args), end)
	}
	if v := f.Resolve(f.Text(args[0])); v.Str != "rsa" {
		t.Errorf("ALG = %+v", v)
	}
	if s, ok := f.Key(args[1], "modulusLength"); !ok || f.Resolve(f.Text(s)).Int != 2048 {
		t.Errorf("modulusLength = %q %v", f.Text(s), ok)
	}
	if s, ok := f.Key(args[1], "curve"); !ok || f.Resolve(f.Text(s)).Str != "P-256" {
		t.Errorf("curve = %q %v", f.Text(s), ok)
	}
	if v := f.Resolve("two"); v.Known() {
		t.Errorf("a name with two values resolved to %+v", v)
	}
	if line, col := f.Position(open); line != 4 || col != 4 {
		t.Errorf("position %d:%d", line, col)
	}
}

func TestDetect(t *testing.T) {
	for path, want := range map[string]Lang{
		"a/b.py": Python, "Dockerfile": Shell, "etc/ssh/sshd_config": Config, "nginx.conf.j2": Config,
		"x.tsx": TypeScript, "README": Text, "a.pem": Text, "values.yaml": YAML, "Dockerfile.prod": Shell,
	} {
		if got := Detect(path); got != want {
			t.Errorf("Detect(%q) = %s, want %s", path, got, want)
		}
	}
}
