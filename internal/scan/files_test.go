package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/finding"
)

func one(t *testing.T, path, src string) []finding.Finding {
	t.Helper()
	return Bytes(path, []byte(src), Options{}).findings
}

func TestIsTest(t *testing.T) {
	for _, p := range []string{"test/a.go", "a/tests/b.py", "x_test.go", "src/__tests__/a.ts", "a.spec.ts", "FooTest.java", "spec/a_spec.rb", "caddytest/leaf.pem", "docs/key.md", "README.md", "examples/a.py", "src/integration-test/A.java"} {
		if !IsTest(p) {
			t.Errorf("%s is not seen as a test", p)
		}
	}
	for _, p := range []string{"src/main.go", "latest/a.go", "contest/a.go", "attest/verify.go", "src/testimony.py", "app/Contest.java", "protest/x.py"} {
		if IsTest(p) {
			t.Errorf("%s is seen as a test", p)
		}
	}
}

func TestIgnore(t *testing.T) {
	o := Bytes("a.py", []byte("import hashlib\nhashlib.md5(x)  # cipherglass:ignore cache key\n# cipherglass:ignore cache key\nhashlib.md5(y)\nhashlib.md5(z)\nmark = 'cipherglass:ignore'; hashlib.md5(z)\n"), Options{})
	if len(o.findings) != 2 || o.findings[0].Line != 5 || o.ignored != 2 {
		t.Errorf("got %d findings and %d ignored: %+v", len(o.findings), o.ignored, o.findings)
	}
}

func TestChecksum(t *testing.T) {
	f := one(t, "a.py", "import hashlib\nhashlib.md5(x, usedforsecurity=False)\nhashlib.md5(x)\n")
	if len(f) != 2 || f[0].Severity != algo.Info || f[1].Severity != algo.Low {
		t.Errorf("got %+v", f)
	}
}

func TestHybrid(t *testing.T) {
	const classical = "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nk = X25519PrivateKey.generate()\n"
	if f := one(t, "a.py", classical); len(f) != 1 || f[0].Severity != algo.High || f[0].Fallback {
		t.Errorf("X25519 alone: %+v", f)
	}
	f := one(t, "a.py", classical+"from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\nm = MLKEM768PrivateKey.generate()\n")
	if len(f) != 2 || f[0].Severity != algo.Low || !f[0].Fallback {
		t.Errorf("X25519 beside ML-KEM: %+v", f)
	}
}

func TestRedact(t *testing.T) {
	secret := "sk_live_" + "9f8a7b6c5d4e3f2a1b0c9d8e"
	if got := Redact(`key = "` + secret + `"`); strings.Contains(got, secret) {
		t.Errorf("the secret is still in %q", got)
	}
	if got := Redact(`c = "ECDHE-RSA-AES256-GCM-SHA384"`); !strings.Contains(got, "AES256") {
		t.Errorf("a cipher name is hidden in %q", got)
	}
}

func TestDependencies(t *testing.T) {
	for _, c := range []struct{ path, src, want string }{
		{"requirements.txt", "cryptography==42.0.1\nrequests==2\n", "cryptography 42.0.1: Update to 48 or later for ML-KEM and ML-DSA."},
		{"pyproject.toml", "[project]\nname = \"cryptography\"\ndependencies = [\"pynacl>=1.5\"]\n", "pynacl 1.5: "},
		{"go.mod", "module x\n\nrequire (\n\tgolang.org/x/crypto v0.31.0\n)\n", "golang.org/x/crypto 0.31.0: "},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>", "org.bouncycastle:bcprov-jdk18on 1.78: Update to 1.79 or later"},
	} {
		var got []string
		for _, l := range dependencies(c.path, []byte(c.src)) {
			got = append(got, l.Name+" "+l.Version+": "+l.PostQuantum)
		}
		if g := strings.Join(got, "\n"); !strings.HasPrefix(g, c.want) || len(got) != 1 {
			t.Errorf("%s: got %q, want %q", c.path, g, c.want)
		}
	}
}

func TestDir(t *testing.T) {
	dir := t.TempDir()
	for p, src := range map[string]string{
		"src/a.py":              "import hashlib\nhashlib.md5(x)\n",
		"node_modules/x/a.js":   "require('crypto').createHash('md5')\n",
		"generated/b.py":        "import hashlib\nhashlib.md5(x)\n",
		".git/hooks/c.py":       "import hashlib\nhashlib.md5(x)\n",
		"empty.py":              "",
		"broken.go":             "package x\nfunc (",
		"with space/ünïcode.py": "import hashlib\nhashlib.sha1(x)\n",
	} {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Dir(dir, Options{Exclude: []string{"generated/**"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range r.Findings {
		got = append(got, f.File)
	}
	if strings.Join(got, " ") != "src/a.py with space/ünïcode.py" {
		t.Errorf("got %q", got)
	}
	r2, err := Dir(dir, Options{Vendored: true})
	if err != nil || len(r2.Findings) != 4 {
		t.Errorf("with dependencies: %d findings, %v", len(r2.Findings), err)
	}
}

// TestLatin1 reads a PHP file from before UTF-8. A variable name with such a
// byte once stopped the scan of its file.
func TestLatin1(t *testing.T) {
	o := Bytes("a.php", []byte("<?php\n$config\xe9 = array(\"private_key_bits\" => 1024, \"private_key_type\" => OPENSSL_KEYTYPE_RSA);\n$k = openssl_pkey_new($config\xe9);\nmd5($x); // caf\xe9\n"), Options{})
	var got []string
	for _, f := range o.findings {
		got = append(got, f.Algorithm.Name)
	}
	if strings.Join(got, " ") != "RSA-1024 MD5" || o.skipped != "" {
		t.Errorf("got %q, skipped %q", got, o.skipped)
	}
}

// FuzzBytes checks that odd source files never crash a rule.
func FuzzBytes(f *testing.F) {
	exts := []string{".py", ".java", ".js", ".c", ".cs", ".rs", ".php", ".rb", ".dart", ".swift", ".go", ".conf", ".tf", ".yaml", ".sh"}
	files, _ := filepath.Glob("testdata/samples/*")
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		for i, e := range exts {
			if e == filepath.Ext(p) {
				f.Add(b, uint8(i))
			}
		}
	}
	f.Fuzz(func(t *testing.T, b []byte, ext uint8) {
		// scanBytes does not recover, so a panic shows its place.
		scanBytes("a"+exts[int(ext)%len(exts)], b, Options{})
	})
}
