package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, src string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func run(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, errs bytes.Buffer
	if got := Run(args, &out, &errs, false); got != want {
		t.Fatalf("%q: exit code %d, want %d\n%s%s", args, got, want, out.String(), errs.String())
	}
	return out.String(), errs.String()
}

const rsaKey = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"

func TestFailOnAndBaseline(t *testing.T) {
	dir := t.TempDir()
	app := write(t, filepath.Join(dir, "app.py"), rsaKey)
	base := filepath.Join(t.TempDir(), "baseline.json")

	run(t, OK, "scan", dir)
	run(t, OK, "scan", dir, "--fail-on", "high")
	run(t, Failed, "scan", dir, "--fail-on", "medium")
	run(t, OK, "scan", dir, "--fail-on", "policy")
	run(t, Failed, "scan", dir, "--fail-on", "policy", "--as-of", "2036-01-01")

	run(t, OK, "scan", dir, "--write-baseline", base)
	run(t, OK, "scan", dir, "--fail-on", "medium", "--baseline", base)
	// Moving the code keeps it accepted. A second key does not pass.
	write(t, app, "# a new first line\n"+rsaKey)
	run(t, OK, "scan", dir, "--fail-on", "medium", "--baseline", base)
	write(t, app, rsaKey+"k2 = rsa.generate_private_key(65537, 3072)\n")
	out, errs := run(t, Failed, "scan", dir, "--fail-on", "medium", "--baseline", base)
	if !strings.Contains(out, "1 of them is new since the baseline.") || !strings.HasSuffix(errs, "matches 1 finding\n") {
		t.Errorf("wrong summary:\n%s\n%s", out, errs)
	}
}

func TestSettings(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "app.py"), rsaKey)
	write(t, filepath.Join(dir, "old", "app.py"), rsaKey)
	write(t, filepath.Join(dir, ".cipherglass.json"), `{"name": "Shop", "failOn": "medium", "exclude": ["old/**"]}`)
	out, _ := run(t, Failed, "scan", dir, "-f", "json")
	var r struct {
		Project  string
		Findings []struct{ File string }
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Project != "Shop" || len(r.Findings) != 1 || r.Findings[0].File != "app.py" {
		t.Errorf("got %+v", r)
	}
	write(t, filepath.Join(dir, ".cipherglass.json"), `{"nmae": "typo"}`)
	run(t, Error, "scan", dir)
}

func TestCombine(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dir, "a", "app.py"), rsaKey)
	write(t, filepath.Join(dir, "b", "app.py"), rsaKey)
	a, b, all := filepath.Join(out, "a.json"), filepath.Join(out, "b.json"), filepath.Join(out, "all.json")
	run(t, OK, "scan", filepath.Join(dir, "a"), "-o", a, "-f", "none")
	run(t, OK, "scan", filepath.Join(dir, "b"), "-o", b, "-f", "none")
	text, _ := run(t, OK, "combine", a, b, "--name", "Acme", "-o", all)
	if !strings.Contains(text, "a/app.py:2") || !strings.Contains(text, "b/app.py:2") {
		t.Errorf("both projects should be in:\n%s", text)
	}
	run(t, Failed, "combine", a, b, "--fail-on", "medium", "-f", "none")
	run(t, Error, "combine", a, a)
	run(t, Error, "combine", all, a)
	run(t, Error, "combine", filepath.Join(dir, "a", "app.py"))
}

func TestReports(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dir, "app.py"), rsaKey+"note = '<script>alert(1)</script>'; k = rsa.generate_private_key(65537, 4096)\n")
	args := []string{"scan", dir, "-f", "none"}
	for _, n := range []string{"r.html", "r.json", "r.sarif", "r.cbom.json", "r.md", "r.txt"} {
		args = append(args, "-o", filepath.Join(out, n))
	}
	run(t, OK, args...)
	for n, want := range map[string]string{"r.html": "RSA-2048", "r.json": `"RSA-2048"`, "r.sarif": `"2.1.0"`, "r.cbom.json": `"CycloneDX"`, "r.md": "RSA-2048", "r.txt": "RSA-2048"} {
		b, err := os.ReadFile(filepath.Join(out, n))
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s has no %s (%v)", n, want, err)
		}
		if n == "r.html" && strings.Contains(string(b), "<script>alert") {
			t.Error("source code is not escaped in the HTML report")
		}
	}
	args = append(args, "--no-snippets")
	run(t, OK, args...)
	for _, n := range []string{"r.html", "r.json", "r.sarif", "r.cbom.json", "r.md", "r.txt"} {
		if b, _ := os.ReadFile(filepath.Join(out, n)); strings.Contains(string(b), "alert(1)") {
			t.Errorf("--no-snippets leaves source code in %s", n)
		}
	}
}

func TestErrors(t *testing.T) {
	run(t, Error, "scna")
	run(t, Error, "scan", filepath.Join(t.TempDir(), "missing"))
	run(t, Error, "scan", ".", "--policy", "nope")
	run(t, Error, "scan", ".", "--fail-on", "nope")
	run(t, Error, "scan", ".", "--as-of", "soon")
	run(t, Error, "scan", ".", "-o", "report.docx")
	run(t, Error, "scan", ".", "-f", "nope")
	run(t, OK, "help")
	run(t, OK, "policies")
	run(t, OK, "version")
}

func TestSummaryOfOneUse(t *testing.T) {
	for src, want := range map[string]string{
		"package a\nimport \"crypto/ecdh\"\nvar c = ecdh.X25519()\n":                                             "Start with the one to do first. It protects data",
		"package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() { rsa.GenerateKey(rand.Reader, 1024) }\n": "Start with the one to do first, where the key is too short",
	} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "a.go"), src)
		out, _ := run(t, OK, "scan", dir)
		// The summary wraps, so compare it as one line.
		if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Errorf("the summary does not say %q:\n%s", want, out)
		}
	}
}
