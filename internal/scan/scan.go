// Package scan walks a directory and turns what the detectors see into
// findings. It only reads files: it never runs code and never uses the
// network.
package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/artifact"
	"github.com/bitanon/cipherglass/internal/finding"
	"github.com/bitanon/cipherglass/internal/gocode"
	"github.com/bitanon/cipherglass/internal/rules"
	"github.com/bitanon/cipherglass/internal/source"
)

// Options changes what is scanned and what is kept.
type Options struct {
	// Name is the project's name. The directory's name is the default.
	Name string
	// Exclude holds glob patterns of paths to leave out. "**" crosses
	// directories.
	Exclude []string
	// Vendored also scans dependency and build directories.
	Vendored bool
	// NoSnippets leaves source lines out of the result.
	NoSnippets bool
	// MaxFileSize is the largest file read, in bytes. 0 means 2 MiB.
	MaxFileSize int64
	// Now is the time written into the result.
	Now time.Time

	// imports are the imports that the file at hand takes from another one.
	imports []byte
}

const defaultMaxSize = 2 << 20

var skipDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "vendor": true, "Pods": true, "Carthage": true,
	".venv": true, "venv": true, "site-packages": true, "__pycache__": true, ".tox": true,
	"dist": true, "build": true, "target": true, "out": true, "obj": true, ".next": true, ".nuxt": true,
	".gradle": true, ".dart_tool": true, "coverage": true, ".terraform": true,
}

var binaryExt = map[string]bool{
	".der": true, ".cer": true, ".crt": true, ".p12": true, ".pfx": true, ".jks": true, ".jceks": true, ".keystore": true, ".bcfks": true, ".key": true, ".p8": true,
}

// IgnoreMark in a comment turns off the findings of that line, or of the
// next line when the comment stands alone.
const IgnoreMark = "cipherglass:ignore"

var reIgnore = regexp.MustCompile(regexp.QuoteMeta(IgnoreMark))

type outcome struct {
	findings  []finding.Finding
	libraries []finding.Library
	lang      source.Lang
	skipped   string
	ignored   int
	lines     map[int]string
}

// Dir scans a directory or a single file.
func Dir(root string, opt Options) (*finding.Result, error) {
	if opt.MaxFileSize == 0 {
		opt.MaxFileSize = defaultMaxSize
	}
	exclude, err := compileGlobs(opt.Exclude)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if opt.Name == "" {
		opt.Name = filepath.Base(abs)
	}
	skipped := map[string]*finding.Skipped{}
	skip := func(reason, path string) {
		s := skipped[reason]
		if s == nil {
			s = &finding.Skipped{Reason: reason, Example: path}
			skipped[reason] = s
		}
		s.Files++
	}
	var paths []string
	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(abs, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == abs {
				return err
			}
			skip("could not be read", rel)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if rel == "." && d.IsDir() {
			return nil
		}
		if rel == "." {
			rel = filepath.Base(p)
		}
		for _, re := range exclude {
			if re.MatchString(rel) {
				skip("excluded by settings", rel)
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			switch {
			case d.Name() == ".git" || d.Name() == ".hg" || d.Name() == ".svn":
				return fs.SkipDir
			case !opt.Vendored && skipDirs[d.Name()]:
				skip("dependency or build directory", rel+"/")
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	results := make([]outcome, len(paths))
	work := make(chan int)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				rel, err := filepath.Rel(abs, paths[i])
				if err != nil || rel == "." {
					rel = filepath.Base(paths[i])
				}
				results[i] = scanFile(paths[i], filepath.ToSlash(rel), opt)
			}
		}()
	}
	for i := range paths {
		work <- i
	}
	close(work)
	wg.Wait()

	r := &finding.Result{Project: opt.Name, Date: opt.Now.UTC().Format(time.RFC3339), Languages: map[string]int{}, Findings: []finding.Finding{}, Libraries: []finding.Library{}}
	lines := map[string]map[int]string{}
	for i, o := range results {
		rel, _ := filepath.Rel(abs, paths[i])
		rel = filepath.ToSlash(rel)
		if o.skipped != "" {
			skip(o.skipped, rel)
			continue
		}
		r.Files++
		if o.lang != source.Text {
			r.Languages[string(o.lang)]++
		}
		r.Ignored += o.ignored
		r.Findings = append(r.Findings, o.findings...)
		r.Libraries = append(r.Libraries, o.libraries...)
		if len(o.findings) > 0 {
			lines[o.findings[0].File] = o.lines
		}
	}
	finding.SetIDs(r.Findings, func(f *finding.Finding) string { return lines[f.File][f.Line] })
	finding.Sort(r.Findings)
	sort.Slice(r.Libraries, func(i, j int) bool {
		a, b := r.Libraries[i], r.Libraries[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Name < b.Name
	})
	for _, s := range skipped {
		r.Skipped = append(r.Skipped, *s)
	}
	sort.Slice(r.Skipped, func(i, j int) bool { return r.Skipped[i].Reason < r.Skipped[j].Reason })
	return r, nil
}

func scanFile(path, rel string, opt Options) (o outcome) {
	info, err := os.Stat(path)
	if err != nil {
		return outcome{skipped: "could not be read"}
	}
	if info.Size() > opt.MaxFileSize {
		return outcome{skipped: fmt.Sprintf("larger than %d KiB", opt.MaxFileSize>>10)}
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return outcome{skipped: "could not be read"}
	}
	if source.Detect(rel) == source.Dart {
		opt.imports = dartImports(path, rel, src, opt.MaxFileSize)
	}
	return Bytes(rel, src, opt)
}

// Bytes scans the contents of one file.
func Bytes(rel string, src []byte, opt Options) (o outcome) {
	defer func() {
		// One odd file must not end the scan of a whole repository.
		if e := recover(); e != nil {
			o = outcome{skipped: "could not be analyzed"}
		}
	}()
	return scanBytes(rel, src, opt)
}

func scanBytes(rel string, src []byte, opt Options) (o outcome) {
	o.lang = source.Detect(rel)
	o.lines = map[int]string{}
	isTest := IsTest(rel)
	ext := strings.ToLower(filepath.Ext(rel))
	binary := bytes.IndexByte(src[:min(len(src), 8000)], 0) >= 0
	f := source.New(rel, source.Text, nil)

	emit := func(x finding.Finding, off int) {
		if off >= 0 {
			x.Line, x.Column = f.Position(off)
			if ignored(f, x.Line) {
				o.ignored++
				return
			}
			o.lines[x.Line] = f.Line(x.Line)
			if !opt.NoSnippets && x.Source != finding.Key && x.Source != finding.Certificate {
				x.Snippet = Redact(f.Line(x.Line))
			}
		}
		x.File, x.Test = rel, isTest
		x.Assessment = algo.Assess(x.Algorithm)
		if x.Fallback {
			x.Severity = algo.Low
		}
		if o.lang != source.Text {
			x.Language = string(o.lang)
		}
		if x.Checksum {
			x.Assessment = algo.Assessment{Class: algo.Safe, Severity: algo.Info, Category: -1}
		}
		x.Reason = algo.Reason(x.Algorithm, x.Assessment)
		x.Advice = Advise(x.Algorithm, x.Assessment, x.Use, x.Source, o.lang)
		switch {
		case x.Fallback && x.Note == rules.HybridNote:
			x.Advice = "Check that the shared key is derived from both exchanges, and that peers prefer the post-quantum one."
		case x.Fallback:
			x.Advice = "Remove it once every peer supports the post-quantum group."
		case x.Checksum:
			x.Reason, x.Advice = "The code marks this hash as not used for security.", ""
		}
		o.findings = append(o.findings, x)
	}
	addItem := func(it artifact.Item, off int) {
		s := finding.Key
		if it.Certificate != nil {
			s = finding.Certificate
		}
		emit(finding.Finding{Rule: it.Rule, Algorithm: it.Algorithm, Use: it.What, Source: s, Note: it.Note, Certificate: it.Certificate}, off)
	}

	if binary || (binaryExt[ext] && len(src) > 0 && src[0] == 0x30 && !bytes.HasPrefix(src, []byte("-----"))) {
		if !binaryExt[ext] {
			return outcome{skipped: "binary file"}
		}
		for _, it := range artifact.Binary(ext, src) {
			addItem(it, -1)
		}
		return o
	}
	if o.lang != source.Text && isMinified(src) {
		return outcome{skipped: "minified or generated code"}
	}
	f = source.New(rel, o.lang, src)
	f.Imports = opt.imports

	var hits []rules.Hit
	if o.lang == source.Go {
		hits, _ = gocode.Scan(f)
	} else {
		hits = rules.Scan(f)
	}
	rules.MarkHybrids(hits)
	src2 := finding.Code
	switch o.lang {
	case source.Config, source.YAML, source.Terraform, source.JSON, source.XML:
		src2 = finding.Config
	}
	for _, h := range hits {
		emit(finding.Finding{Rule: h.Rule, Algorithm: h.Algorithm, Use: h.Use, Source: src2, Note: h.Note, Fallback: h.Fallback, Checksum: h.Checksum}, h.Offset)
	}
	for _, it := range artifact.Text(src) {
		if line, _ := f.Position(it.Offset); it.Rule == "ssh-public-key" && o.lang != source.Text && f.OnlyComment(line) {
			continue // an example in the documentation of the code
		}
		addItem(it, it.Offset)
	}
	o.libraries = dependencies(rel, src)
	return o
}

func ignored(f *source.File, line int) bool {
	return reIgnore.MatchString(f.CommentOn(line)) || f.OnlyComment(line-1) && reIgnore.MatchString(f.CommentOn(line-1))
}

// isMinified reports code that no person wrote in this form.
func isMinified(src []byte) bool {
	if len(src) < 5000 {
		return false
	}
	return len(src)/(bytes.Count(src, []byte{'\n'})+1) > 500
}

var (
	reTestDir  = regexp.MustCompile(`(?i)(?:^|/)(?:tests?|__tests__|specs?|testdata|test[-_]?fixtures|fixtures|e2e|testing|test[-_]integrations?|benchmarks?|__mocks__|mocks?|androidTest|integration[-_]?tests?|[\w.-]+[-_.]tests?|\w*[^\W_]tests?|docs?|examples?|samples?|demos?)/`)
	reNotTest  = regexp.MustCompile(`(?i)(?:^|/)(?:latest|greatest|contests?|attest|protests?)/`)
	reTestFile = regexp.MustCompile(`(?:_test\.\w+|\.(?:test|spec)\.\w+|_spec\.rb|(?:^|/)test_[^/]*\.py|(?:^|/)conftest\.py|Tests?\.(?:java|kt|scala|cs|swift|php)|IT\.java|\.(?:md|mdx|rst|adoc))$`)
)

// IsTest reports whether a path looks like a test, a document or an example.
func IsTest(rel string) bool {
	return reTestFile.MatchString(rel) || reTestDir.MatchString(reNotTest.ReplaceAllString(rel, "/"))
}

var reSecret = regexp.MustCompile(`(["'` + "`" + `])([A-Za-z0-9+/=_\-]{24,})(["'` + "`" + `])`)

// Redact shortens a source line and hides long random-looking strings, so a
// report never spreads a key that was written into the code.
func Redact(line string) string {
	line = strings.TrimSpace(strings.ReplaceAll(line, "\t", " "))
	line = reSecret.ReplaceAllStringFunc(line, func(s string) string {
		body := s[1 : len(s)-1]
		if algo.Parse(body, "") != nil || !strings.ContainsAny(body, "0123456789") {
			return s
		}
		return s[:1] + "[redacted]" + s[len(s)-1:]
	})
	if r := []rune(line); len(r) > 160 {
		line = string(r[:157]) + "..."
	}
	return line
}

// Settings is the optional .cipherglass.json at the root of a project.
type Settings struct {
	Name         string   `json:"name"`
	Exclude      []string `json:"exclude"`
	Policy       string   `json:"policy"`
	FailOn       string   `json:"failOn"`
	Baseline     string   `json:"baseline"`
	IncludeTests bool     `json:"includeTests"`
}

// SettingsFile is the name of the settings file.
const SettingsFile = ".cipherglass.json"

// LoadSettings reads the settings of a project. A missing file is no error.
func LoadSettings(dir string) (Settings, error) {
	var s Settings
	b, err := os.ReadFile(filepath.Join(dir, SettingsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		// The scan target can be a single file.
		if st, e := os.Stat(dir); e == nil && !st.IsDir() {
			return s, nil
		}
		return s, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, fmt.Errorf("%s: %w", SettingsFile, err)
	}
	return s, nil
}

func compileGlobs(list []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, g := range list {
		g = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(g), "./"), "/")
		if g == "" {
			continue
		}
		var b strings.Builder
		b.WriteString("^")
		if !strings.Contains(g, "/") {
			b.WriteString("(?:.*/)?") // a bare name matches at any depth
		}
		for i := 0; i < len(g); i++ {
			switch {
			case strings.HasPrefix(g[i:], "**/"):
				b.WriteString("(?:.*/)?")
				i += 2
			case strings.HasPrefix(g[i:], "**"):
				b.WriteString(".*")
				i++
			case g[i] == '*':
				b.WriteString("[^/]*")
			case g[i] == '?':
				b.WriteString("[^/]")
			default:
				b.WriteString(regexp.QuoteMeta(g[i : i+1]))
			}
		}
		b.WriteString("(?:/.*)?$")
		re, err := regexp.Compile(b.String())
		if err != nil {
			return nil, fmt.Errorf("exclude pattern %q: %w", g, err)
		}
		out = append(out, re)
	}
	return out, nil
}
