package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/bitanon/cipherglass/internal/source"
)

var reWant = regexp.MustCompile(`want: ([^*\n]+)`)

// TestSamples checks every finding in the sample files, line by line. A
// comment "want: A | B" lists the algorithms a line must give, and a line
// without one must give nothing.
func TestSamples(t *testing.T) {
	files, _ := filepath.Glob("testdata/samples/*")
	if len(files) < 20 {
		t.Fatalf("only %d sample files", len(files))
	}
	for _, p := range files {
		t.Run(filepath.Base(p), func(t *testing.T) {
			src, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			got := map[int][]string{}
			o := Bytes(filepath.Base(p), src, Options{MaxFileSize: defaultMaxSize})
			if o.skipped != "" {
				t.Fatalf("skipped: %s", o.skipped)
			}
			for _, f := range o.findings {
				got[f.Line] = append(got[f.Line], f.Algorithm.Name)
			}
			for i, line := range strings.Split(string(src), "\n") {
				var want []string
				if m := reWant.FindStringSubmatch(line); m != nil {
					for _, w := range strings.Split(m[1], "|") {
						want = append(want, strings.TrimSpace(w))
					}
				}
				sort.Strings(want)
				g := got[i+1]
				sort.Strings(g)
				if strings.Join(g, " | ") != strings.Join(want, " | ") {
					t.Errorf("%s:%d: got [%s], want [%s]\n\t%s", p, i+1, strings.Join(g, " | "), strings.Join(want, " | "), strings.TrimSpace(line))
				}
			}
		})
	}
	if source.Detect("sshd_config") != source.Config {
		t.Error("sshd_config is not read as configuration")
	}
}
