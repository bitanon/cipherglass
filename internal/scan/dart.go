package scan

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	reDartPart   = regexp.MustCompile(`(?m)^\s*part\s+of\s+(?:'([^'\n]+)'|"([^"\n]+)"|([\w.]+))\s*;`)
	reDartImport = regexp.MustCompile(`(?m)^\s*import\s+['"][^'"\n]+['"]`)
)

// dartImports returns the imports that a "part of" file takes from its
// library. The library is named by its path, or in older code by its name,
// which is then looked for as a file in the directories above.
func dartImports(file, rel string, src []byte, maxSize int64) []byte {
	m := reDartPart.FindSubmatch(src)
	if m == nil {
		return nil
	}
	dir := path.Dir(rel)
	var tries []string
	if uri := string(m[1]) + string(m[2]); uri != "" {
		tries = []string{path.Join(dir, uri)}
	} else {
		name := string(m[3])
		name = name[strings.LastIndexByte(name, '.')+1:] + ".dart"
		for {
			tries = append(tries, path.Join(dir, name))
			if dir == "." || dir == "/" {
				break
			}
			dir = path.Dir(dir)
		}
	}
	root := strings.TrimSuffix(filepath.ToSlash(file), rel)
	for _, t := range tries {
		if t == rel || strings.HasPrefix(t, "../") || path.IsAbs(t) {
			continue // never read outside the scanned directory
		}
		p := filepath.FromSlash(root + t)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
			continue
		}
		if lib, err := os.ReadFile(p); err == nil {
			var out []byte
			for _, line := range reDartImport.FindAll(lib, -1) {
				out = append(append(out, line...), ";\n"...)
			}
			return out
		}
	}
	return nil
}
