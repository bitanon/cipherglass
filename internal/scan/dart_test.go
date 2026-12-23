package scan

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestDartParts(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "app")
	for name, src := range map[string]string{
		"app/lib/wallet.dart":     "import 'package:pointycastle/export.dart' as castle;\npart 'src/ec.dart';\n",
		"app/lib/src/ec.dart":     "part of '../wallet.dart';\nfinal params = ECCurve_secp256k1();\n",
		"app/lib/box.dart":        "library box;\nimport 'package:cipherlib/cipherlib.dart';\npart 'src/a/seal.dart';\n",
		"app/lib/src/a/seal.dart": "part of box;\nfinal c = AES(key).gcm();\n",
		"app/lib/none.dart":       "part of 'gone.dart';\nfinal c = AES(key).gcm();\n",
		"app/lib/out.dart":        "part of '../../outside.dart';\nfinal c = AES(key).gcm();\n",
		"outside.dart":            "import 'package:cipherlib/cipherlib.dart';\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Dir(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range r.Findings {
		got = append(got, f.File+": "+f.Algorithm.Name)
	}
	sort.Strings(got)
	if want := "lib/src/a/seal.dart: AES-GCM, lib/src/ec.dart: EC key secp256k1"; strings.Join(got, ", ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, ", "), want)
	}
}
