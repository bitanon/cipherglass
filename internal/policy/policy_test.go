package policy

import (
	"testing"

	"github.com/bitanon/pqc-scanner/internal/algo"
)

func TestVerdicts(t *testing.T) {
	const soon, gone, fine, unlisted = "deprecated after 2030, not allowed after 2035", "not allowed", "allowed", "not listed"
	const cnsa = "deprecated after 2026, not allowed after 2031"
	for _, c := range []struct{ name, nist, cnsa2, asd string }{
		{"RSA-2048", soon, cnsa, "not allowed after 2030"},
		{"RSA-4096", soon, cnsa, "not allowed after 2030"},
		{"RSA-1024", gone, gone, gone},
		{"ES256", soon, cnsa, "not allowed after 2030"},
		{"X25519", soon, cnsa, "not allowed after 2030"},
		{"ML-KEM-768", fine, cnsa, "not allowed after 2030"},
		{"ML-KEM-1024", fine, fine, fine},
		{"ML-DSA-87", fine, fine, fine},
		{"X25519MLKEM768", fine, cnsa, unlisted},
		{"AES-128-GCM", fine, cnsa, "not allowed after 2030"},
		{"AES-256-GCM", fine, fine, fine},
		{"AES", fine, unlisted, unlisted},
		{"SHA-256", fine, cnsa, "not allowed after 2030"},
		{"SHA-384", fine, fine, fine},
		{"SHA-1", "not allowed after 2030", gone, gone},
		{"MD5", gone, gone, gone},
		{"DES-EDE3-CBC", gone, gone, gone},
		{"ChaCha20-Poly1305", unlisted, cnsa, unlisted},
	} {
		a := algo.Parse(c.name, "")
		if len(a) != 1 {
			t.Errorf("%s gives %d algorithms", c.name, len(a))
			continue
		}
		for id, want := range map[string]string{"nist": c.nist, "cnsa2": c.cnsa2, "asd": c.asd} {
			p, err := Find(id)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Judge(a[0]).String(); got != want {
				t.Errorf("%s by %s: got %q, want %q", c.name, id, got, want)
			}
		}
	}
	if _, err := Find("nope"); err == nil {
		t.Error("an unknown policy gives no error")
	}
}
