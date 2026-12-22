package artifact

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func names(items []Item) string {
	var out []string
	for _, i := range items {
		out = append(out, i.Rule+"="+i.Algorithm.Name)
	}
	return strings.Join(out, " ")
}

func block64(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

func TestKeys(t *testing.T) {
	r := must(rsa.GenerateKey(rand.Reader, 2048))
	e := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	x := must(ecdh.X25519().GenerateKey(rand.Reader))
	m := must(mldsa.GenerateKey(mldsa.MLDSA65()))
	pkcs8 := func(k any) []byte { return block64("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k))) }
	spki := func(k any) []byte { return block64("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(k))) }
	for _, c := range []struct {
		name string
		src  []byte
		want string
	}{
		{"pkcs1", block64("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(r)), "private-key=RSA-2048"},
		{"rsa pkcs8", pkcs8(r), "private-key=RSA-2048"},
		{"rsa public", spki(&r.PublicKey), "public-key=RSA-2048"},
		{"sec1", block64("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(e))), "private-key=EC key P-384"},
		{"ec pkcs8", pkcs8(e), "private-key=EC key P-384"},
		{"ed25519", pkcs8(ed), "private-key=Ed25519"},
		{"x25519", pkcs8(x), "private-key=X25519"},
		{"ml-dsa", pkcs8(m), "private-key=ML-DSA-65"},
		{"indented in YAML", []byte("tls.key: |\n  " + strings.ReplaceAll(string(pkcs8(e)), "\n", "\n  ")), "private-key=EC key P-384"},
		{"escaped in a string", []byte(`"key": "` + strings.ReplaceAll(string(pkcs8(e)), "\n", `\n`) + `"`), "private-key=EC key P-384"},
		{"cut off", pkcs8(r)[:200], ""},
		{"not base64", []byte("-----BEGIN PRIVATE KEY-----\n%%%\n-----END PRIVATE KEY-----\n"), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := names(Text(c.src)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestCertificate(t *testing.T) {
	k := must(rsa.GenerateKey(rand.Reader, 2048))
	ca := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Example CA"}, NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2041, 1, 1, 0, 0, 0, 0, time.UTC), IsCA: true, BasicConstraintsValid: true, SignatureAlgorithm: x509.SHA384WithRSA}
	leafKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "example.org"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	der := must(x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, crypto.Signer(k)))
	for _, items := range [][]Item{Text(block64("CERTIFICATE", der)), Binary(".der", der)} {
		if got, want := names(items), "certificate=EC key P-256 certificate-signature="; !strings.HasPrefix(got, want) || !strings.Contains(got, "RSA") {
			t.Errorf("got %q, want the key and an RSA signature", got)
		}
		if c := items[0].Certificate; c == nil || !strings.Contains(c.Subject, "example.org") || !strings.HasPrefix(c.NotAfter, "2041-01-01") {
			t.Errorf("certificate details: %+v", c)
		}
	}
}

func TestSSHKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	wire := func(parts ...[]byte) string {
		var b []byte
		for _, p := range parts {
			b = append(b, 0, 0, byte(len(p)>>8), byte(len(p)))
			b = append(b, p...)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	r := must(rsa.GenerateKey(rand.Reader, 3072))
	src := fmt.Sprintf("ssh-ed25519 %s me@host\nssh-rsa %s me@host\n", wire([]byte("ssh-ed25519"), pub), wire([]byte("ssh-rsa"), []byte{1, 0, 1}, append([]byte{0}, r.N.Bytes()...)))
	if got, want := names(Text([]byte(src))), "ssh-public-key=Ed25519 ssh-public-key=RSA-3072"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// FuzzText checks that odd input never crashes the reader.
func FuzzText(f *testing.F) {
	f.Add([]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"))
	f.Add([]byte(`{"kty":"RSA","n":"AQAB","e":"AQAB"}`))
	f.Add([]byte("ssh-rsa AAAAB3NzaC1yc2E= x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		Text(b)
		Binary(".p12", b)
		Binary(".der", b)
		Binary(".jks", b)
	})
}
