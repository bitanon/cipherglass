// Package artifact reads certificates and keys: PEM blocks in any text file,
// DER files, SSH public keys and JSON Web Keys. It reports the algorithm and
// size and never the key itself.
package artifact

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/finding"
)

// Item is a key or certificate found in a file.
type Item struct {
	Rule      string
	Algorithm algo.Algorithm
	// What is "certificate", "certificate signature", "private key",
	// "public key" or "certificate request".
	What   string
	Offset int
	Note   string
	// Certificate is set on both algorithms of a certificate.
	Certificate *finding.CertificateInfo
}

var (
	// The body may be escaped ("\n") or split over quoted strings in code.
	rePEM   = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\s\\"'+,;:.\-]{40,}?)-----END ([A-Z0-9 ]+)-----`)
	reSSH   = regexp.MustCompile(`(?:^|[\s"'>])((?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) (AAAA[A-Za-z0-9+/]{40,}={0,2}))`)
	reNoB64 = regexp.MustCompile(`[^A-Za-z0-9+/=]`)
	reEsc   = regexp.MustCompile(`\\[nrt]`)
)

// Text finds keys and certificates written as text.
func Text(src []byte) []Item {
	var out []Item
	if bytes.Contains(src, []byte("-----BEGIN ")) {
		for _, m := range rePEM.FindAllSubmatchIndex(src, -1) {
			label := string(src[m[2]:m[3]])
			if label != string(src[m[6]:m[7]]) {
				continue
			}
			body := string(src[m[4]:m[5]])
			legacy := strings.Contains(body, "ENCRYPTED")
			if i := strings.LastIndex(body, "DEK-Info:"); i >= 0 {
				if j := strings.IndexByte(body[i:], '\n'); j >= 0 {
					body = body[i+j:]
				}
			}
			body = reNoB64.ReplaceAllString(reEsc.ReplaceAllString(body, ""), "")
			der, err := base64.StdEncoding.DecodeString(body)
			if err != nil {
				if der, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(body, "=")); err != nil {
					continue
				}
			}
			for _, it := range block(label, der, legacy) {
				it.Offset = m[0]
				out = append(out, it)
			}
		}
	}
	if bytes.Contains(src, []byte("AAAA")) {
		for _, m := range reSSH.FindAllSubmatchIndex(src, -1) {
			raw, err := base64.StdEncoding.DecodeString(string(src[m[4]:m[5]]))
			if err != nil {
				continue
			}
			if a, ok := sshKey(raw); ok {
				out = append(out, Item{Rule: "ssh-public-key", Algorithm: a, What: "public key", Offset: m[2]})
			}
		}
	}
	return append(out, jwk(src)...)
}

// Binary reads a DER file or a key store.
func Binary(ext string, src []byte) []Item {
	switch ext {
	case ".p12", ".pfx", ".jks", ".jceks", ".keystore", ".bcfks":
		kind := "PKCS #12 key store"
		if bytes.HasPrefix(src, []byte{0xfe, 0xed, 0xfe, 0xed}) {
			kind = "Java key store"
		} else if len(src) == 0 || src[0] != 0x30 {
			return nil
		}
		return []Item{{Rule: "key-store", Algorithm: algo.Unresolved("key"), What: "private key",
			Note: kind + ". Its contents are encrypted, so list its keys with keytool or openssl."}}
	}
	if len(src) < 2 || src[0] != 0x30 {
		return nil
	}
	for _, label := range []string{"CERTIFICATE", "PUBLIC KEY", "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "CERTIFICATE REQUEST"} {
		if items := block(label, src, false); len(items) > 0 && items[0].Algorithm.Primitive != algo.Unknown {
			return items
		}
	}
	return nil
}

func block(label string, der []byte, encrypted bool) []Item {
	switch label {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		return certificate(der)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		if r, err := x509.ParseCertificateRequest(der); err == nil {
			return []Item{{Rule: "certificate-request", Algorithm: publicKey(r.PublicKey, r.RawSubjectPublicKeyInfo), What: "certificate request"}}
		}
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(der)
		if a := publicKey(k, der); err == nil || a.Primitive != algo.Unknown {
			return []Item{{Rule: "public-key", Algorithm: a, What: "public key"}}
		}
	case "RSA PUBLIC KEY":
		if k, err := x509.ParsePKCS1PublicKey(der); err == nil {
			return []Item{{Rule: "public-key", Algorithm: publicKey(k, nil), What: "public key"}}
		}
	case "ENCRYPTED PRIVATE KEY":
		return []Item{{Rule: "private-key", Algorithm: algo.Unresolved("key"), What: "private key", Note: "The key is encrypted, so its algorithm is not visible."}}
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY":
		return []Item{{Rule: "private-key", Algorithm: privateKey(label, der, encrypted), What: "private key",
			Note: "A private key is stored in this file. Unless it is a test key, replace it and keep it in a secret store."}}
	case "DH PARAMETERS":
		var p struct{ P, G asn1.RawValue }
		if _, err := asn1.Unmarshal(der, &p); err == nil {
			return []Item{{Rule: "dh-parameters", Algorithm: algo.NewDH(bitLen(p.P.Bytes)), What: "parameters"}}
		}
	case "EC PARAMETERS":
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(der, &oid); err == nil {
			return []Item{{Rule: "ec-parameters", Algorithm: algo.NewEC(algo.PublicKey, curveOIDs[oid.String()]), What: "parameters"}}
		}
	}
	return nil
}

func certificate(der []byte) []Item {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	name := c.Subject.CommonName
	if name == "" && len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	if name == "" {
		name = c.Subject.String()
	}
	kind := "Certificate"
	if c.IsCA {
		kind = "CA certificate"
	}
	note := fmt.Sprintf("%s for %q, valid until %s.", kind, name, c.NotAfter.Format("2006-01-02"))
	info := &finding.CertificateInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16),
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339), CA: c.IsCA}
	key := publicKey(c.PublicKey, c.RawSubjectPublicKeyInfo)
	// A certificate's key signs or authenticates, unless it is only for
	// encryption.
	if c.KeyUsage != 0 && c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 && c.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment) == 0 && key.Primitive == algo.PublicKey {
		key = asSignature(key)
	}
	items := []Item{{Rule: "certificate", Algorithm: key, What: "certificate", Note: note, Certificate: info}}
	if sig := signature(c); sig.Name != "" && (sig.Family != key.Family || sig.Digest == "SHA-1" || sig.Digest == "MD5") {
		it := Item{Rule: "certificate-signature", Algorithm: sig, What: "certificate signature", Note: note, Certificate: info}
		if sig.Digest == "SHA-1" || sig.Digest == "MD5" {
			// A self-signed root's own signature is not relied on.
			if bytes.Equal(c.RawIssuer, c.RawSubject) {
				return items
			}
			it.Algorithm = algo.NewHash(sig.Digest)
			it.Note += " It is signed with " + sig.Digest + "."
		}
		items = append(items, it)
	}
	return items
}

func asSignature(a algo.Algorithm) algo.Algorithm {
	switch a.Family {
	case "RSA":
		return algo.NewRSA(algo.Signature, a.Bits)
	case "EC":
		return algo.NewEC(algo.Signature, a.Curve)
	}
	return a
}

func signature(c *x509.Certificate) algo.Algorithm {
	s := strings.ToLower(c.SignatureAlgorithm.String())
	for _, a := range algo.Parse(strings.Replace(strings.Replace(s, "-rsapss", "withrsaandmgf1", 1), "-rsa", "withrsa", 1), algo.Signature) {
		return a
	}
	if h, ok := strings.CutPrefix(s, "ecdsa-"); ok {
		return algo.NewEC(algo.Signature, "").WithDigest(algo.NewHash(h).Name)
	}
	return algo.Algorithm{}
}

func publicKey(k any, spki []byte) algo.Algorithm {
	switch k := k.(type) {
	case *rsa.PublicKey:
		return algo.NewRSA(algo.PublicKey, k.N.BitLen())
	case *ecdsa.PublicKey:
		return algo.NewEC(algo.PublicKey, k.Curve.Params().Name)
	case ed25519.PublicKey:
		return algo.NewEC(algo.Signature, "ed25519")
	case *ecdh.PublicKey:
		return algo.NewEC(algo.KeyAgreement, fmt.Sprint(k.Curve()))
	case *dsa.PublicKey:
		return algo.NewDSA(k.P.BitLen())
	}
	// Go does not know the key type, so go by its identifier.
	var info struct {
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err == nil {
		return byOID(info.Algorithm.OID.String(), info.Algorithm.Params.FullBytes)
	}
	return algo.Unresolved("key")
}

func byOID(oid string, params []byte) algo.Algorithm {
	if name, ok := keyOIDs[oid]; ok {
		if name == "EC" {
			var c asn1.ObjectIdentifier
			_, _ = asn1.Unmarshal(params, &c)
			return algo.NewEC(algo.PublicKey, curveOIDs[c.String()])
		}
		return algo.Parse(name, algo.PublicKey)[0]
	}
	for i, set := range []string{"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f", "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"} {
		if oid == fmt.Sprintf("2.16.840.1.101.3.4.3.%d", 20+i) {
			return algo.Parse("SLH-DSA-"+set, "")[0]
		}
	}
	return algo.Unresolved("key")
}

var keyOIDs = map[string]string{
	"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.10045.2.1": "EC",
	"1.2.840.10040.4.1": "DSA", "1.2.840.113549.1.3.1": "DH", "1.2.840.10046.2.1": "DH",
	"1.3.101.110": "x25519", "1.3.101.111": "x448", "1.3.101.112": "ed25519", "1.3.101.113": "ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

var curveOIDs = map[string]string{
	"1.2.840.10045.3.1.1": "p192", "1.3.132.0.33": "p224", "1.2.840.10045.3.1.7": "p256", "1.3.132.0.34": "p384", "1.3.132.0.35": "p521",
	"1.3.132.0.10": "secp256k1", "1.3.36.3.3.2.8.1.1.7": "brainpoolp256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolp384r1", "1.3.36.3.3.2.8.1.1.13": "brainpoolp512r1",
}

func privateKey(label string, der []byte, encrypted bool) algo.Algorithm {
	switch label {
	case "OPENSSH PRIVATE KEY":
		if a, ok := opensshKey(der); ok {
			return a
		}
		return algo.Unresolved("key")
	case "RSA PRIVATE KEY":
		if encrypted {
			return algo.NewRSA(algo.PublicKey, 0)
		}
		// The modulus is the second integer. Reading it directly also works
		// for keys that Go refuses, such as short ones.
		var k struct {
			Version int
			N       asn1.RawValue
		}
		if err := unmarshalPrefix(der, &k.Version, &k.N); err == nil {
			return algo.NewRSA(algo.PublicKey, bitLen(k.N.Bytes))
		}
		return algo.NewRSA(algo.PublicKey, 0)
	case "DSA PRIVATE KEY":
		var v int
		var p asn1.RawValue
		if !encrypted && unmarshalPrefix(der, &v, &p) == nil {
			return algo.NewDSA(bitLen(p.Bytes))
		}
		return algo.NewDSA(0)
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(der); err == nil {
			return algo.NewEC(algo.PublicKey, k.Params().Name)
		}
		var k struct {
			Version int
			Key     []byte
			Curve   asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
			Pub     asn1.BitString        `asn1:"optional,explicit,tag:1"`
		}
		_, _ = asn1.Unmarshal(der, &k)
		return algo.NewEC(algo.PublicKey, curveOIDs[k.Curve.String()])
	}
	var p8 struct {
		Version   int
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Key []byte
	}
	if err := unmarshalPrefix(der, &p8.Version, &p8.Algorithm, &p8.Key); err != nil {
		return algo.Unresolved("key")
	}
	a := byOID(p8.Algorithm.OID.String(), p8.Algorithm.Params.FullBytes)
	if a.Family == "RSA" {
		return privateKey("RSA PRIVATE KEY", p8.Key, false)
	}
	return a
}

// unmarshalPrefix reads the first elements of a DER sequence.
func unmarshalPrefix(der []byte, into ...any) error {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return err
	}
	rest := seq.Bytes
	for _, v := range into {
		var err error
		if rest, err = asn1.Unmarshal(rest, v); err != nil {
			return err
		}
	}
	return nil
}

func bitLen(b []byte) int {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return 0
	}
	n := len(b) * 8
	for m := byte(0x80); m != 0 && b[0]&m == 0; m >>= 1 {
		n--
	}
	return n
}

func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// sshKey reads a public key in SSH's wire format.
func sshKey(b []byte) (algo.Algorithm, bool) {
	t, rest, ok := sshString(b)
	if !ok {
		return algo.Algorithm{}, false
	}
	switch name := string(t); {
	case name == "ssh-rsa":
		_, rest, ok = sshString(rest)
		n, _, ok2 := sshString(rest)
		if !ok || !ok2 {
			return algo.Algorithm{}, false
		}
		return algo.NewRSA(algo.Signature, bitLen(n)), true
	case name == "ssh-dss":
		p, _, _ := sshString(rest)
		return algo.NewDSA(bitLen(p)), true
	default:
		if a := algo.Parse(name, algo.Signature); len(a) == 1 && a[0].Primitive == algo.Signature {
			return a[0], true
		}
	}
	return algo.Algorithm{}, false
}

// opensshKey reads the public half, which is never encrypted.
func opensshKey(b []byte) (algo.Algorithm, bool) {
	b, ok := bytes.CutPrefix(b, []byte("openssh-key-v1\x00"))
	if !ok {
		return algo.Algorithm{}, false
	}
	for range 3 { // cipher, KDF, KDF options
		if _, b, ok = sshString(b); !ok {
			return algo.Algorithm{}, false
		}
	}
	if len(b) < 4 {
		return algo.Algorithm{}, false
	}
	pub, _, ok := sshString(b[4:])
	if !ok {
		return algo.Algorithm{}, false
	}
	return sshKey(pub)
}

var (
	reKTY = regexp.MustCompile(`["']kty["']\s*:\s*["'](RSA|EC|OKP|AKP)["']`)
	reN   = regexp.MustCompile(`["']n["']\s*:\s*["']([A-Za-z0-9_-]{40,})["']`)
	reCrv = regexp.MustCompile(`["']crv["']\s*:\s*["']([\w-]+)["']`)
	reUse = regexp.MustCompile(`["']use["']\s*:\s*["'](sig|enc)["']`)
	reAlg = regexp.MustCompile(`["']alg["']\s*:\s*["'](ML-DSA-\d+)["']`)
)

// jwk finds JSON Web Keys that hold a real key.
func jwk(src []byte) []Item {
	var out []Item
	for _, m := range reKTY.FindAllSubmatchIndex(src, -1) {
		// The object around "kty" is flat, so its braces are the nearest.
		start := bytes.LastIndexByte(src[:m[0]], '{')
		end := bytes.IndexByte(src[m[1]:], '}')
		if start < 0 || end < 0 {
			continue
		}
		obj := src[start : m[1]+end+1]
		hint := algo.PublicKey
		if u := reUse.FindSubmatch(obj); u != nil {
			hint = map[string]algo.Primitive{"sig": algo.Signature, "enc": algo.Encryption}[string(u[1])]
		}
		var a algo.Algorithm
		switch string(src[m[2]:m[3]]) {
		case "RSA":
			n := reN.FindSubmatch(obj)
			if n == nil {
				continue
			}
			raw, err := base64.RawURLEncoding.DecodeString(string(n[1]))
			if err != nil {
				continue
			}
			a = algo.NewRSA(hint, bitLen(raw))
		case "AKP":
			g := reAlg.FindSubmatch(obj)
			if g == nil {
				continue
			}
			a = algo.Parse(string(g[1]), "")[0]
		default:
			c := reCrv.FindSubmatch(obj)
			if c == nil || !bytes.Contains(obj, []byte("x")) {
				continue
			}
			if hint == algo.Encryption {
				hint = algo.KeyAgreement
			}
			a = algo.NewEC(hint, string(c[1]))
			if a.Curve == "" {
				continue
			}
		}
		out = append(out, Item{Rule: "jwk", Algorithm: a, What: "public key", Offset: m[0]})
	}
	return out
}
