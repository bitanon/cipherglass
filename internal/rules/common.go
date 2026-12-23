package rules

import (
	"regexp"
	"strings"

	"github.com/bitanon/pqc-scanner/internal/algo"
	"github.com/bitanon/pqc-scanner/internal/source"
)

func mustRE(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var reCurveWord = regexp.MustCompile(`(?i)\b(?:nist)?(secp\d+[rk]1|sect\d+[rk]\d|prime\d+v1|p[-_]?(?:192|224|256|384|521)|brainpoolp\d+r1|x25519|x448|ed25519|ed448|curve25519)\b`)

// lastCurve finds a curve name in a piece of code.
func lastCurve(text string) string {
	if m := reCurveWord.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// tlsVersion reads a version constant: "TLSv1_2", "Tls12", "VersionTLS10".
func tlsVersion(name string) []algo.Algorithm {
	s := strings.ToLower(name)
	s = strings.NewReplacer("version", "", "_", "", ".", "", "v", "", "-", "").Replace(s)
	switch s {
	case "ssl2", "ssl20":
		return []algo.Algorithm{algo.NewProtocol("SSL 2.0")}
	case "ssl3", "ssl30", "sslv3":
		return []algo.Algorithm{algo.NewProtocol("SSL 3.0")}
	case "tls", "tls1", "tls10":
		return []algo.Algorithm{algo.NewProtocol("TLS 1.0")}
	case "tls11":
		return []algo.Algorithm{algo.NewProtocol("TLS 1.1")}
	case "tls12":
		return []algo.Algorithm{algo.NewProtocol("TLS 1.2")}
	case "tls13":
		return []algo.Algorithm{algo.NewProtocol("TLS 1.3")}
	case "dtls1", "dtls10":
		return []algo.Algorithm{algo.NewProtocol("DTLS 1.0")}
	case "dtls12":
		return []algo.Algorithm{algo.NewProtocol("DTLS 1.2")}
	}
	return nil
}

const tls12Note = "The highest version allowed is TLS 1.2. Post-quantum key exchange needs TLS 1.3."

// maxTLS reports a cap on the TLS version, read from group 1. A cap of
// TLS 1.3 is no finding.
func maxTLS(c *call) {
	for _, a := range tlsVersion(c.group(1)) {
		if a.Name != "TLS 1.3" {
			c.note(TLSConfig, tls12Note, a)
		}
	}
}

// protocols reports a list of enabled TLS versions, as in "TLSv1.2 TLSv1.3".
// TLS 1.2 counts only when TLS 1.3 is missing.
func (c *call) protocols(list []string) {
	var found []algo.Algorithm
	has13 := false
	for _, s := range list {
		s = strings.Trim(s, `"',+ `)
		if s == "" || s[0] == '-' || s[0] == '!' {
			continue
		}
		for _, a := range tlsVersion(s) {
			has13 = has13 || a.Name == "TLS 1.3"
			found = append(found, a)
		}
	}
	for _, a := range found {
		switch a.Name {
		case "TLS 1.3":
		case "TLS 1.2":
			if !has13 {
				c.note(TLSConfig, tls12Note, a)
			}
		default:
			c.add(TLSConfig, a)
		}
	}
}

var reJOSE = regexp.MustCompile(`^(?:[REPH]S(?:256|384|512)|ES256K|EdDSA|Ed25519|ML-DSA-\d\d|RSA1_5|RSA-OAEP(?:-\d+)?|ECDH-ES(?:\+A\d+KW)?|A\d+(?:GCM)?KW|dir)$`)

// jwtValue reads JOSE algorithm names from the value after the match: one
// string, a list of strings, or a constant.
func jwtValue(c *call) {
	at := c.m[1]
	if at >= len(c.f.Bare) {
		return
	}
	var texts []string
	switch c.f.Bare[at] {
	case '[', '(', '{':
		args, end := c.f.Args(at)
		for _, a := range args {
			texts = append(texts, c.f.Resolve(c.f.Text(a)).Str)
		}
		_ = end
	default:
		end := at
		for end < len(c.f.Bare) && strings.IndexByte(",;)}\n]", c.f.Bare[end]) < 0 {
			end++
		}
		texts = append(texts, c.f.Resolve(c.f.Text(source.Span{Start: at, End: end})).Str)
	}
	for _, t := range texts {
		if reJOSE.MatchString(t) {
			for _, a := range algo.Parse(t, algo.Signature) {
				use := Tokens
				if a.Primitive != algo.Signature && a.Primitive != algo.MAC {
					use = useFor(a)
				}
				c.add(use, a)
			}
		}
	}
}
