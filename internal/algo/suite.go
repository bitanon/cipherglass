package algo

import (
	"regexp"
	"strings"
)

var (
	reIANASuite = regexp.MustCompile(`^(?:TLS|SSL)_[A-Z0-9_]+$`)
	reTLS13     = regexp.MustCompile(`^TLS_(?:AES|CHACHA20|SM4)_`)
	// OpenSSL writes TLS 1.2 suites without a prefix: ECDHE-RSA-AES128-GCM-SHA256.
	reOpenSSLSuite = regexp.MustCompile(`^(?:(ECDHE|DHE|EDH|ECDH|DH|PSK|SRP|RSA|ADH|AECDH|KRB5)-)?(?:(ECDSA|RSA|DSS|PSK|anon)-)?(AES|CHACHA20|CAMELLIA|ARIA|DES|RC4|SEED|IDEA|NULL|RC2)[A-Z0-9\-]*-(?:SHA|SHA1|SHA224|SHA256|SHA384|MD5|POLY1305|CCM8?|GCM)$`)
)

// parseSuite splits a TLS cipher suite into its algorithms.
func parseSuite(name string) []Algorithm {
	if reTLS13.MatchString(name) {
		// A TLS 1.3 suite names no key exchange and no signature.
		return suiteParts(strings.TrimPrefix(name, "TLS_"))
	}
	if reIANASuite.MatchString(name) && strings.Contains(name, "_WITH_") {
		head, tail, _ := strings.Cut(name[4:], "_WITH_")
		return append(suiteKeys(strings.Split(strings.ReplaceAll(head, "_EXPORT", ""), "_")), suiteParts(tail)...)
	}
	m := reOpenSSLSuite.FindStringSubmatch(name)
	if m == nil {
		return nil
	}
	keys := []string{}
	if m[1] != "" {
		keys = append(keys, m[1])
	}
	if m[2] != "" {
		keys = append(keys, m[2])
	}
	if len(keys) == 0 {
		// "AES128-SHA" is short for RSA key exchange, but a bare cipher name
		// such as "aes-256-gcm" never has this upper-case form with a hash.
		if !strings.Contains(name, "SHA") && !strings.Contains(name, "MD5") {
			return nil
		}
		keys = []string{"RSA"}
	}
	body := name[strings.Index(name, m[3]):]
	return append(suiteKeys(keys), suiteParts(body)...)
}

func suiteKeys(parts []string) []Algorithm {
	var out []Algorithm
	auth := parts[len(parts)-1]
	switch parts[0] {
	case "ECDHE", "ECDH", "AECDH":
		out = append(out, NewEC(KeyAgreement, ""))
	case "DHE", "EDH", "DH", "ADH":
		out = append(out, NewDH(0))
	case "RSA":
		if len(parts) == 1 {
			// Static RSA: the client encrypts the session secret with RSA.
			return []Algorithm{NewRSA(Encryption, 0).WithPadding("pkcs1v15")}
		}
	case "SRP":
		out = append(out, Algorithm{Name: "SRP", Family: "SRP", Primitive: KeyAgreement})
	}
	switch auth {
	case "RSA":
		out = append(out, NewRSA(Signature, 0))
	case "ECDSA":
		out = append(out, NewEC(Signature, ""))
	case "DSS":
		out = append(out, NewDSA(0))
	}
	return out
}

func suiteParts(s string) []Algorithm {
	s = strings.ReplaceAll(strings.ToLower(s), "_", "-")
	i := strings.LastIndexByte(s, '-')
	cipher, digest := s, ""
	if i > 0 {
		if _, ok := hashes[s[i+1:]]; ok {
			cipher, digest = s[:i], s[i+1:]
		}
	}
	// OpenSSL writes AES128, IANA writes AES_128.
	out := parseCipher(cipher)
	if len(out) == 0 {
		return nil
	}
	if digest != "" {
		if out[0].Primitive == AEAD {
			out = append(out, NewHash(digest))
		} else {
			out = append(out, NewHMAC(digest))
		}
	}
	return out
}

// ParseList reads a list of names separated by colons, commas or spaces, as
// in OpenSSL cipher strings and SSH options. Excluded entries ("!MD5",
// "-RC4") and keywords such as HIGH are left out.
func ParseList(list string, hint Primitive) []Algorithm {
	var out []Algorithm
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(list, func(r rune) bool {
		return r == ':' || r == ',' || r == ' ' || r == '\t' || r == ';' || r == '/'
	}) {
		tok = strings.Trim(tok, `"'`)
		if tok == "" || tok[0] == '!' || tok[0] == '-' {
			continue
		}
		// "+x" and "^x" add to the default; OpenSSL 3.5 marks a key share
		// with "*" and an optional group with "?".
		for _, a := range Parse(strings.TrimLeft(tok, "+^*?"), hint) {
			if !seen[a.Name+string(a.Primitive)] {
				seen[a.Name+string(a.Primitive)] = true
				out = append(out, a)
			}
		}
	}
	return out
}
