package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/bitanon/pqc-scanner/internal/algo"
	"github.com/bitanon/pqc-scanner/internal/finding"
)

// CBOM writes a CycloneDX 1.7 cryptography bill of materials. It lists each
// algorithm once, with every place it was found as evidence.
func CBOM(w io.Writer, c *Context) error {
	r := c.Result
	rootRef := "project"
	components := []m{}
	refs := map[string]string{}
	depends := []string{}
	byRef := map[string]m{}

	algorithmRef := func(a algo.Algorithm, as algo.Assessment) string {
		key := a.Name + "|" + string(a.Primitive) + "|" + a.Digest
		if ref, ok := refs[key]; ok {
			return ref
		}
		ref := "crypto/" + strings.Trim(strings.NewReplacer(" ", "-", "/", "-", "|", "-").Replace(strings.ToLower(key)), "-")
		refs[key] = ref
		comp := m{"type": "cryptographic-asset", "bom-ref": ref, "name": a.Name, "cryptoProperties": cryptoProperties(a, as),
			"properties": []m{
				{"name": Tool + ":class", "value": string(as.Class)},
				{"name": Tool + ":policy", "value": c.Policy.Name + ": " + c.Policy.Judge(a).String()},
			}}
		components = append(components, comp)
		byRef[ref] = comp
		depends = append(depends, ref)
		return ref
	}
	occur := func(ref string, f *finding.Finding) {
		comp := byRef[ref]
		ev, _ := comp["evidence"].(m)
		if ev == nil {
			ev = m{"occurrences": []m{}}
			comp["evidence"] = ev
		}
		file := f.File
		if f.Project != "" {
			file = f.Project + "/" + file
		}
		o := m{"location": file, "additionalContext": f.Use}
		if f.Line > 0 {
			o["line"] = f.Line
		}
		ev["occurrences"] = append(ev["occurrences"].([]m), o)
	}

	for _, f := range c.Shown() {
		ref := ""
		if f.Algorithm.Primitive != algo.Unknown {
			ref = algorithmRef(f.Algorithm, f.Assessment)
			occur(ref, &f)
		}
		switch {
		case f.Certificate != nil:
			ci := f.Certificate
			id := "certificate/" + shortHash(ci.Issuer+ci.Serial+ci.Subject)
			kind := "algorithm"
			if comp := byRef[id]; comp == nil {
				comp := m{"type": "cryptographic-asset", "bom-ref": id, "name": ci.Subject, "cryptoProperties": m{
					"assetType": "certificate",
					"certificateProperties": m{
						"serialNumber": ci.Serial, "subjectName": ci.Subject, "issuerName": ci.Issuer,
						"notValidBefore": ci.NotBefore, "notValidAfter": ci.NotAfter, "certificateFormat": "X.509",
					}}}
				if ci.Subject == "" {
					comp["name"] = "certificate " + ci.Serial
				}
				components = append(components, comp)
				byRef[id] = comp
				depends = append(depends, id)
			}
			cp := byRef[id]["cryptoProperties"].(m)["certificateProperties"].(m)
			rel, _ := cp["relatedCryptographicAssets"].([]m)
			if ref != "" && !hasRef(rel, ref) {
				cp["relatedCryptographicAssets"] = append(rel, m{"type": kind, "ref": ref})
			}
			occur(id, &f)
		case f.Source == finding.Key:
			id := "key/" + f.ID
			t := map[string]string{"private key": "private-key", "public key": "public-key", "certificate request": "public-key"}[f.Use]
			if t == "" {
				continue
			}
			mat := m{"type": t}
			if f.Algorithm.Bits > 0 {
				mat["size"] = f.Algorithm.Bits
			}
			if ref != "" {
				mat["relatedCryptographicAssets"] = []m{{"type": "algorithm", "ref": ref}}
			}
			comp := m{"type": "cryptographic-asset", "bom-ref": id, "name": strings.TrimPrefix(f.Algorithm.Name, "Unknown ") + " " + f.Use,
				"cryptoProperties": m{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": mat}}
			if strings.HasSuffix(f.Algorithm.Name, "key") {
				comp["name"] = f.Use + " (algorithm not visible)"
			}
			components = append(components, comp)
			byRef[id] = comp
			depends = append(depends, id)
			occur(id, &f)
		}
	}

	seen := map[string]bool{}
	for _, l := range r.Libraries {
		purl := purl(l)
		if seen[purl] {
			continue
		}
		seen[purl] = true
		comp := m{"type": "library", "bom-ref": purl, "name": l.Name, "purl": purl}
		if l.Version != "" {
			comp["version"] = l.Version
		}
		components = append(components, comp)
		depends = append(depends, purl)
	}
	sort.Strings(depends)

	b, err := json.Marshal(components)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append(b, r.Project+r.Date...))
	sum[6], sum[8] = sum[6]&0x0f|0x80, sum[8]&0x3f|0x80 // a version 8 UUID
	h := hex.EncodeToString(sum[:16])
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(m{
		"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.7",
		"serialNumber": fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", h[:8], h[8:12], h[12:16], h[16:20], h[20:]),
		"version":      1,
		"metadata": m{
			"timestamp":  r.Date,
			"lifecycles": []m{{"phase": "pre-build"}},
			"tools":      m{"components": []m{{"type": "application", "name": Tool, "version": Version}}},
			"component":  m{"type": "application", "bom-ref": rootRef, "name": r.Project},
		},
		"components":   components,
		"dependencies": []m{{"ref": rootRef, "dependsOn": depends}},
	})
}

func hasRef(list []m, ref string) bool {
	for _, x := range list {
		if x["ref"] == ref {
			return true
		}
	}
	return false
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func purl(l finding.Library) string {
	t := map[string]string{"PyPI": "pypi", "npm": "npm", "Go": "golang", "Maven": "maven", "crates.io": "cargo", "Packagist": "composer", "RubyGems": "gem", "NuGet": "nuget", "pub.dev": "pub"}[l.Ecosystem]
	parts := strings.Split(strings.ReplaceAll(l.Name, ":", "/"), "/")
	for i := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(parts[i]), "@", "%40")
	}
	s := "pkg:" + t + "/" + strings.Join(parts, "/")
	if l.Version != "" {
		v := l.Version
		if l.Ecosystem == "Go" {
			v = "v" + v
		}
		s += "@" + url.PathEscape(v)
	}
	return s
}

func cryptoProperties(a algo.Algorithm, r algo.Assessment) m {
	if a.Primitive == algo.Protocol {
		name, version, _ := strings.Cut(a.Name, " ")
		t := "tls"
		if name == "DTLS" {
			t = "dtls"
		}
		if name == "SSL" {
			version = "SSL " + version
		}
		return m{"assetType": "protocol", "protocolProperties": m{"type": t, "version": version}}
	}
	p := m{"primitive": string(a.Primitive)}
	switch {
	case a.Primitive == algo.PublicKey:
		p["primitive"] = "unknown"
	case a.Family == "Hybrid-KEM":
		p["primitive"] = "combiner"
	}
	if fam := cdxFamily(a); fam != "" {
		p["algorithmFamily"] = fam
	}
	if a.Bits > 0 {
		p["parameterSetIdentifier"] = fmt.Sprint(a.Bits)
	}
	if c := cdxCurve(a.Curve); c != "" {
		p["ellipticCurve"] = c
	}
	switch a.Mode {
	case "":
	case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr":
		p["mode"] = a.Mode
	default:
		p["mode"] = "other"
	}
	if a.Padding == "oaep" || a.Padding == "pkcs1v15" {
		p["padding"] = a.Padding
	} else if a.Padding != "" {
		p["padding"] = "other"
	}
	if r.ClassicalBits > 0 {
		p["classicalSecurityLevel"] = r.ClassicalBits
	}
	if r.Category >= 0 {
		p["nistQuantumSecurityLevel"] = r.Category
	}
	return m{"assetType": "algorithm", "algorithmProperties": p}
}

// cdxFamily names a family as CycloneDX's registry does, or returns "".
func cdxFamily(a algo.Algorithm) string {
	switch a.Family {
	case "RSA":
		switch {
		case a.Padding == "pss":
			return "RSASSA-PSS"
		case a.Padding == "oaep":
			return "RSAES-OAEP"
		case a.Padding == "pkcs1v15" && a.Primitive == algo.Signature:
			return "RSASSA-PKCS1"
		case a.Padding == "pkcs1v15":
			return "RSAES-PKCS1"
		}
		return ""
	case "DH":
		return "FFDH"
	case "EC", "unknown", "Hybrid-KEM", "GMAC", "SEED128":
		return ""
	case "XChaCha20":
		return "ChaCha20"
	case "XSalsa20":
		return "Salsa20"
	case "Falcon", "3DES", "DES", "RC4", "RC2", "AES", "ChaCha20", "Salsa20", "Blowfish", "IDEA", "CAST5", "SEED", "CAMELLIA", "ARIA", "SM4", "Twofish", "Serpent", "Skipjack",
		"ECDSA", "ECDH", "ECIES", "EdDSA", "DSA", "ElGamal", "SM2", "SRP", "MQV", "BLS",
		"MD2", "MD4", "MD5", "SHA-1", "SHA-2", "SHA-3", "BLAKE2", "BLAKE3", "RIPEMD", "Whirlpool", "SM3",
		"HMAC", "CMAC", "Poly1305", "HKDF", "PBKDF2", "bcrypt", "scrypt", "Argon2",
		"ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "HQC", "FrodoKEM", "Classic-McEliece", "BIKE":
		return a.Family
	}
	return ""
}

func cdxCurve(c string) string {
	switch {
	case c == "":
		return ""
	case strings.HasPrefix(c, "P-"), strings.HasPrefix(c, "B-"), strings.HasPrefix(c, "K-"):
		return "nist/" + c
	case strings.HasPrefix(c, "secp"):
		return "secg/" + c
	case strings.HasPrefix(c, "brainpool"):
		return "brainpool/" + c
	case c == "BLS12-381":
		return "bls/" + c
	case c == "SM2":
		return "oscaa/SM2"
	}
	return "other/" + c
}
