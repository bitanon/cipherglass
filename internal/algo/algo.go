// Package algo describes cryptographic algorithms: how they are named, what
// a quantum computer does to them, and what replaces them.
package algo

import (
	"fmt"
	"strings"
)

// Primitive is the kind of building block, in CycloneDX's vocabulary.
type Primitive string

const (
	Signature    Primitive = "signature"
	Encryption   Primitive = "pke"
	KeyAgreement Primitive = "key-agree"
	KEM          Primitive = "kem"
	Hash         Primitive = "hash"
	XOF          Primitive = "xof"
	MAC          Primitive = "mac"
	KDF          Primitive = "kdf"
	AEAD         Primitive = "ae"
	BlockCipher  Primitive = "block-cipher"
	StreamCipher Primitive = "stream-cipher"
	KeyWrap      Primitive = "key-wrap"
	Protocol     Primitive = "protocol"
	// PublicKey is a public-key algorithm whose use is not visible, such as
	// a generated RSA key that may later sign or encrypt.
	PublicKey Primitive = "public-key"
	Unknown   Primitive = "unknown"
)

// Algorithm is one algorithm with the parameters that were visible.
type Algorithm struct {
	Name      string    `json:"name"`
	Family    string    `json:"family"`
	Primitive Primitive `json:"primitive"`
	// Bits is the key size, or the digest size of a hash. 0 means not known.
	Bits  int    `json:"bits,omitempty"`
	Curve string `json:"curve,omitempty"`
	Mode  string `json:"mode,omitempty"`
	// Padding is the RSA padding: "oaep", "pkcs1v15" or "pss".
	Padding string `json:"padding,omitempty"`
	// Digest is the hash an algorithm is built on, such as SHA-256.
	Digest string `json:"digest,omitempty"`
}

// Class is what the scanner concludes about an algorithm.
type Class string

const (
	// Vulnerable algorithms fall to Shor's algorithm at every key size.
	Vulnerable Class = "quantum-vulnerable"
	// Weak algorithms are broken or too short without a quantum computer.
	Weak Class = "weak-today"
	// Safe algorithms have no known practical quantum attack.
	Safe Class = "quantum-safe"
	// Review means cryptography is in use but its algorithm is not visible.
	Review Class = "needs-review"
)

// Classes lists every class, worst first.
var Classes = []Class{Vulnerable, Weak, Review, Safe}

// Threat is what an attacker gains.
type Threat string

const (
	// Harvest means data recorded today can be decrypted later.
	Harvest Threat = "harvest-now-decrypt-later"
	// Forgery means signatures can be forged once a quantum computer exists.
	Forgery Threat = "future-forgery"
	// KeyUse means the threat depends on a use that is not visible.
	KeyUse Threat = "depends-on-key-use"
	// Classical means the weakness does not need a quantum computer.
	Classical Threat = "classical-attack"
	NoThreat  Threat = ""
)

// Severity orders findings by how soon they need work.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
)

var severityNames = []string{"info", "low", "medium", "high"}

func (s Severity) String() string { return severityNames[s] }

// MarshalText writes the severity as its name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads a severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// ParseSeverity reads a severity name.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if n == name {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (use high, medium, low or info)", name)
}

// Assessment is the verdict on one algorithm.
type Assessment struct {
	Class    Class    `json:"class"`
	Threat   Threat   `json:"threat,omitempty"`
	Severity Severity `json:"severity"`
	// ClassicalBits is the security level against ordinary computers.
	ClassicalBits int `json:"classicalBits,omitempty"`
	// Category is NIST's post-quantum security category, 1 to 5. 0 means
	// none is met, and -1 means not applicable or not known.
	Category int `json:"nistCategory"`
}

var weakCiphers = map[string]bool{
	"DES": true, "3DES": true, "RC2": true, "RC4": true, "Blowfish": true,
	"IDEA": true, "CAST5": true, "Skipjack": true, "SEED": true,
}

var weakHashes = map[string]bool{
	"MD2": true, "MD4": true, "MD5": true, "SHA-1": true, "RIPEMD-128": true,
}

// postQuantum maps a family's parameter set to its NIST category.
var postQuantum = map[string]int{
	"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
	"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
}

// IsPostQuantum reports whether the family is built to resist quantum
// attack on public-key cryptography, hybrids included.
func (a Algorithm) IsPostQuantum() bool {
	switch a.Family {
	case "ML-KEM", "ML-DSA", "SLH-DSA", "Falcon", "LMS", "XMSS", "HQC",
		"FrodoKEM", "Classic-McEliece", "BIKE", "NTRU", "Hybrid-KEM",
		"Hybrid-Signature":
		return true
	}
	return false
}

// IsPublicKey reports whether the algorithm is asymmetric.
func (a Algorithm) IsPublicKey() bool {
	return a.IsPostQuantum() || a.isShorBreakable()
}

func (a Algorithm) isShorBreakable() bool {
	switch a.Family {
	case "RSA", "DSA", "DH", "ECDH", "ECDSA", "EdDSA", "EC", "ElGamal",
		"ECIES", "BLS", "SM2", "SRP", "MQV", "GOST-R-34.10":
		return true
	}
	return false
}

// Assess classifies an algorithm.
func Assess(a Algorithm) Assessment {
	switch {
	case a.IsPostQuantum():
		cat := -1
		if a.Family == "ML-KEM" || a.Family == "ML-DSA" {
			if c, ok := postQuantum[a.Name]; ok {
				cat = c
			}
		} else if a.Family == "SLH-DSA" || a.Family == "Hybrid-KEM" {
			cat = map[int]int{128: 1, 192: 3, 256: 5, 512: 1, 768: 3, 1024: 5}[a.Bits]
			if cat == 0 {
				cat = -1
			}
		}
		return Assessment{Class: Safe, Severity: Info, Category: cat}
	case a.isShorBreakable():
		return assessPublicKey(a)
	case weakCiphers[a.Family]:
		return Assessment{Class: Weak, Threat: Classical, Severity: Medium,
			ClassicalBits: map[string]int{"DES": 56, "3DES": 112}[a.Family]}
	case weakHashes[a.Family] && a.Primitive == Hash:
		return Assessment{Class: Weak, Threat: Classical, Severity: Low}
	case a.Primitive == Protocol:
		return assessProtocol(a)
	case a.Primitive == Unknown:
		return Assessment{Class: Review, Severity: Low, Category: -1}
	}
	return assessSymmetric(a)
}

func assessPublicKey(a Algorithm) Assessment {
	r := Assessment{Class: Vulnerable, ClassicalBits: classicalBits(a)}
	switch a.Primitive {
	case KeyAgreement, Encryption, KEM:
		r.Threat, r.Severity = Harvest, High
	case Signature:
		r.Threat, r.Severity = Forgery, Medium
	default:
		r.Threat, r.Severity = KeyUse, Medium
	}
	// Below 112 bits the key is already too short, quantum computer or not.
	if r.ClassicalBits > 0 && r.ClassicalBits < 112 {
		r.Severity = High
	}
	return r
}

// TooShortToday reports a public key that is already under 112 bits.
func (a Algorithm) TooShortToday() bool {
	b := classicalBits(a)
	return a.isShorBreakable() && b > 0 && b < 112
}

func classicalBits(a Algorithm) int {
	switch a.Family {
	case "RSA", "DSA", "DH", "ElGamal":
		switch {
		case a.Bits == 0:
			return 0
		case a.Bits < 1024:
			return 56
		case a.Bits < 2048:
			return 80
		case a.Bits < 3072:
			return 112
		case a.Bits < 7680:
			return 128
		case a.Bits < 15360:
			return 192
		}
		return 256
	}
	return curveStrength(a.Curve)
}

func assessProtocol(a Algorithm) Assessment {
	switch a.Name {
	case "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "DTLS 1.0":
		return Assessment{Class: Weak, Threat: Classical, Severity: Medium, Category: -1}
	case "TLS 1.2", "DTLS 1.2":
		// The hybrid key exchange groups exist for TLS 1.3 only.
		return Assessment{Class: Vulnerable, Threat: Harvest, Severity: Medium}
	case "TLS 1.3":
		return Assessment{Class: Safe, Severity: Info, Category: -1}
	}
	return Assessment{Class: Review, Severity: Low, Category: -1}
}

func assessSymmetric(a Algorithm) Assessment {
	r := Assessment{Class: Safe, Severity: Info, Category: -1}
	switch a.Primitive {
	case Hash, XOF:
		// IR 8547, table 8: the category for collision resistance.
		switch {
		case a.Bits >= 512:
			r.Category, r.ClassicalBits = 5, 256
		case a.Bits >= 384:
			r.Category, r.ClassicalBits = 4, 192
		case a.Bits >= 256:
			r.Category, r.ClassicalBits = 2, 128
		case a.Bits > 0:
			r.Category, r.ClassicalBits = 0, a.Bits/2
		}
	case AEAD, BlockCipher, StreamCipher, KeyWrap:
		r.ClassicalBits = a.Bits
		if a.Mode == "ecb" {
			r.Class, r.Threat, r.Severity = Weak, Classical, Medium
		}
		switch {
		case a.Bits >= 256:
			r.Category = 5
		case a.Bits >= 192:
			r.Category = 3
		case a.Bits >= 128:
			r.Category = 1
		}
	}
	return r
}

// Reason explains the verdict in one sentence.
func Reason(a Algorithm, r Assessment) string {
	short := ""
	if a.TooShortToday() {
		short = " The key is also too short against ordinary computers."
	}
	switch r.Class {
	case Vulnerable:
		if a.Primitive == Protocol {
			return a.Name + " has no post-quantum key exchange, so recorded traffic can be decrypted once a large quantum computer exists."
		}
		switch r.Threat {
		case Harvest:
			return a.Name + " protects data in a way a quantum computer can undo. Traffic or files captured today can be decrypted later." + short
		case Forgery:
			return a.Name + " signatures can be forged once a large quantum computer exists." + short
		}
		return a.Name + " keys can be recovered from the public key by a large quantum computer." + short
	case Weak:
		if a.Primitive == Protocol {
			return a.Name + " is obsolete and has known attacks today."
		}
		if a.Mode == "ecb" && !weakCiphers[a.Family] {
			return "ECB mode shows patterns in the data it encrypts, whatever the cipher."
		}
		if a.Primitive == Hash {
			return a.Name + " is broken for signatures and certificates today. It is harmless as a plain checksum."
		}
		return a.Name + " is too weak against ordinary computers today."
	case Review:
		return "Cryptography is used here, but the algorithm is not visible in the code."
	}
	if a.Primitive == Protocol {
		return a.Name + " supports post-quantum key exchange. The groups it offers decide whether it is used."
	}
	return a.Name + " has no known practical quantum attack."
}

// join builds a name from its parts, leaving out the ones not known.
func join(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "-")
}
