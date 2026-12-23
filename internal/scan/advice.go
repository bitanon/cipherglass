package scan

import (
	"strings"

	"github.com/bitanon/pqc-scanner/internal/algo"
	"github.com/bitanon/pqc-scanner/internal/finding"
	"github.com/bitanon/pqc-scanner/internal/rules"
	"github.com/bitanon/pqc-scanner/internal/source"
)

// What each language offers today. Checked in December 2026 against the
// libraries' own documentation or published packages.
var kemIn = map[source.Lang]string{
	source.Go:         "In Go, use crypto/mlkem (Go 1.24), or crypto/hpke with MLKEM768X25519 (Go 1.26).",
	source.Python:     "In Python, cryptography 48 or later has MLKEM768PrivateKey.",
	source.Java:       "In Java, use KEM.getInstance(\"ML-KEM\") from JDK 24, or Bouncy Castle 1.79 or later.",
	source.JavaScript: "In Node.js 24.7 or later, use crypto.encapsulate with an ml-kem-768 key. In browsers, @noble/post-quantum has ml_kem768.",
	source.CSharp:     "In .NET 10 or later, use the MLKem class.",
	source.C:          "In OpenSSL 3.5 or later, use EVP_PKEY with \"ML-KEM-768\".",
	source.Rust:       "In Rust, aws-lc-rs and the ml-kem crate provide ML-KEM.",
	source.Swift:      "In Swift, CryptoKit has MLKEM768 and XWingMLKEM768X25519 from the 2025 OS releases.",
	source.Dart:       "In Dart, package:cipherlib has MLKEM.kem768().",
}

var signIn = map[source.Lang]string{
	source.Go:         "In Go, use crypto/mldsa (Go 1.27).",
	source.Python:     "In Python, cryptography 48 or later has MLDSA65PrivateKey.",
	source.Java:       "In Java, use Signature.getInstance(\"ML-DSA\") from JDK 24, or Bouncy Castle 1.79 or later.",
	source.JavaScript: "In Node.js 24.7 or later, use an ml-dsa-65 key. In browsers, @noble/post-quantum has ml_dsa65.",
	source.CSharp:     "In .NET 10 or later, use the MLDsa class.",
	source.C:          "In OpenSSL 3.5 or later, use EVP_PKEY with \"ML-DSA-65\".",
	source.Rust:       "In Rust, aws-lc-rs and the ml-dsa crate provide ML-DSA.",
	source.Swift:      "In Swift, CryptoKit has MLDSA65 from the 2025 OS releases.",
}

func family(l source.Lang) source.Lang {
	switch l {
	case source.Kotlin, source.Scala:
		return source.Java
	case source.TypeScript:
		return source.JavaScript
	case source.CPP:
		return source.C
	}
	return l
}

// Advise says what to do about a finding, or "" when nothing is needed.
func Advise(a algo.Algorithm, r algo.Assessment, use string, src finding.Source, lang source.Lang) string {
	l := family(lang)
	with := func(s string, m map[source.Lang]string) string {
		if src == finding.Code && m[l] != "" {
			return s + " " + m[l]
		}
		return s
	}
	switch r.Class {
	case algo.Safe:
		return ""
	case algo.Review:
		return "Find out which algorithm runs here, and record it. Making the algorithm a setting is good: it lets you change it without a code change."
	case algo.Weak:
		return weakAdvice(a)
	}
	if a.Primitive == algo.Protocol {
		return "Allow TLS 1.3 and offer the X25519MLKEM768 group."
	}
	switch use {
	case rules.TLSConfig:
		if a.Primitive == algo.Signature {
			return "Keep this certificate type for now. Plan for ML-DSA certificates once your certificate authority issues them."
		}
		if a.Curve == "" && a.Bits == 0 {
			// From a cipher suite, not from a list of groups.
			return "Cipher suites that name the key exchange are for TLS 1.2, which has no post-quantum one. Offer TLS 1.3 with the X25519MLKEM768 group first, and turn TLS 1.2 off once your clients allow it."
		}
		if l == source.Go {
			return "Add tls.X25519MLKEM768, or remove CurvePreferences: Go 1.24 and later offer it by default."
		}
		return "Offer the X25519MLKEM768 group first and keep the classical groups as a fallback. It needs TLS 1.3, and OpenSSL 3.5 or a library of the same age."
	case rules.SSHConfig:
		if a.Primitive == algo.Signature {
			return "OpenSSH has no post-quantum host or user keys yet. Fix the key exchange first, and keep keys easy to replace."
		}
		return "Put mlkem768x25519-sha256 first (OpenSSH 9.9 or later), or remove the setting: OpenSSH 10 uses it by default."
	case rules.Tokens:
		return "Tokens that expire soon are not urgent, because a signature is only at risk once a quantum computer exists. Keep the algorithm in configuration, and move to ML-DSA-65 (RFC 9964) when your JWT library supports it."
	}
	switch src {
	case finding.Certificate:
		return "Certificate authorities must offer ML-DSA before you can replace this. Record its owner and expiry date, and automate renewal so that the switch is a normal renewal."
	case finding.Key:
		return "Record what this key protects. Replace keys that encrypt data first, then keys that sign."
	}
	switch r.Threat {
	case algo.Harvest:
		if a.Family == "RSA" || a.Family == "ECIES" || a.Family == "ElGamal" {
			return with("Encrypt with a key from ML-KEM-768 and AES-256-GCM, combined with the classical method while both are needed. Data that is already encrypted this way must be encrypted again.", kemIn)
		}
		return with("Use ML-KEM-768 together with the classical exchange (a hybrid), so that both must be broken.", kemIn)
	case algo.Forgery:
		return with("Plan a move to ML-DSA-65. Start with signatures that must hold for years, such as firmware, documents and root keys.", signIn)
	}
	return with("Find out whether this key encrypts or signs. If it encrypts, move to ML-KEM-768 soon. If it signs, plan for ML-DSA-65.", nil)
}

func weakAdvice(a algo.Algorithm) string {
	switch {
	case a.Primitive == algo.Protocol:
		return "Turn it off. Allow TLS 1.2 and TLS 1.3 only."
	case a.Mode == "ecb":
		return "Use AES-256-GCM."
	case a.Primitive == algo.Hash:
		return "Use SHA-256 or SHA-384 where an attacker could gain from a collision. Checksums can stay."
	}
	return strings.TrimSpace("Replace it with AES-256-GCM or ChaCha20-Poly1305.")
}
