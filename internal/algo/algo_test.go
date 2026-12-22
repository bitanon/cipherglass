package algo

import (
	"strings"
	"testing"
)

func names(list []Algorithm) string {
	var out []string
	for _, a := range list {
		out = append(out, a.Name)
	}
	return strings.Join(out, " + ")
}

func TestParse(t *testing.T) {
	cases := map[string]string{
		// JCA
		"SHA256withRSA": "RSA-PKCS1v15", "SHA256withRSAandMGF1": "RSA-PSS",
		"SHA1withDSA": "DSA", "SHA512withECDSA": "ECDSA", "NONEwithRSA": "RSA-PKCS1v15",
		"AES/GCM/NoPadding": "AES-GCM", "AES/CBC/PKCS5Padding": "AES-CBC", "AES": "AES",
		"AES_256/GCM/NoPadding": "AES-256-GCM", "DESede/CBC/PKCS5Padding": "3DES-CBC",
		"RSA/ECB/PKCS1Padding":                  "RSA-PKCS1v15",
		"RSA/ECB/OAEPWithSHA-256AndMGF1Padding": "RSA-OAEP", "RSASSA-PSS": "RSA-PSS",
		"HmacSHA256": "HMAC-SHA-256", "PBKDF2WithHmacSHA256": "PBKDF2-SHA-256",
		"PBEWithMD5AndDES": "PBE + DES", "PBEWithHmacSHA256AndAES_256": "PBE + AES-256",
		"ChaCha20-Poly1305": "ChaCha20-Poly1305", "AESWrap": "AES-KW", "RC4": "RC4", "Blowfish": "Blowfish",
		// OpenSSL
		"aes-256-cbc": "AES-256-CBC", "aes-128-gcm": "AES-128-GCM", "des-ede3-cbc": "3DES-CBC",
		"bf-cbc": "Blowfish-CBC", "id-aes256-GCM": "AES-256-GCM", "aes-256-cfb8": "AES-256-CFB",
		"RSA-SHA256": "RSA-PKCS1v15", "sha256WithRSAEncryption": "RSA-PKCS1v15",
		"ecdsa-with-SHA384": "ECDSA", "prime256v1": "EC key P-256", "rsa:4096": "RSA-4096", "rsa4096": "RSA-4096",
		// Hashes
		"sha1": "SHA-1", "SHA-256": "SHA-256", "sha3-512": "SHA3-512", "sha512-256": "SHA-512/256", "md5": "MD5",
		// JOSE
		"RS256": "RSA-PKCS1v15", "PS384": "RSA-PSS", "ES256": "ECDSA P-256", "ES256K": "ECDSA secp256k1",
		"EdDSA": "EdDSA", "HS512": "HMAC-SHA-512", "RSA-OAEP-256": "RSA-OAEP", "ECDH-ES+A256KW": "ECDH + AES-256-KW",
		"A256GCM": "AES-256-GCM", "A128CBC-HS256": "AES-128-CBC + HMAC-SHA-256",
		// SSH
		"ecdsa-sha2-nistp256": "ECDSA P-256", "ssh-ed25519": "Ed25519", "ecdh-sha2-nistp384": "ECDH P-384",
		"curve25519-sha256@libssh.org": "X25519", "diffie-hellman-group14-sha256": "DH-2048",
		"hmac-sha2-256-etm@openssh.com": "HMAC-SHA-256", "aes256-ctr": "AES-256-CTR",
		"chacha20-poly1305@openssh.com": "ChaCha20-Poly1305", "aes128-gcm@openssh.com": "AES-128-GCM",
		"mlkem768x25519-sha256": "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
		// TLS
		"X25519MLKEM768": "X25519MLKEM768", "SecP384r1MLKEM1024": "SecP384r1MLKEM1024", "x25519_kyber768": "X25519Kyber768Draft00",
		"TLS_AES_128_GCM_SHA256":                        "AES-128-GCM + SHA-256",
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384":         "ECDH + RSA + AES-256-CBC + HMAC-SHA-384",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":                 "RSA-PKCS1v15 + 3DES-CBC + HMAC-SHA-1",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "ECDH + ECDSA + ChaCha20-Poly1305 + SHA-256",
		"ECDHE-RSA-AES128-GCM-SHA256":                   "ECDH + RSA + AES-128-GCM + SHA-256",
		"ECDHE-ECDSA-CHACHA20-POLY1305":                 "ECDH + ECDSA + ChaCha20-Poly1305",
		"AES256-SHA":                                    "RSA-PKCS1v15 + AES-256 + HMAC-SHA-1",
		"DES-CBC3-SHA":                                  "RSA-PKCS1v15 + 3DES + HMAC-SHA-1",
		// Post-quantum
		"ML-KEM-768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024", "Kyber512": "ML-KEM-512", "ml-dsa-65": "ML-DSA-65",
		"Dilithium3": "ML-DSA-65", "SLH-DSA-SHA2-128s": "SLH-DSA-128", "SPHINCS+-SHAKE-256f-simple": "SLH-DSA-256",
		"Falcon-512": "FN-DSA-512", "X-Wing": "X-Wing",
		// Cloud key specifications
		"RSA_2048": "RSA-2048", "RSASSA_PSS_SHA_256": "RSA-PSS", "ECDSA_SHA_256": "ECDSA",
		"RSA_SIGN_PSS_2048_SHA256": "RSA-PSS-2048", "EC_SIGN_P256_SHA256": "ECDSA P-256",
		"ML_DSA_65": "ML-DSA-65", "RSA_DECRYPT_OAEP_3072_SHA256": "RSA-OAEP-3072",
		// Not algorithms
		"description": "", "hello": "", "design": "", "": "", "aesthetic": "", "secret": "", "seeded": "", "HIGH": "",
	}
	for in, want := range cases {
		if got := names(Parse(in, "")); got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseList(t *testing.T) {
	got := names(ParseList("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:HIGH:!aNULL:!MD5", ""))
	if want := "ECDH + RSA + AES-128-GCM + SHA-256 + AES-256-GCM + SHA-384"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	got = names(ParseList("?*X25519MLKEM768:X25519:P-256", KeyAgreement))
	if want := "X25519MLKEM768 + X25519 + ECDH P-256"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestAssess(t *testing.T) {
	cases := []struct {
		a        Algorithm
		class    Class
		threat   Threat
		severity Severity
		category int
	}{
		{NewRSA(Encryption, 4096), Vulnerable, Harvest, High, 0},
		{NewRSA(Signature, 3072), Vulnerable, Forgery, Medium, 0},
		{NewRSA(Signature, 1024), Vulnerable, Forgery, High, 0},
		{NewRSA(PublicKey, 2048), Vulnerable, KeyUse, Medium, 0},
		{NewEC(KeyAgreement, "x25519"), Vulnerable, Harvest, High, 0},
		{NewEC(Signature, "ed25519"), Vulnerable, Forgery, Medium, 0},
		{NewMLKEM(768), Safe, NoThreat, Info, 3},
		{NewMLDSA(87), Safe, NoThreat, Info, 5},
		{NewHybrid("X25519MLKEM768", 768), Safe, NoThreat, Info, 3},
		{NewCipher("AES", 128, "gcm"), Safe, NoThreat, Info, 1},
		{NewCipher("AES", 256, "gcm"), Safe, NoThreat, Info, 5},
		{NewCipher("AES", 256, "ecb"), Weak, Classical, Medium, 5},
		{NewCipher("3DES", 0, "cbc"), Weak, Classical, Medium, 0},
		{NewHash("MD5"), Weak, Classical, Low, 0},
		{NewHash("SHA-256"), Safe, NoThreat, Info, 2},
		{NewHMAC("SHA-1"), Safe, NoThreat, Info, -1},
		{NewProtocol("TLS 1.0"), Weak, Classical, Medium, -1},
		{NewProtocol("TLS 1.2"), Vulnerable, Harvest, Medium, 0},
		{Unresolved("cipher"), Review, NoThreat, Low, -1},
	}
	for _, c := range cases {
		r := Assess(c.a)
		if r.Class != c.class || r.Threat != c.threat || r.Severity != c.severity || r.Category != c.category {
			t.Errorf("Assess(%s %s) = %+v, want %v %v %v %d", c.a.Name, c.a.Primitive, r, c.class, c.threat, c.severity, c.category)
		}
		if Reason(c.a, r) == "" {
			t.Errorf("no reason for %s", c.a.Name)
		}
	}
}
