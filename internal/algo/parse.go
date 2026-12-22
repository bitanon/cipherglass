package algo

import (
	"regexp"
	"strconv"
	"strings"
)

// Parse reads an algorithm name as libraries, standards and configuration
// files write it: "SHA256withRSA", "AES/GCM/NoPadding", "aes-256-cbc",
// "RS256", "ecdsa-sha2-nistp256", "ECDHE-RSA-AES128-GCM-SHA256". One name can
// hold several algorithms. It returns nil for a name it does not know.
//
// hint is the primitive to assume when the name leaves it open: "RSA" can
// sign or encrypt, and "EC" can sign or agree on a key.
func Parse(name string, hint Primitive) []Algorithm {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return nil
	}
	low := strings.ToLower(name)
	low = strings.TrimSuffix(low, "@openssh.com")
	if a, ok := exact(low, hint); ok {
		return a
	}
	if a := parsePostQuantum(low); a != nil {
		return a
	}
	if a := parseSuite(name); a != nil {
		return a
	}
	if a := parseWith(low); a != nil {
		return a
	}
	if a := parseMAC(low); a != nil {
		return a
	}
	if h, ok := hashes[squash(low)]; ok {
		return []Algorithm{h}
	}
	if a := parseRSA(low, hint); a != nil {
		return a
	}
	if a := parseCipher(low); a != nil {
		return a
	}
	if c := Curve(low); c != "" {
		p := hint
		if p != Signature && p != KeyAgreement && p != Encryption {
			p = PublicKey
		}
		return []Algorithm{NewEC(p, c)}
	}
	return nil
}

func one(a Algorithm) ([]Algorithm, bool)     { return []Algorithm{a}, true }
func many(a ...Algorithm) ([]Algorithm, bool) { return a, true }

// exact holds the short names whose meaning is fixed by a standard.
func exact(s string, hint Primitive) ([]Algorithm, bool) {
	pub := hint
	if pub != Signature && pub != KeyAgreement && pub != Encryption {
		pub = PublicKey
	}
	switch s {
	// JOSE, RFC 7518 and RFC 8037.
	case "rs1", "rs256", "rs384", "rs512":
		return one(NewRSA(Signature, 0).WithPadding("pkcs1v15").WithDigest(joseHash(s)))
	case "ps256", "ps384", "ps512":
		return one(NewRSA(Signature, 0).WithPadding("pss").WithDigest(joseHash(s)))
	case "es256":
		return one(NewEC(Signature, "p256").WithDigest("SHA-256"))
	case "es384":
		return one(NewEC(Signature, "p384").WithDigest("SHA-384"))
	case "es512":
		return one(NewEC(Signature, "p521").WithDigest("SHA-512"))
	case "es256k":
		return one(NewEC(Signature, "secp256k1").WithDigest("SHA-256"))
	case "hs256", "hs384", "hs512":
		return one(NewHMAC(joseHash(s)))
	case "rsa1_5":
		return one(NewRSA(Encryption, 0).WithPadding("pkcs1v15"))
	case "rsa-oaep", "rsa-oaep-256", "rsa-oaep-384", "rsa-oaep-512", "rsa_oaep", "rsa_oaep_256":
		return one(NewRSA(Encryption, 0).WithPadding("oaep"))
	case "ecdh-es":
		return one(NewEC(KeyAgreement, ""))
	case "ecdh-es+a128kw":
		return many(NewEC(KeyAgreement, ""), NewCipher("AES", 128, "kw"))
	case "ecdh-es+a192kw":
		return many(NewEC(KeyAgreement, ""), NewCipher("AES", 192, "kw"))
	case "ecdh-es+a256kw":
		return many(NewEC(KeyAgreement, ""), NewCipher("AES", 256, "kw"))
	case "a128gcm", "a128gcmkw":
		return one(NewCipher("AES", 128, "gcm"))
	case "a192gcm", "a192gcmkw":
		return one(NewCipher("AES", 192, "gcm"))
	case "a256gcm", "a256gcmkw":
		return one(NewCipher("AES", 256, "gcm"))
	case "a128kw":
		return one(NewCipher("AES", 128, "kw"))
	case "a192kw":
		return one(NewCipher("AES", 192, "kw"))
	case "a256kw":
		return one(NewCipher("AES", 256, "kw"))
	case "a128cbc-hs256":
		return many(NewCipher("AES", 128, "cbc"), NewHMAC("sha256"))
	case "a192cbc-hs384":
		return many(NewCipher("AES", 192, "cbc"), NewHMAC("sha384"))
	case "a256cbc-hs512":
		return many(NewCipher("AES", 256, "cbc"), NewHMAC("sha512"))

	// Bare public-key names.
	case "eddsa":
		return one(NewEdDSA())
	case "ed25519", "ed448", "ssh-ed25519", "sk-ssh-ed25519", "ssh-ed448":
		c := "ed25519"
		if strings.Contains(s, "448") {
			c = "ed448"
		}
		return one(NewEC(Signature, c))
	case "x25519", "x448", "xdh", "curve25519", "curve448":
		if s == "xdh" {
			return one(Algorithm{Name: "XDH", Family: "ECDH", Primitive: KeyAgreement})
		}
		return one(NewEC(KeyAgreement, s))
	case "ec", "ecc":
		return one(NewEC(pub, ""))
	case "ecdsa":
		return one(NewEC(Signature, ""))
	case "ecdh", "ecdhe", "ecdhc", "ecmqv", "eckeyagreement":
		return one(NewEC(KeyAgreement, ""))
	case "ecies":
		return one(NewEC(Encryption, ""))
	case "dsa", "ssh-dss", "dss", "nonewithdsa":
		return one(NewDSA(0))
	case "dh", "dhe", "edh", "diffiehellman", "diffie-hellman":
		return one(NewDH(0))
	case "elgamal":
		return one(Algorithm{Name: "ElGamal", Family: "ElGamal", Primitive: Encryption})
	case "sm2":
		return one(NewEC(pub, "sm2"))

	// SSH.
	case "ssh-rsa":
		return one(NewRSA(Signature, 0).WithPadding("pkcs1v15").WithDigest("SHA-1"))
	case "rsa-sha2-256":
		return one(NewRSA(Signature, 0).WithPadding("pkcs1v15").WithDigest("SHA-256"))
	case "rsa-sha2-512":
		return one(NewRSA(Signature, 0).WithPadding("pkcs1v15").WithDigest("SHA-512"))
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		return one(NewEC(KeyAgreement, "x25519"))
	case "curve448-sha512":
		return one(NewEC(KeyAgreement, "x448"))
	case "diffie-hellman-group1-sha1":
		return one(NewDH(1024))
	case "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256":
		return one(NewDH(2048))
	case "diffie-hellman-group15-sha512":
		return one(NewDH(3072))
	case "diffie-hellman-group16-sha512":
		return one(NewDH(4096))
	case "diffie-hellman-group17-sha512":
		return one(NewDH(6144))
	case "diffie-hellman-group18-sha512":
		return one(NewDH(8192))
	case "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256":
		return one(NewDH(0))
	case "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192":
		n, _ := strconv.Atoi(s[5:])
		return one(NewDH(n))

	// Key derivation.
	case "bcrypt", "2a", "2b", "2y":
		return one(NewKDF("bcrypt", ""))
	case "scrypt":
		return one(NewKDF("scrypt", ""))
	case "argon2", "argon2i", "argon2d", "argon2id":
		return one(Algorithm{Name: strings.Replace(s, "a", "A", 1), Family: "Argon2", Primitive: KDF})
	case "pbkdf2":
		return one(NewKDF("PBKDF2", ""))
	case "hkdf":
		return one(NewKDF("HKDF", ""))

	// Ciphers whose name says nothing about their shape.
	case "fernet":
		return many(NewCipher("AES", 128, "cbc"), NewHMAC("sha256"))
	case "poly1305":
		return one(Algorithm{Name: "Poly1305", Family: "Poly1305", Primitive: MAC})
	}
	if m := reECDSASSH.FindStringSubmatch(s); m != nil {
		return one(NewEC(Signature, m[1]))
	}
	if m := reECDHSSH.FindStringSubmatch(s); m != nil {
		return one(NewEC(KeyAgreement, m[1]))
	}
	return nil, false
}

var (
	reECDSASSH = regexp.MustCompile(`^(?:sk-)?ecdsa-sha2-(nistp\d+)$`)
	reECDHSSH  = regexp.MustCompile(`^ecdh-sha2-(nistp\d+)$`)
	reNumber   = regexp.MustCompile(`\d+`)
)

func joseHash(s string) string {
	switch s[2:] {
	case "1":
		return "SHA-1"
	case "256":
		return "SHA-256"
	case "384":
		return "SHA-384"
	}
	return "SHA-512"
}

var (
	reMLKEM  = regexp.MustCompile(`^(?:ml-?_?kem|kyber|crystals-?kyber)[-_]?(512|768|1024)?(?:[-_]?(?:90s|r3|ipd|draft\d*))?$`)
	reMLDSA  = regexp.MustCompile(`^(?:hash-?)?(?:ml-?_?dsa)[-_]?(44|65|87)?(?:[-_]?with[-_]?sha-?512)?$`)
	reDilith = regexp.MustCompile(`^(?:crystals-?)?dilithium[-_]?([235])?(?:[-_]?aes)?$`)
	reSLHDSA = regexp.MustCompile(`^(?:hash-?)?(?:slh[-_]?dsa|sphincs\+?(?:plus)?)(?:[-_]?(?:pure))?(?:[-_]?(?:sha2|shake|sha256|shake256|haraka))?[-_]?(128|192|256)?[-_]?[sf]?(?:[-_]?(?:simple|robust))?(?:[-_]?with.*)?$`)
	reFalcon = regexp.MustCompile(`^(?:falcon|fn-?_?dsa)[-_]?(?:padded[-_]?)?(512|1024)?$`)
	reFrodo  = regexp.MustCompile(`^e?frodo(?:kem)?[-_]?(\d+)?`)
	reHQC    = regexp.MustCompile(`^hqc[-_]?(?:kem)?[-_]?(\d+)?$`)
	reBike   = regexp.MustCompile(`^bike[-_]?l?\d*$`)
	reMcE    = regexp.MustCompile(`^(?:classic[-_]?)?mceliece`)
	reLMS    = regexp.MustCompile(`^(?:lms|hss)(?:[-_/].*)?$`)
	reXMSS   = regexp.MustCompile(`^xmss(?:mt)?(?:[-_^].*)?$`)
	reNTRU   = regexp.MustCompile(`^s?ntru`)
	// A hybrid name holds a curve next to a post-quantum scheme.
	reHybridPQ    = regexp.MustCompile(`(?:ml-?_?kem|kyber)[-_]?(512|768|1024)|(sntrup761|ntru|frodo|hqc)`)
	reHybridCurve = regexp.MustCompile(`x25519|x448|sec?p-?\d+r1|p-?(?:256|384|521)|curvesm2`)
)

func parsePostQuantum(s string) []Algorithm {
	if s == "xwing" || s == "x-wing" {
		return []Algorithm{NewHybrid("X-Wing", 768)}
	}
	if m := reHybridPQ.FindStringSubmatch(s); m != nil && reHybridCurve.MatchString(s) {
		set, _ := strconv.Atoi(m[1])
		return []Algorithm{NewHybrid(hybridName(s), set)}
	}
	atoi := func(v string) int { n, _ := strconv.Atoi(v); return n }
	if m := reMLKEM.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewMLKEM(atoi(m[1]))}
	}
	if m := reMLDSA.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewMLDSA(atoi(m[1]))}
	}
	if m := reDilith.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewMLDSA(map[string]int{"2": 44, "3": 65, "5": 87}[m[1]])}
	}
	if m := reSLHDSA.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewSLHDSA(atoi(m[1]))}
	}
	if m := reFalcon.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewPQ(join("FN-DSA", m[1]), "Falcon", Signature)}
	}
	if m := reHQC.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewPQ(join("HQC", m[1]), "HQC", KEM)}
	}
	if m := reFrodo.FindStringSubmatch(s); m != nil {
		return []Algorithm{NewPQ(join("FrodoKEM", m[1]), "FrodoKEM", KEM)}
	}
	switch {
	case reBike.MatchString(s):
		return []Algorithm{NewPQ("BIKE", "BIKE", KEM)}
	case reMcE.MatchString(s):
		return []Algorithm{NewPQ("Classic McEliece", "Classic-McEliece", KEM)}
	case reLMS.MatchString(s):
		return []Algorithm{NewPQ("LMS", "LMS", Signature)}
	case reXMSS.MatchString(s):
		return []Algorithm{NewPQ("XMSS", "XMSS", Signature)}
	case reNTRU.MatchString(s):
		return []Algorithm{NewPQ("NTRU", "NTRU", KEM)}
	}
	return nil
}

func hybridName(s string) string {
	switch squash(s) {
	case "x25519mlkem768":
		return "X25519MLKEM768"
	case "secp256r1mlkem768":
		return "SecP256r1MLKEM768"
	case "secp384r1mlkem1024":
		return "SecP384r1MLKEM1024"
	case "x25519kyber768draft00", "x25519kyber768":
		return "X25519Kyber768Draft00"
	}
	return s
}

var (
	reWith = regexp.MustCompile(`^(none|raw|[a-z0-9\-/]+?)[-_]?with[-_]?(rsa|rsaencryption|ecdsa|dsa|plain-ecdsa|cvc-ecdsa|sm2|rsa/pss|rsassa-pss)(?:[-_]?(?:and|encryption|/).*)?$`)
	// rsa-sha256, RSA-SHA256, ecdsa-with-SHA256, sha256WithRSAEncryption.
	reAlgHash = regexp.MustCompile(`^(rsa|ecdsa|dsa|rsa-pss|rsassa-pss|rsa-pkcs1|rsassa-pkcs1-v1_5|rsa_sign_pss|rsa_sign_pkcs1|ec_sign|rsa_decrypt_oaep|rsa_pss_rsae|rsa_pss_pss|rsa_pkcs1|rsassa_pkcs1_v1_5|rsassa_pss|ecdsa_secp256r1|ecdsa_secp384r1|ecdsa_secp521r1|ecdsa_p256|ecdsa_p384|ecdsa_p521|ec_sign_p256|ec_sign_p384|ec_sign_secp256k1)(?:[-_]with)?(?:[-_](\d{4}))?[-_](sha3-\d+|sha2?[-_]?\d+|md5|ripemd160)$`)
)

func parseWith(s string) []Algorithm {
	if m := reWith.FindStringSubmatch(s); m != nil {
		digest := ""
		if h, ok := hashes[squash(m[1])]; ok {
			digest = h.Name
		} else if m[1] != "none" && m[1] != "raw" {
			return nil
		}
		switch {
		case strings.Contains(m[2], "ecdsa"):
			return []Algorithm{NewEC(Signature, "").WithDigest(digest)}
		case m[2] == "sm2":
			return []Algorithm{NewEC(Signature, "sm2").WithDigest(digest)}
		case m[2] == "dsa":
			return []Algorithm{NewDSA(0).WithDigest(digest)}
		case strings.Contains(s, "pss") || strings.Contains(s, "mgf1"):
			return []Algorithm{NewRSA(Signature, 0).WithPadding("pss").WithDigest(digest)}
		}
		return []Algorithm{NewRSA(Signature, 0).WithPadding("pkcs1v15").WithDigest(digest)}
	}
	m := reAlgHash.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	digest := NewHash(m[3]).Name
	bits, _ := strconv.Atoi(m[2])
	switch {
	case strings.HasPrefix(m[1], "ec"):
		curve := ""
		if i := strings.LastIndexByte(m[1], '_'); i > 0 {
			curve = m[1][i+1:]
		}
		return []Algorithm{NewEC(Signature, curve).WithDigest(digest)}
	case m[1] == "dsa":
		return []Algorithm{NewDSA(bits).WithDigest(digest)}
	case strings.Contains(m[1], "decrypt"):
		return []Algorithm{NewRSA(Encryption, bits).WithPadding("oaep").WithDigest(digest)}
	case strings.Contains(m[1], "pss"):
		return []Algorithm{NewRSA(Signature, bits).WithPadding("pss").WithDigest(digest)}
	}
	return []Algorithm{NewRSA(Signature, bits).WithPadding("pkcs1v15").WithDigest(digest)}
}

var (
	reHMAC   = regexp.MustCompile(`^(?:hmac|hmacpbe)[-_/]?(.*?)(?:-96|-etm)*$`)
	rePBKDF2 = regexp.MustCompile(`^pbkdf2(?:with)?[-_]?(?:hmac)?[-_]?(.*?)(?:and.*|/.*)?$`)
	rePBE    = regexp.MustCompile(`^pbe(?:with|-)`)
)

func parseMAC(s string) []Algorithm {
	switch s {
	case "cmac", "aescmac", "aes-cmac", "kmac128", "kmac256", "gmac", "umac-64", "umac-128", "umac-64-etm", "umac-128-etm", "siphash":
		return []Algorithm{{Name: strings.ToUpper(s), Family: strings.ToUpper(s), Primitive: MAC}}
	}
	if m := reHMAC.FindStringSubmatch(s); m != nil {
		if m[1] == "" {
			return []Algorithm{NewHMAC("")}
		}
		if h, ok := hashes[squash(m[1])]; ok {
			return []Algorithm{NewHMAC(h.Name)}
		}
		return nil
	}
	if m := rePBKDF2.FindStringSubmatch(s); m != nil {
		if h, ok := hashes[squash(m[1])]; ok {
			return []Algorithm{NewKDF("PBKDF2", h.Name)}
		}
		return []Algorithm{NewKDF("PBKDF2", "")}
	}
	if rePBE.MatchString(s) {
		out := []Algorithm{NewKDF("PBE", "")}
		switch {
		case strings.Contains(s, "tripledes"), strings.Contains(s, "desede"), strings.Contains(s, "3-key"):
			out = append(out, NewCipher("3DES", 0, ""))
		case strings.Contains(s, "aes"):
			bits := 0
			for _, n := range reNumber.FindAllString(s[strings.Index(s, "aes"):], 1) {
				bits, _ = strconv.Atoi(n)
			}
			for _, b := range []int{128, 256} {
				if strings.Contains(s, strconv.Itoa(b)+"bitaes") {
					bits = b
				}
			}
			out = append(out, NewCipher("AES", bits, ""))
		case strings.Contains(s, "des"):
			out = append(out, NewCipher("DES", 0, ""))
		case strings.Contains(s, "rc4"):
			out = append(out, NewCipher("RC4", 0, ""))
		case strings.Contains(s, "rc2"):
			out = append(out, NewCipher("RC2", 0, ""))
		}
		return out
	}
	return nil
}

// "rsa", "RSA_2048", "rsa:4096", "rsa4096", "RSA/ECB/OAEPWithSHA-256...",
// "RSASSA-PSS", "RSAES-OAEP", "RSASSA-PKCS1-v1_5".
var reRSA = regexp.MustCompile(`^(?:rsa|rsaencryption|rsa[-_ ]?(?:hsm|key))(?:[-_:]?(\d{3,5}))?$`)

func parseRSA(s string, hint Primitive) []Algorithm {
	p := hint
	if p != Signature && p != Encryption && p != KEM {
		p = PublicKey
	}
	if m := reRSA.FindStringSubmatch(s); m != nil {
		bits, _ := strconv.Atoi(m[1])
		return []Algorithm{NewRSA(p, bits)}
	}
	switch {
	case !strings.HasPrefix(s, "rsa"):
		return nil
	case strings.HasPrefix(s, "rsa/"):
		pad := "pkcs1v15"
		if strings.Contains(s, "oaep") {
			pad = "oaep"
		}
		if strings.Contains(s, "nopadding") {
			return []Algorithm{NewRSA(Encryption, 0)}
		}
		return []Algorithm{NewRSA(Encryption, 0).WithPadding(pad)}
	case strings.HasPrefix(s, "rsaes") || strings.Contains(s, "oaep"):
		pad := "oaep"
		if strings.Contains(s, "pkcs1") {
			pad = "pkcs1v15"
		}
		return []Algorithm{NewRSA(Encryption, 0).WithPadding(pad)}
	case strings.Contains(s, "pss"):
		return []Algorithm{NewRSA(Signature, 0).WithPadding("pss")}
	case strings.HasPrefix(s, "rsassa"):
		return []Algorithm{NewRSA(Signature, 0).WithPadding("pkcs1v15")}
	}
	return nil
}

var cipherNames = []struct{ prefix, family string }{
	{"aes", "AES"}, {"id-aes", "AES"}, {"rijndael", "AES"},
	{"desede", "3DES"}, {"des-cbc3", "3DES"}, {"des-ede3", "3DES"}, {"des-ede", "3DES"}, {"des3", "3DES"}, {"3des", "3DES"}, {"tripledes", "3DES"}, {"des_ede3", "3DES"},
	{"des", "DES"}, {"rc4", "RC4"}, {"arcfour", "RC4"}, {"arc4", "RC4"}, {"rc2", "RC2"},
	{"blowfish", "Blowfish"}, {"bf", "Blowfish"}, {"idea", "IDEA"}, {"cast5", "CAST5"}, {"cast128", "CAST5"}, {"seed", "SEED"},
	{"xchacha20", "XChaCha20"}, {"chacha20", "ChaCha20"}, {"chacha", "ChaCha20"}, {"xsalsa20", "XSalsa20"}, {"salsa20", "Salsa20"},
	{"camellia", "CAMELLIA"}, {"aria", "ARIA"}, {"sm4", "SM4"}, {"twofish", "Twofish"}, {"serpent", "Serpent"},
}

var (
	reMode    = regexp.MustCompile(`(?:^|[-_/0-9])(gcm-?siv|gcm|ccm8?|ocb3?|eax|siv|cbc|ecb|ctr|cfb(?:1|8|64|128)?|ofb(?:64)?|xts|kwp?|wrap(?:pad)?|poly1305)(?:$|[-_/])`)
	reKeyBits = regexp.MustCompile(`(?:^|[^0-9])(128|192|256)(?:[^0-9]|$)`)
)

func parseCipher(s string) []Algorithm {
	for _, c := range cipherNames {
		if !strings.HasPrefix(s, c.prefix) {
			continue
		}
		rest := s[len(c.prefix):]
		if rest != "" && rest[0] >= 'a' && rest[0] <= 'z' {
			// "description" is not DES, but "aeswrap" and "aescbc" are AES.
			if reMode.FindString("-"+rest) == "" {
				continue
			}
			rest = "-" + rest
		}
		bits, mode := 0, ""
		if m := reKeyBits.FindStringSubmatch(rest); m != nil {
			bits, _ = strconv.Atoi(m[1])
		}
		if m := reMode.FindStringSubmatch(rest); m != nil {
			mode = strings.TrimRight(m[1], "0123456789")
			switch {
			case strings.HasPrefix(m[1], "gcm") && strings.HasSuffix(m[1], "siv"):
				mode = "gcm-siv"
			case strings.HasPrefix(m[1], "wrap"):
				mode = "kw"
			case m[1] == "poly1305":
				mode = "poly1305"
			}
		}
		return []Algorithm{NewCipher(c.family, bits, mode)}
	}
	return nil
}
