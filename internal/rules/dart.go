package rules

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/source"
)

func init() {
	const (
		castle    = `package:(?:pointycastle|encrypt|basic_utils|fast_rsa)/`
		dartCrypt = `package:(?:cryptography(?:_\w+)?)/`
		dartHash  = `package:(?:crypto|hashlib)/`
		hashlib   = `package:hashlib/`
		cipherlib = `package:cipherlib/`
		engines   = `(AES|DESede|Blowfish|Twofish|Camellia|RC2)`
	)
	register([]rule{
		{id: "dart-pointycastle-rsa", needs: castle, match: `\bRSAKeyGeneratorParameters\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.num(1))) }},
		{id: "dart-pointycastle-rsa", needs: castle, match: `\bgenerateRSAKeyPair\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.anyNum())) }},
		{id: "dart-pointycastle-rsa", needs: castle, match: `\b(OAEPEncoding|PKCS1Encoding|RSAEngine)(?:\s*\.\s*\w+)?\s*\(`, emit: func(c *call) {
			a := algo.NewRSA(algo.Encryption, 0)
			switch c.group(1) {
			case "OAEPEncoding":
				a = a.WithPadding("oaep")
			case "PKCS1Encoding":
				a = a.WithPadding("pkcs1v15")
			}
			c.add(Encrypt, a)
		}},
		{id: "dart-pointycastle-sign", needs: castle, match: `\b(RSASigner|PSSSigner|ECDSASigner)\s*\(`, emit: func(c *call) {
			switch c.group(1) {
			case "RSASigner":
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
			case "PSSSigner":
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pss"))
			default:
				c.add(SignVerify, algo.NewEC(algo.Signature, ""))
			}
		}},
		{id: "dart-pointycastle-ec", needs: castle, match: `\bECDomainParameters\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(0))) }},
		{id: "dart-pointycastle-ec", needs: castle, match: `\bECCurve_(secp\w+|brainpoolp\w+|prime\w+)\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewEC(algo.PublicKey, c.group(1))) }},
		{id: "dart-pointycastle-ecdh", needs: castle, match: `\bECDHBasicAgreement\s*\(`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "dart-cryptography", needs: dartCrypt, match: `\b(Ed25519|X25519|RsaPss|RsaSsaPkcs1v15|Ecdsa|Ecdh)(?:\s*\.\s*(\w+))?\s*\(`, emit: func(c *call) {
			curve := c.group(2)
			switch c.group(1) {
			case "Ed25519":
				c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
			case "X25519":
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
			case "RsaPss":
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pss"))
			case "RsaSsaPkcs1v15":
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
			case "Ecdsa":
				c.add(SignVerify, algo.NewEC(algo.Signature, curve))
			default:
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, curve))
			}
		}},
		{id: "dart-jwt", needs: `package:(?:dart_jsonwebtoken|jose(?:_plus)?)/`, match: `\bJWTAlgorithm\s*\.\s*(\w+)`, emit: groupName(Tokens, algo.Signature)},

		// package:pointycastle and package:encrypt.
		{id: "dart-pointycastle-digest", needs: castle, match: `\b(MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD128|RIPEMD160|RIPEMD256|RIPEMD320|SM3|Whirlpool|Blake2b)Digest\s*\(`, emit: dartDigest},
		{id: "dart-pointycastle-digest", needs: castle, match: `\b(Keccak|SHA3)Digest\s*\(`, emit: func(c *call) {
			if bits := c.num(0); bits > 0 {
				c.add(Hashing, algo.Parse(c.group(1)+"-"+strconv.Itoa(bits), algo.Hash)...)
			}
		}},
		{id: "dart-pointycastle-cipher", needs: castle, match: `\b(ECB|CBC|CFB|OFB|GCM|CCM|CTR|SIC|IGE)BlockCipher\s*\(\s*` + engines + `(?:Fast)?Engine\b`, emit: func(c *call) {
			c.add(Encrypt, dartCipher(c.group(2), c.group(1)))
		}},
		{id: "dart-pointycastle-cipher", needs: castle, match: `\b` + engines + `(?:Fast)?Engine\s*\(`, emit: func(c *call) { c.add(Encrypt, dartCipher(c.group(1), "")) }},
		{id: "dart-pointycastle-cipher", needs: castle, match: `\b(ChaCha20|ChaCha7539|Salsa20|RC4)Engine\s*\(`, emit: func(c *call) {
			c.add(Encrypt, algo.NewCipher(strings.Replace(c.group(1), "7539", "20", 1), 0, ""))
		}},
		{id: "dart-pointycastle-cipher", needs: castle, match: `\bChaCha20Poly1305\s*\(`, emit: fixed(Encrypt, algo.NewCipher("ChaCha20", 0, "poly1305"))},
		{id: "dart-pointycastle-name", needs: castle, match: `(?:^|[^\w.])(Digest|BlockCipher|PaddedBlockCipher|StreamCipher)\s*\(`, emit: func(c *call) {
			for _, a := range algo.Parse(c.str(0), algo.Hash) {
				c.add(useFor(a), a)
			}
		}},
		{id: "dart-pointycastle-mac", needs: castle, match: `\bHMac\s*\(\s*(?:(\w+)Digest\b)?`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.group(1)))) }},
		{id: "dart-pointycastle-kdf", needs: castle, match: `\b(PBKDF2|HKDF)KeyDerivator\s*\(`, emit: func(c *call) { c.add(Derive, algo.NewKDF(c.group(1), "")) }},
		{id: "dart-pointycastle-password", needs: castle, match: `\b(Argon2BytesGenerator|Scrypt)\s*\(`, emit: func(c *call) {
			c.add(Password, algo.Parse(strings.TrimSuffix(c.group(1), "BytesGenerator"), algo.KDF)...)
		}},
		{id: "dart-encrypt", needs: `package:encrypt/`, match: `\bAES\s*\(`, emit: func(c *call) {
			mode := "sic" // the package's default
			if _, text := c.key("mode"); text != "" {
				mode = text[strings.LastIndexByte(text, '.')+1:]
			}
			c.add(Encrypt, dartCipher("AES", mode))
		}},

		// package:cryptography.
		{id: "dart-cryptography-cipher", needs: dartCrypt, match: `\bAes(Gcm|Cbc|Ctr)\s*\.\s*with(128|192|256)bits\s*\(`, emit: func(c *call) {
			c.add(Encrypt, algo.NewCipher("AES", source.Literal(c.group(2)).Int, c.group(1)))
		}},
		{id: "dart-cryptography-cipher", needs: dartCrypt, match: `\b(X?)[Cc]hacha20\s*(?:\.\s*(poly1305)Aead\s*)?\(`, emit: func(c *call) {
			c.add(Encrypt, algo.NewCipher(c.group(1)+"ChaCha20", 0, c.group(2)))
		}},
		{id: "dart-cryptography-hash", needs: dartCrypt, match: `\b(Sha1|Sha224|Sha256|Sha384|Sha512|Blake2b|Blake2s)\s*\(`, emit: dartDigest},
		{id: "dart-cryptography-mac", needs: dartCrypt, match: `\bHmac\s*(?:\.\s*(\w+)\s*\(|\(\s*(\w+)?)`, emit: func(c *call) {
			c.add(MACs, algo.NewHMAC(knownHash(c.group(1)+c.group(2))))
		}},
		{id: "dart-cryptography-kdf", needs: dartCrypt, match: `\b(Pbkdf2|Hkdf)(?:\s*\.\s*hmac(\w+))?\s*\(`, emit: func(c *call) {
			c.add(Derive, algo.NewKDF(strings.ToUpper(c.group(1)), knownHash(c.group(2))))
		}},
		{id: "dart-cryptography-password", needs: dartCrypt, match: `\bArgon2id\s*\(`, emit: named(Password, "argon2id", algo.KDF)},

		// package:crypto and package:hashlib. Their hashes are constants, so
		// a use can be a call or the name on its own.
		{id: "dart-hash", needs: dartHash, match: `(?:^|[^\w.$])((?:md[245]|sha1|sha224|sha256|sha384|sha512(?:224|256|t224|t256)?|sha3_(?:224|256|384|512)|keccak(?:256|512)|shake(?:128|256)|ripemd(?:128|160|256|320)|blake2[bs](?:_?\d+)?|blake3|sm3|whirlpool)(?:sum\b|\b))`, emit: dartHashUse},
		{id: "dart-hmac", needs: `package:crypto/`, match: `\bHmac\s*\(`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.arg(0)))) }},
		{id: "dart-hmac", needs: hashlib, match: `\bHMAC\s*\(`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.arg(0)))) }},
		{id: "dart-hashlib-otp", needs: hashlib, match: `\b(?:TOTP|HOTP)\s*\(`, emit: func(c *call) {
			hash := "sha1" // the standard's default, and the package's
			if _, text := c.key("algo"); text != "" {
				hash = knownHash(text)
			}
			c.add(MACs, algo.NewHMAC(hash))
		}},
		{id: "dart-hashlib-mac", needs: hashlib, match: `(?:^|[^\w.$])(?:poly1305\s*\.|poly1305auth\s*\(|Poly1305\s*\()`, emit: named(MACs, "poly1305", algo.MAC)},
		{id: "dart-hashlib-password", needs: hashlib, match: `(?:^|[^\w.$])(argon2id|argon2i|argon2d|Argon2|bcrypt|bcryptDigest|scrypt|Scrypt)\s*(?:\.\s*\w+\s*)?\(`, emit: func(c *call) {
			c.add(Password, algo.Parse(strings.TrimSuffix(c.group(1), "Digest"), algo.KDF)...)
		}},
		{id: "dart-hashlib-password", needs: hashlib, match: `(?:^|[^\w.$])(argon2|bcrypt)Verify\s*\(`, emit: groupName(Password, algo.KDF)},
		{id: "dart-hashlib-kdf", needs: hashlib, match: `(?:^|[^\w.$])(pbkdf2|hkdf|PBKDF2|HKDF)\s*\(`, emit: func(c *call) { c.add(Derive, algo.NewKDF(strings.ToUpper(c.group(1)), "")) }},

		{id: "dart-hashlib-kdf", needs: hashlib, match: `\.\s*(pbkdf2|hkdf)\s*\(`, emit: func(c *call) { c.add(Derive, algo.NewKDF(strings.ToUpper(c.group(1)), "")) }},
		{id: "dart-hashlib-mac", needs: hashlib, match: `\.\s*hmac\s*\.\s*by\w*\s*\(`, emit: fixed(MACs, algo.NewHMAC(""))},

		// package:cipherlib.
		{id: "dart-cipherlib", needs: cipherlib, match: `\bMLKEM\s*\.\s*kem(512|768|1024)\s*\(`, emit: func(c *call) {
			c.add(KeyExchange, algo.NewMLKEM(source.Literal(c.group(1)).Int))
		}},
		{id: "dart-cipherlib-hybrid", needs: cipherlib, match: `\b(XWing|MLKEM1024P384)\s*\(`, emit: func(c *call) {
			if c.group(1) == "XWing" {
				c.add(KeyExchange, algo.Parse("X-Wing", algo.KEM)...)
			} else {
				c.add(KeyExchange, algo.NewHybrid("MLKEM1024P384", 1024))
			}
		}},
		{id: "dart-cipherlib-ecdh", needs: cipherlib, match: `\b(?:X25519|ECDH\s*\.\s*(p\d+))\s*\(`, emit: func(c *call) {
			if c.group(1) == "" {
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
			} else {
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, c.group(1)))
			}
		}},
		{id: "dart-cipherlib-sign", needs: cipherlib, match: `\b(?:Ed25519(?:ph)?|ECDSA\s*\.\s*(p\d+))\s*\(`, emit: func(c *call) {
			if c.group(1) == "" {
				c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
			} else {
				c.add(SignVerify, algo.NewEC(algo.Signature, c.group(1)))
			}
		}},
		{id: "dart-cipherlib-pq-sign", needs: cipherlib, match: `\b(?:Hash)?MLDSA\s*\.\s*dsa(44|65|87)\s*\(`, emit: func(c *call) {
			c.add(SignVerify, algo.NewMLDSA(source.Literal(c.group(1)).Int))
		}},
		{id: "dart-cipherlib-pq-sign", needs: cipherlib, match: `\bSLHDSA\s*\.\s*(?:sha2|shake)_(128|192|256)[sf]\s*\(`, emit: func(c *call) {
			c.add(SignVerify, algo.NewSLHDSA(source.Literal(c.group(1)).Int))
		}},
		{id: "dart-cipherlib-cipher", needs: cipherlib, match: `(?:^|[^\w.$])(AES|Blowfish|Twofish)\s*\(`, emit: dartBlockCipher},
		{id: "dart-cipherlib-cipher", needs: cipherlib, match: `(?:^|[^\w.$])AES\s*\.\s*(xts|siv)\s*\(`, emit: func(c *call) { c.add(Encrypt, dartCipher("AES", c.group(1))) }},
		{id: "dart-cipherlib-cipher", needs: cipherlib, match: `(?:^|[^\w.$])([Xx]?)(?:[Cc]ha[Cc]ha|([Ss])alsa)20([Pp]oly1305)?\s*(?:\.\s*original\s*)?\(`, emit: func(c *call) {
			name := "ChaCha20"
			if c.group(2) != "" {
				name = "Salsa20"
			}
			mode := ""
			if c.group(3) != "" {
				mode = "poly1305"
			}
			c.add(Encrypt, algo.NewCipher(strings.ToUpper(c.group(1))+name, 0, mode))
		}},
	}, source.Dart)
}

// dartCipher names a block cipher by a package's name for its mode.
func dartCipher(family, mode string) algo.Algorithm {
	mode = strings.ToLower(mode)
	switch {
	case mode == "sic":
		mode = "ctr"
	case mode == "gcmsiv":
		mode = "gcm-siv"
	case strings.HasPrefix(mode, "cfb"):
		mode = "cfb"
	case strings.HasPrefix(mode, "ofb"):
		mode = "ofb"
	}
	if family == "DESede" {
		family = "3DES"
	}
	return algo.NewCipher(family, 0, mode)
}

const dartModes = `(ecb|cbc|ctr|cfb\d*|ofb\d*|pcbc|gcm|ccm|gcmSiv|ige|kw|kwp|cmac|eax|ocb|ff1)\s*\(`

var (
	reDartMode   = regexp.MustCompile(`^\s*\.\s*` + dartModes)
	reDartAssign = regexp.MustCompile(`(\w+)\s*=\s*$`)
	reDartSuffix = regexp.MustCompile(`^\s*\.\s*(\w+)`)
	reDartName   = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|:)`)
)

// dartBlockCipher reports "AES(key).gcm()", and the modes that a variable
// holding "AES(key)" is used with.
func dartBlockCipher(c *call) {
	report := func(off int, mode string) {
		if mode == "cmac" {
			c.addAt(off, MACs, "", algo.Parse("CMAC", algo.MAC)...)
			return
		}
		c.addAt(off, Encrypt, "", dartCipher(c.group(1), mode))
	}
	start := c.m[2]
	c.arguments()
	if m := reDartMode.FindSubmatch(c.f.Bare[min(max(c.end, c.m[1]), len(c.f.Bare)):]); m != nil {
		report(start, string(m[1]))
		return
	}
	found := false
	if m := reDartAssign.FindSubmatch(c.f.Bare[max(0, start-120):start]); m != nil {
		uses := mustRE(`\b` + regexp.QuoteMeta(string(m[1])) + `\s*\.\s*` + dartModes)
		for _, u := range uses.FindAllSubmatchIndex(c.f.Bare, -1) {
			report(u[0], string(c.f.Bare[u[2]:u[3]]))
			found = true
		}
	}
	if !found {
		report(start, "")
	}
}

// dartHashUse reports a hash constant or its "sum" function, and the HMAC or
// key derivation made from it. An import and a declaration are no use.
func dartHashUse(c *call) {
	name := strings.TrimSuffix(c.group(1), "sum")
	start, end := c.m[2], c.m[3]
	after := c.f.Bare[end:]
	if reDartName.Match(after) || dartImport(c.f.Bare, start) || dartHashArgument(c.f.Bare, start) {
		return
	}
	if m := reDartSuffix.FindSubmatch(after); m != nil {
		switch string(m[1]) {
		case "hmac":
			c.addAt(start, MACs, "", algo.NewHMAC(name))
			return
		case "pbkdf2", "hkdf":
			c.addAt(start, Derive, "", algo.NewKDF(strings.ToUpper(string(m[1])), name))
			return
		}
	}
	c.addAt(start, Hashing, "", algo.Parse(name, algo.Hash)...)
}

// ownClass reports whether a match starts with the name of a class that the
// file defines itself. Its constructor is no call to a package.
func ownClass(code []byte, start, end int) bool {
	for start < end && !isWord(code[start]) {
		start++
	}
	stop := start
	for stop < end && isWord(code[stop]) {
		stop++
	}
	if start == stop || code[start] < 'A' || code[start] > 'Z' {
		return false
	}
	return mustRE(`\bclass\s+` + regexp.QuoteMeta(strings.ToValidUTF8(string(code[start:stop]), "?")) + `\b`).Match(code)
}

// dartDigest reports a hash class, unless it is the hash of an HMAC.
func dartDigest(c *call) {
	if !dartHashArgument(c.f.Bare, c.m[0]) {
		c.add(Hashing, algo.Parse(c.group(1), algo.Hash)...)
	}
}

// dartImport reports whether an offset is in an import or export directive.
func dartImport(code []byte, at int) bool {
	from := at
	for from > 0 && code[from-1] != ';' && code[from-1] != '}' && at-from < 2000 {
		from--
	}
	return reDartImport.Match(code[from:at])
}

var reDartImport = regexp.MustCompile(`(?m)^\s*(?:import|export)\s`)

// dartHashArgument reports whether a hash is the argument of an HMAC or a
// one-time password, which has a finding of its own.
func dartHashArgument(code []byte, at int) bool {
	return reDartHashArg.Match(code[max(0, at-200):at])
}

var reDartHashArg = regexp.MustCompile(`\b(?:Hmac|HMAC|HMac)\s*\(\s*$|\b(?:TOTP|HOTP)\s*\([^;]*\balgo:\s*$`)
