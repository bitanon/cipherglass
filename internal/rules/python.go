package rules

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/source"
)

func init() {
	const (
		hazmat = `\bcryptography\b`
		pycryp = `\bCrypto(?:dome)?\b`
		ssl    = `\bssl\b`
	)
	register([]rule{
		// cryptography
		{id: "py-cryptography-rsa", needs: hazmat, match: `\brsa\s*\.\s*generate_private_key\s*\(`, emit: func(c *call) {
			v, _ := c.key("key_size")
			bits := v.Int
			if bits == 0 {
				bits = c.num(1)
			}
			c.add(KeyGen, algo.NewRSA(algo.PublicKey, bits))
		}},
		{id: "py-cryptography-ec", needs: hazmat, match: `\bec\s*\.\s*(?:generate_private_key|derive_private_key)\s*\(`, emit: func(c *call) {
			c.add(KeyGen, algo.NewEC(algo.PublicKey, lastCurve(c.f.Text(c.whole()))))
		}},
		{id: "py-cryptography-ecdsa", needs: hazmat, match: `(?:\bec\s*\.\s*|[^\w.])ECDSA\s*\(`, emit: fixed(SignVerify, algo.NewEC(algo.Signature, ""))},
		{id: "py-cryptography-numbers", needs: hazmat, match: `\b(RSA|DSA|DH|EllipticCurve)(?:Private|Public)Numbers\s*\(`, emit: func(c *call) {
			switch c.group(1) {
			case "RSA":
				c.add(KeyImport, algo.NewRSA(algo.PublicKey, 0))
			case "DSA":
				c.add(KeyImport, algo.NewDSA(0))
			case "DH":
				c.add(KeyImport, algo.NewDH(0))
			default:
				c.add(KeyImport, algo.NewEC(algo.PublicKey, lastCurve(c.f.Text(c.whole()))))
			}
		}},
		{id: "py-cryptography-numbers", needs: hazmat, match: `\bEllipticCurvePublicKey\s*\.\s*from_encoded_point\s*\(`, emit: func(c *call) {
			c.add(KeyImport, algo.NewEC(algo.PublicKey, lastCurve(c.f.Text(c.whole()))))
		}},
		{id: "py-cryptography-ecdh", needs: hazmat, match: `(?:\bec\s*\.\s*|[^\w.])ECDH\s*\(`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "py-cryptography-dsa", needs: hazmat, match: `\bdsa\s*\.\s*generate_(?:private_key|parameters)\s*\(`, emit: func(c *call) {
			c.add(KeyGen, algo.NewDSA(c.anyNum()))
		}},
		{id: "py-cryptography-dh", needs: hazmat, match: `\bdh\s*\.\s*generate_parameters\s*\(`, emit: func(c *call) {
			v, _ := c.key("key_size")
			bits := v.Int
			if bits == 0 {
				bits = c.num(1)
			}
			c.add(KeyExchange, algo.NewDH(bits))
		}},
		{id: "py-cryptography-edwards", needs: hazmat, match: `\b(X25519|X448|Ed25519|Ed448)(?:Private|Public)Key\s*\.\s*\w+\s*\(`, emit: func(c *call) {
			for _, a := range algo.Parse(c.group(1), "") {
				use := KeyGen
				if !strings.Contains(string(c.f.Code[c.m[0]:c.m[1]]), "generate") {
					use = KeyImport
				}
				c.add(use, a)
			}
		}},
		{id: "py-cryptography-mlkem", needs: hazmat, match: `\b(MLKEM(?:768|1024|512)|MLDSA(?:44|65|87))(?:Private|Public)Key\s*\.\s*\w+\s*\(`, emit: groupName(KeyGen, "")},
		{id: "py-cryptography-padding", needs: hazmat, match: `\b\w*padding\s*\.\s*(OAEP|PKCS1v15|PSS)\s*\(`, emit: func(c *call) { pyPadding(c, c.group(1)) }},
		{id: "py-cryptography-cipher", needs: hazmat, match: `\bCipher\s*\(\s*(?:algorithm\s*=\s*)?(?:algorithms\s*\.\s*)?(AES(?:128|256)?|TripleDES|Blowfish|CAST5|IDEA|SEED|Camellia|SM4|ARC4|ChaCha20)\b`, emit: func(c *call) { pyCipher(c, c.group(1)) }},
		{id: "py-cryptography-aead", needs: hazmat, match: `\b(AESGCM|AESCCM|AESSIV|AESGCMSIV|AESOCB3|ChaCha20Poly1305)\s*(?:\.\s*generate_key\s*)?\(`, emit: func(c *call) {
			name := c.group(1)
			if name == "ChaCha20Poly1305" {
				c.add(Encrypt, algo.NewCipher("ChaCha20", 256, "poly1305"))
				return
			}
			mode := map[string]string{"AESGCM": "gcm", "AESCCM": "ccm", "AESSIV": "siv", "AESGCMSIV": "gcm-siv", "AESOCB3": "ocb"}[name]
			c.add(Encrypt, algo.NewCipher("AES", c.anyNum(), mode))
		}},
		{id: "py-cryptography-fernet", needs: hazmat, match: `\b(?:Multi)?Fernet\s*\(`, emit: fixed(Encrypt, algo.Parse("fernet", "")...)},
		{id: "py-cryptography-hash", needs: hazmat, match: `\bhashes\s*\.\s*(SHA\d\w*|MD5|BLAKE2[bs]|SM3)\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "py-cryptography-kdf", needs: hazmat, match: `\b(PBKDF2HMAC|HKDF|HKDFExpand|Scrypt|Argon2id|ConcatKDFHash|X963KDF|KBKDFHMAC)\s*\(`, emit: func(c *call) {
			c.add(Derive, pyKDF(c.group(1)))
		}},

		// PyCryptodome
		{id: "py-pycryptodome-rsa", needs: pycryp, match: `\bRSA\s*\.\s*generate\s*\(`, emit: rsaBits(KeyGen)},
		{id: "py-pycryptodome-rsa", needs: pycryp, match: `\bRSA\s*\.\s*(?:import_?[kK]ey|construct)\s*\(`, emit: fixed(KeyImport, algo.NewRSA(algo.PublicKey, 0))},
		{id: "py-pycryptodome-ecc", needs: pycryp, match: `\bECC\s*\.\s*generate\s*\(`, emit: func(c *call) {
			v, _ := c.key("curve")
			c.add(KeyGen, algo.NewEC(algo.PublicKey, v.Str))
		}},
		{id: "py-pycryptodome-dsa", needs: pycryp, match: `\bDSA\s*\.\s*generate\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewDSA(c.anyNum())) }},
		{id: "py-pycryptodome-pq", needs: pycryp, match: `\b(?:MLKEM|MLDSA|SLHDSA|Hybrid)\s*\.\s*generate\s*\(`, emit: func(c *call) {
			t := c.f.Text(c.whole())
			t = strings.TrimRight(t[strings.LastIndexByte(t, '.')+1:], ") ")
			for _, a := range algo.Parse(t, "") {
				c.add(useFor(a), a)
			}
		}},
		{id: "py-pycryptodome-dss", needs: pycryp, match: `\bDSS\s*\.\s*new\s*\(`, emit: fixed(SignVerify, algo.NewEC(algo.Signature, ""))},
		{id: "py-pycryptodome-eddsa", needs: pycryp, match: `\beddsa\s*\.\s*new\s*\(`, emit: fixed(SignVerify, algo.NewEdDSA())},
		{id: "py-pycryptodome-ecdh", needs: pycryp, match: `\bkey_agreement\s*\(`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "py-pycryptodome-rsa-cipher", needs: pycryp, match: `\bPKCS1_(OAEP|v1_5)\s*\.\s*new\s*\(`, emit: func(c *call) {
			if c.group(1) == "OAEP" {
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("oaep"))
			} else if regexpSignatureImport.Match(c.f.Code) {
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
			} else {
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))
			}
		}},
		{id: "py-pycryptodome-rsa-sign", needs: pycryp, match: `\b(pkcs1_15|pss|PKCS1_PSS)\s*\.\s*new\s*\(`, emit: func(c *call) {
			pad := "pss"
			if c.group(1) == "pkcs1_15" {
				pad = "pkcs1v15"
			}
			c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding(pad))
		}},
		{id: "py-pycryptodome-cipher", needs: pycryp, match: `\b(AES|DES3?|ARC4|ARC2|Blowfish|CAST|Salsa20|ChaCha20(?:_Poly1305)?)\s*\.\s*new\s*\(`, emit: func(c *call) { domeCipher(c, c.group(1)) }},
		{id: "py-pycryptodome-hash", needs: `\bCrypto(?:dome)?\s*\.\s*Hash\b`, match: `\b(SHA(?:1|224|256|384|512|3_\d+)?|MD[245]|RIPEMD(?:160)?|BLAKE2[bs]|SHAKE(?:128|256)|keccak)\s*\.\s*new\s*\(`, emit: func(c *call) {
			c.add(Hashing, algo.Parse(c.group(1), algo.Hash)...)
		}},

		// Standard library
		{id: "py-hashlib", needs: `\bhashlib\b`, match: `\bhashlib\s*\.\s*(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|shake_\d+|blake2[bs])\b`, emit: checksum(groupName(Hashing, algo.Hash))},
		{id: "py-hashlib", needs: `\bfrom\s+hashlib\s+import\b`, match: `(?:^|[^\w.])(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs])\s*\(`, emit: checksum(groupName(Hashing, algo.Hash))},
		{id: "py-hashlib", needs: `\bhashlib\b`, match: `\bhashlib\s*\.\s*new\s*\(`, emit: checksum(argName(Hashing, 0, algo.Hash))},
		{id: "py-hashlib", needs: `\bhashlib\b`, match: `\bgetattr\s*\(\s*hashlib\s*,`, emit: func(c *call) {
			from := bytes.IndexByte(c.f.Bare[c.m[0]:], '(')
			if args, _ := c.f.Args(c.m[0] + from); len(args) > 1 {
				c.name(Hashing, c.f.Text(args[1]), algo.Hash)
			}
		}},
		{id: "py-hashlib-kdf", needs: `\bhashlib\b`, match: `\bhashlib\s*\.\s*(pbkdf2_hmac|scrypt)\s*\(`, emit: func(c *call) {
			if c.group(1) == "scrypt" {
				c.add(Derive, algo.NewKDF("scrypt", ""))
			} else {
				c.add(Derive, algo.NewKDF("PBKDF2", c.str(0)))
			}
		}},
		{id: "py-hmac", needs: `\bimport\s+[\w, ]*\bhmac\b`, match: `\bhmac\s*\.\s*(?:new|digest)\s*\(`, emit: pyHMAC},
		{id: "py-ssl-version", needs: ssl, match: `\b(?:ssl\s*\.\s*)?PROTOCOL_(SSLv2|SSLv3|TLSv1(?:_[12])?)\b`, emit: func(c *call) { c.add(TLSConfig, tlsVersion(c.group(1))...) }},
		{id: "py-ssl-version", needs: ssl, match: `\bmaximum_version\s*=\s*(?:ssl\s*\.\s*)?TLSVersion\s*\.\s*(\w+)`, emit: maxTLS},
		{id: "py-ssl-version", needs: ssl, match: `\bminimum_version\s*=\s*(?:ssl\s*\.\s*)?TLSVersion\s*\.\s*(SSLv3|TLSv1|TLSv1_1)\b`, emit: func(c *call) { c.add(TLSConfig, tlsVersion(c.group(1))...) }},
		{id: "py-ssl-curve", needs: ssl, match: `\.\s*(?:set_ecdh_curve|set_groups)\s*\(`, emit: func(c *call) {
			c.groups(TLSConfig, algo.ParseList(c.str(0), algo.KeyAgreement))
		}},
		{id: "py-ssl-ciphers", needs: ssl, match: `\.\s*set_ciphers\s*\(`, emit: func(c *call) { c.add(TLSConfig, algo.ParseList(c.str(0), "")...) }},

		// Other packages
		{id: "py-jwt", needs: `\b(?:jwt|jose|authlib|joserfc)\b`, match: `\balgorithms?\s*(?::[^=\n]+)?=\s*`, emit: jwtValue},
		{id: "py-jwt", needs: `\b(?:jwt|jose|authlib|joserfc)\b`, match: `["']alg["']\s*:\s*`, inStrings: true, emit: jwtValue},
		{id: "py-rsa", needs: `(?m)^\s*(?:import|from)\s+rsa\b`, match: `\brsa\s*\.\s*newkeys\s*\(`, emit: rsaBits(KeyGen)},
		{id: "py-rsa", needs: `(?m)^\s*(?:import|from)\s+rsa\b`, match: `\brsa\s*\.\s*(encrypt|decrypt|sign|verify)\s*\(`, emit: func(c *call) {
			if strings.HasSuffix(c.group(1), "crypt") {
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))
			} else {
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
			}
		}},
		{id: "py-ecdsa", needs: `(?m)^\s*(?:import|from)\s+ecdsa\b`, match: `\bSigningKey\s*\.\s*(?:generate|from_\w+)\s*\(`, emit: func(c *call) {
			_, curve := c.key("curve")
			if curve == "" {
				curve = c.arg(0)
			}
			curve = curve[strings.LastIndexByte(curve, '.')+1:]
			c.add(KeyGen, algo.NewEC(algo.Signature, curve))
		}},
		{id: "py-nacl", needs: `\bnacl\b`, match: `\b(SigningKey|VerifyKey|PrivateKey|SealedBox|SecretBox|Box)\s*(?:\.\s*generate\s*)?\(`, emit: func(c *call) {
			if full := c.names[c.group(1)]; full != "" && !strings.HasPrefix(full, "nacl.") {
				return // the class of another package
			}
			switch c.group(1) {
			case "SigningKey", "VerifyKey":
				c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
			case "SecretBox":
				c.add(Encrypt, algo.NewCipher("XSalsa20", 0, "poly1305"))
			default:
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
			}
		}},
		{id: "py-paramiko", needs: `\bparamiko\b`, match: `\b(RSA|DSS|ECDSA|Ed25519)Key\s*(?:\.\s*(?:generate|from_private_key(?:_file)?))?\s*\(`, emit: func(c *call) {
			switch c.group(1) {
			case "RSA":
				c.add(KeyGen, algo.NewRSA(algo.Signature, c.anyNum()))
			case "DSS":
				c.add(KeyGen, algo.NewDSA(c.anyNum()))
			case "ECDSA":
				c.add(KeyGen, algo.NewEC(algo.Signature, ""))
			default:
				c.add(KeyGen, algo.NewEC(algo.Signature, "ed25519"))
			}
		}},
		{id: "py-oqs", needs: `\boqs\b`, match: `\b(?:KeyEncapsulation|Signature)\s*\(`, emit: argName(KeyGen, 0, "")},
		{id: "py-password", needs: `\b(?:bcrypt|argon2|passlib)\b`, match: `\b(bcrypt|argon2)\s*\.\s*(?:hashpw|hash|using|PasswordHasher)\s*\(`, emit: groupName(Password, algo.KDF)},
		{id: "py-openssl", needs: `\bOpenSSL\b`, match: `\.\s*generate_key\s*\(\s*(?:\w+\s*\.\s*)*TYPE_(RSA|DSA)\b`, emit: func(c *call) {
			bits := 0
			if m := rePyKeyType.FindStringSubmatchIndex(string(c.f.Bare[c.m[0]:min(len(c.f.Bare), c.m[1]+200)])); m != nil {
				bits = c.f.Resolve(string(c.f.Code[c.m[0]+m[2] : c.m[0]+m[3]])).Int
			}
			if c.group(1) == "RSA" {
				c.add(KeyGen, algo.NewRSA(algo.PublicKey, bits))
			} else {
				c.add(KeyGen, algo.NewDSA(bits))
			}
		}},
		{id: "py-openssl", needs: `\bOpenSSL\b`, match: `\bSSL\s*\.\s*(SSLv2|SSLv3|TLSv1(?:_[12])?)_METHOD\b`, emit: func(c *call) {
			for _, a := range tlsVersion(c.group(1)) {
				note := ""
				if a.Name == "TLS 1.2" {
					note = tls12Note
				}
				c.note(TLSConfig, note, a)
			}
		}},
	}, source.Python)

	const (
		prim   = `^cryptography\.hazmat\.(?:primitives|decrepit)\.`
		asym   = prim + `asymmetric\.`
		dome   = `^Crypto(?:dome)?\.`
		jwkKey = `^(?:authlib\.jose|joserfc(?:\.jwk)?)\.`
	)
	registerImports([]importRule{
		{id: "py-cryptography-rsa", path: asym + `rsa\.generate_private_key$`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, pyKeySize(c, 1))) }},
		{id: "py-cryptography-ec", path: asym + `ec\.(?:generate|derive)_private_key$`, emit: func(c *call) {
			c.add(KeyGen, algo.NewEC(algo.PublicKey, lastCurve(c.f.Text(c.whole()))))
		}},
		{id: "py-cryptography-dsa", path: asym + `dsa\.generate_(?:private_key|parameters)$`, emit: func(c *call) { c.add(KeyGen, algo.NewDSA(c.anyNum())) }},
		{id: "py-cryptography-dh", path: asym + `dh\.generate_parameters$`, emit: func(c *call) { c.add(KeyExchange, algo.NewDH(pyKeySize(c, 1))) }},
		{id: "py-cryptography-dh", path: asym + `dh\.DHParameterNumbers$`, emit: func(c *call) { c.add(KeyExchange, algo.NewDH(0)) }},
		{id: "py-cryptography-padding", path: asym + `padding\.(OAEP|PKCS1v15|PSS)$`, emit: func(c *call) { pyPadding(c, c.part(1)) }},
		{id: "py-cryptography-hash", path: prim + `hashes\.(SHA\d\w*|MD5|BLAKE2[bs]|SM3)$`, emit: func(c *call) { c.add(Hashing, algo.Parse(c.part(1), algo.Hash)...) }},
		{id: "py-cryptography-cipher", path: prim + `ciphers\.algorithms\.(AES(?:128|256)?|TripleDES|Blowfish|CAST5|IDEA|SEED|Camellia|SM4|ARC4|RC2|ChaCha20)$`, emit: func(c *call) {
			before := c.f.Bare[max(0, c.m[0]-100):c.m[0]]
			switch {
			case rePyInCipher.Match(before): // the rule for Cipher( has it
			case rePyInCMAC.Match(before): // so has the one for CMAC(
			default:
				pyCipher(c, c.part(1))
			}
		}},
		{id: "py-cryptography-mac", path: prim + `cmac\.CMAC$`, emit: named(MACs, "cmac", algo.MAC)},
		{id: "py-cryptography-mac", path: prim + `poly1305\.Poly1305\b`, emit: named(MACs, "poly1305", algo.MAC)},
		{id: "py-cryptography-mac", path: prim + `hmac\.HMAC$`, emit: func(c *call) {
			text := c.arg(1)
			if _, t := c.key("algorithm"); t != "" {
				text = t
			}
			c.add(MACs, algo.NewHMAC(c.hashName(text)))
		}},
		{id: "py-cryptography-keywrap", path: prim + `keywrap\.aes_key_(?:un)?wrap`, emit: fixed(Encrypt, algo.NewCipher("AES", 0, "kw"))},

		{id: "py-pycryptodome-kdf", path: dome + `Protocol\.KDF\.(PBKDF1|PBKDF2|scrypt|HKDF|bcrypt|bcrypt_check|SP800_108_Counter)$`, emit: func(c *call) {
			switch n := c.part(1); n {
			case "SP800_108_Counter":
				c.add(Derive, algo.NewKDF("KBKDF", ""))
			case "bcrypt", "bcrypt_check":
				c.add(Password, algo.NewKDF("bcrypt", ""))
			default:
				c.add(Derive, algo.NewKDF(n, ""))
			}
		}},
		{id: "py-pycryptodome-mac", path: dome + `Hash\.(HMAC|CMAC|KMAC128|KMAC256|Poly1305)\.new$`, emit: func(c *call) {
			if c.part(1) != "HMAC" {
				c.add(MACs, algo.Parse(c.part(1), algo.MAC)...)
				return
			}
			text := c.arg(2)
			if _, t := c.key("digestmod"); t != "" {
				text = t
			}
			c.add(MACs, algo.NewHMAC(c.hashName(text)))
		}},
		{id: "py-pycryptodome-cipher", path: dome + `Cipher\.(AES|DES3?|ARC4|ARC2|Blowfish|CAST|Salsa20|ChaCha20(?:_Poly1305)?)\.new$`, emit: func(c *call) { domeCipher(c, c.part(1)) }},
		{id: "py-pycryptodome-ecc", path: dome + `PublicKey\.ECC\.(?:import_key|construct)$`, emit: func(c *call) {
			v, _ := c.key("curve")
			c.add(KeyImport, algo.NewEC(algo.PublicKey, v.Str))
		}},
		{id: "py-pycryptodome-elgamal", path: dome + `PublicKey\.ElGamal\.(?:generate|construct)$`, emit: named(KeyGen, "elgamal", algo.Encryption)},

		{id: "py-hashlib", path: `^hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|shake_\d+|blake2[bs])$`, emit: checksum(func(c *call) {
			c.add(Hashing, algo.Parse(c.part(1), algo.Hash)...)
		})},
		{id: "py-hashlib", path: `^hashlib\.new$`, emit: checksum(argName(Hashing, 0, algo.Hash))},
		{id: "py-hashlib-kdf", path: `^hashlib\.(pbkdf2_hmac|scrypt)$`, emit: func(c *call) {
			if c.part(1) == "scrypt" {
				c.add(Derive, algo.NewKDF("scrypt", ""))
			} else {
				c.add(Derive, algo.NewKDF("PBKDF2", knownHash(c.str(0))))
			}
		}},
		{id: "py-hmac", path: `^hmac\.(?:new|HMAC|digest)$`, emit: pyHMAC},

		{id: "py-jwt", path: `^(?:jwt|jose\.jwt)\.encode$`, emit: func(c *call) {
			// jwt.encode(claims, key, "RS256"). A named algorithm has its own rule.
			text := c.f.Text(c.whole())
			if _, t := c.key("algorithm"); t != "" || strings.Contains(text, "*") {
				return
			}
			if a := c.arg(2); a != "" && !reNamedArg.MatchString(a) {
				c.name(Tokens, a, algo.Signature)
				return
			}
			if len(c.arguments()) >= 2 {
				c.note(Tokens, "No algorithm is given, so the library signs with HS256.", algo.NewHMAC("SHA-256"))
			}
		}},
		{id: "py-jwt", path: `^(?:jwt|jose\.jwt)\.decode$`, emit: func(c *call) {
			if a := c.arguments(); len(a) > 2 && !reNamedArg.MatchString(c.arg(2)) {
				for _, s := range c.f.Strings(a[2]) {
					if reJOSE.MatchString(s) {
						c.add(Tokens, algo.Parse(s, algo.Signature)...)
					}
				}
			}
		}},
		{id: "py-jwk", path: jwkKey + `RSAKey\.generate_key$`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, joseBits(c.anyNum()))) }},
		{id: "py-jwk", path: jwkKey + `(?:ECKey|OKPKey)\.generate_key$`, emit: func(c *call) { c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(0))) }},
		{id: "py-jwk", path: jwkKey + `(?:JsonWebKey|JWKRegistry)\.generate_key$`, emit: func(c *call) { pyJWK(c, c.str(0), c.num(1), c.str(1)) }},
		{id: "py-jwk", path: `^jwcrypto\.jwk\.JWK(?:\.generate)?$`, emit: func(c *call) {
			kty, _ := c.key("generate")
			if !kty.IsStr {
				kty, _ = c.key("kty")
			}
			if _, d := c.key("n"); d != "" {
				return // the parts of a key that exists already
			}
			size, _ := c.key("size")
			crv, _ := c.key("crv")
			if !crv.IsStr {
				crv, _ = c.key("curve")
			}
			pyJWK(c, kty.Str, size.Int, crv.Str)
		}},

		{id: "py-password", path: `^(?:argon2\.(?:PasswordHasher|low_level\.hash_secret(?:_raw)?|hash_password))$`, emit: named(Password, "argon2id", algo.KDF)},
		{id: "py-password", path: `^bcrypt\.(?:hashpw|checkpw|kdf)$`, emit: named(Password, "bcrypt", algo.KDF)},
		{id: "py-password", path: `^passlib\.hash\.(\w+)\.(?:hash|using|verify|encrypt)$`, emit: func(c *call) { c.add(Password, passlib(c.part(1))...) }},
		{id: "py-password", path: `^passlib\.context\.CryptContext$`, emit: func(c *call) {
			for _, s := range c.f.Strings(c.whole()) {
				c.add(Password, passlib(s)...)
			}
		}},
		{id: "py-secp256k1", path: `^(?:coincurve(?:\.keys)?|eth_keys\.keys)\.(?:PrivateKey|PublicKey)(?:\.\w+)?$`, emit: named(KeyGen, "secp256k1", algo.PublicKey)},
		{id: "py-secp256k1", path: `^eth_account\.Account\.(?:create|from_key|from_mnemonic|sign_\w+)$`, emit: named(SignVerify, "secp256k1", algo.Signature)},
		{id: "py-asyncssh", path: `^asyncssh\.generate_private_key$`, emit: argName(KeyGen, 0, algo.Signature)},
		{id: "py-ecdsa", path: `^ecdsa\.(?:keys\.)?VerifyingKey\.from_\w+$`, emit: func(c *call) {
			_, curve := c.key("curve")
			c.add(KeyImport, algo.NewEC(algo.Signature, curve[strings.LastIndexByte(curve, '.')+1:]))
		}},
		{id: "py-sodium", path: `^(?:pysodium|nacl\.bindings)\.(crypto_\w+)$`, emit: func(c *call) { sodium(c, c.part(1)) }},
	}, source.Python)
}

// pyKeySize reads key_size=, or positional argument i.
func pyKeySize(c *call, i int) int {
	v, _ := c.key("key_size")
	if v.Int == 0 {
		return c.num(i)
	}
	return v.Int
}

func pyPadding(c *call, name string) {
	switch name {
	case "OAEP":
		c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("oaep"))
	case "PSS":
		c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pss"))
	default:
		// The same padding object serves encrypt() and sign(), so look
		// for the nearest call that takes it.
		before := string(c.f.Bare[max(0, c.m[0]-300):c.m[0]])
		if calls := rePyPadded.FindAllString(before, -1); len(calls) > 0 && strings.Contains(calls[len(calls)-1], "crypt") {
			c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))
		} else {
			c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
		}
	}
}

// pyCipher reports a cipher class of the cryptography package, with the mode
// that follows it.
func pyCipher(c *call, name string) {
	rest := string(c.f.Bare[c.m[1]:min(len(c.f.Bare), c.m[1]+300)])
	mode := ""
	if m := rePyMode.FindStringSubmatch(rest); m != nil {
		mode = m[1]
	}
	fam := map[string]string{"TripleDES": "3DES", "ARC4": "RC4", "Camellia": "CAMELLIA"}[name]
	bits := 0
	switch {
	case fam != "":
	case strings.HasPrefix(name, "AES"):
		fam = "AES"
		bits = map[string]int{"AES128": 128, "AES256": 256}[name]
	default:
		fam = name
	}
	c.add(Encrypt, algo.NewCipher(fam, bits, mode))
}

func joseBits(n int) int {
	if n == 0 {
		return 2048
	}
	return n
}

func pyJWK(c *call, kty string, size int, crv string) {
	switch kty {
	case "RSA":
		c.add(KeyGen, algo.NewRSA(algo.PublicKey, joseBits(size)))
	case "EC", "OKP":
		c.add(KeyGen, algo.NewEC(algo.PublicKey, crv))
	}
}

// passlib reads the name of a password hash in passlib.
func passlib(name string) []algo.Algorithm {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "django_"), "ldap_")
	switch {
	case strings.HasPrefix(name, "bcrypt"):
		return algo.Parse("bcrypt", "")
	case strings.HasPrefix(name, "argon2"), name == "scrypt":
		return algo.Parse(name, "")
	case strings.HasPrefix(name, "pbkdf2_"):
		return []algo.Algorithm{algo.NewKDF("PBKDF2", knownHash(strings.TrimPrefix(name, "pbkdf2_")))}
	case name == "sha256_crypt", name == "sha512_crypt":
		return []algo.Algorithm{algo.NewKDF("SHA-crypt", knownHash(strings.TrimSuffix(name, "_crypt")))}
	case name == "md5_crypt", name == "apr_md5_crypt", name == "sha1_crypt", name == "salted_md5", name == "salted_sha1":
		m := rePasslibHash.FindString(name)
		return algo.Parse(m, algo.Hash)
	case name == "des_crypt", name == "bsdi_crypt":
		return algo.Parse("des", "")
	case name == "nthash", name == "msdcc":
		return algo.Parse("md4", algo.Hash)
	}
	return nil
}

// domeCipher reports a cipher module of PyCryptodome.
func domeCipher(c *call, fam string) {
	mode := ""
	if m := rePyCryptoMode.FindStringSubmatch(c.f.Text(c.whole())); m != nil {
		mode = m[1]
	}
	switch fam {
	case "DES3":
		fam = "3DES"
	case "ARC4":
		fam = "RC4"
	case "ARC2":
		fam = "RC2"
	case "CAST":
		fam = "CAST5"
	case "ChaCha20_Poly1305":
		fam, mode = "ChaCha20", "poly1305"
	}
	c.add(Encrypt, algo.NewCipher(fam, 0, mode))
}

// pyHMAC reads the hash of the standard library's hmac.
func pyHMAC(c *call) {
	text := c.arg(2)
	if v, t := c.key("digestmod"); t != "" {
		text = t
		if v.IsStr {
			text = v.Str
		}
	}
	v := c.f.Resolve(text)
	if v.IsStr {
		text = v.Str
	}
	c.add(MACs, algo.NewHMAC(c.hashName(text)))
}

var (
	rePyInCipher          = mustRE(`\bCipher\s*\(\s*(?:algorithm\s*=\s*)?(?:algorithms\s*\.\s*)?$`)
	rePyInCMAC            = mustRE(`\bCMAC\s*\(\s*$`)
	rePyKeyType           = mustRE(`\bTYPE_(?:RSA|DSA)\s*,\s*(?:bits\s*=\s*)?([\w.]+)`)
	rePasslibHash         = mustRE(`md5|sha1`)
	rePyPadded            = mustRE(`\b(?:encrypt|decrypt|sign|verify)\s*\(`)
	rePyMode              = mustRE(`\bmodes\s*\.\s*(CBC|GCM|CTR|ECB|CFB|OFB|XTS)`)
	rePyCryptoMode        = mustRE(`\bMODE_(CBC|GCM|CTR|ECB|CFB|OFB|CCM|EAX|SIV|OCB)`)
	regexpSignatureImport = mustRE(`(?m)^\s*from\s+Crypto(?:dome)?\s*\.\s*Signature\s+import\b.*\bPKCS1_v1_5\b|Signature\.PKCS1_v1_5`)
)

func pyKDF(name string) algo.Algorithm {
	return map[string]algo.Algorithm{
		"PBKDF2HMAC": algo.NewKDF("PBKDF2", ""), "HKDF": algo.NewKDF("HKDF", ""), "HKDFExpand": algo.NewKDF("HKDF", ""),
		"Scrypt": algo.NewKDF("scrypt", ""), "Argon2id": algo.Parse("argon2id", "")[0],
		"ConcatKDFHash": algo.NewKDF("Concat KDF", ""), "X963KDF": algo.NewKDF("X9.63 KDF", ""), "KBKDFHMAC": algo.NewKDF("KBKDF", ""),
	}[name]
}

var reNotSecurity = regexp.MustCompile(`\busedforsecurity\b["']?\s*[=:]\s*False`)

// checksum marks a weak hash that is made with usedforsecurity=False.
func checksum(emit func(*call)) func(*call) {
	return func(c *call) {
		start := len(*c.hits)
		emit(c)
		if reNotSecurity.Match(c.f.Code[c.whole().Start:c.whole().End]) {
			for i := range (*c.hits)[start:] {
				(*c.hits)[start+i].Checksum = true
			}
		}
	}
}
