package rules

import (
	"regexp"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/source"
)

func init() {
	const (
		node   = `(?:require\s*\(\s*|from\s*|import\s*\(\s*)["'](?:node:)?crypto["']|\bcrypto\s*\.\s*\w+`
		tls    = `["'](?:node:)?(?:tls|https|http2)["']|\bhttps\s*\.`
		jwt    = `["'](?:jsonwebtoken|jose|@nestjs/jwt|express-jwt|koa-jwt|jwks-rsa|passport-jwt|fast-jwt|jws)(?:/[^"']*)?["']`
		forge  = `["']node-forge["']|\bforge\s*\.`
		cjs    = `["']crypto-js(?:/[^"']*)?["']|\bCryptoJS\b`
		subtle = `\bsubtle(?:Crypto)?\b`
	)
	register([]rule{
		// Node's crypto module
		{id: "js-hash", needs: node, match: `\bcreateHash\s*\)?\s*\(`, emit: argName(Hashing, 0, algo.Hash)},
		{id: "js-hash", needs: node, match: `\bcrypto\s*\.\s*hash\s*\)?\s*\(`, emit: argName(Hashing, 0, algo.Hash)},
		{id: "js-hmac", needs: node, match: `\bcreateHmac\s*\)?\s*\(`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.str(0)))) }},
		{id: "js-cipher", needs: node, match: `\bcreate(?:Cipher|Decipher)(?:iv)?\s*\)?\s*\(`, emit: func(c *call) {
			// Node takes at least two arguments. One is somebody else's helper.
			if len(c.arguments()) > 1 {
				c.name(Encrypt, c.arg(0), "")
			}
		}},
		{id: "js-keypair", needs: node, match: `\bgenerateKeyPair(?:Sync)?\s*\)?\s*\(`, emit: nodeKeyPair},
		{id: "js-sign", needs: node, match: `\bcreate(?:Sign|Verify)\s*\)?\s*\(`, emit: func(c *call) {
			if strings.HasPrefix(c.arg(0), "{") {
				return
			}
			s := c.str(0)
			if a := algo.Parse(s, algo.Signature); len(a) > 0 && a[0].Primitive == algo.Signature {
				c.add(SignVerify, a...)
				return
			}
			// "SHA256" alone: the key decides between RSA and ECDSA.
			c.note(SignVerify, "The key decides the algorithm: RSA, DSA or ECDSA.", signatureByKey(s))
		}},
		{id: "js-sign", needs: node, match: `\bcrypto\s*\.\s*(?:sign|verify)\s*\)?\s*\(`, emit: func(c *call) {
			c.note(SignVerify, "The key decides the algorithm.", signatureByKey(c.str(0)))
		}},
		{id: "js-ecdh", needs: node, match: `\bcreateECDH\s*\)?\s*\(`, emit: func(c *call) { c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, c.str(0))) }},
		{id: "js-dh", needs: node, match: `\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\)?\s*\(`, emit: func(c *call) {
			bits := c.anyNum()
			if n, ok := modpBits[c.str(0)]; ok {
				bits = n
			}
			c.add(KeyExchange, algo.NewDH(bits))
		}},
		{id: "js-dh", needs: node, match: `\bcrypto\s*\.\s*diffieHellman\s*\)?\s*\(`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "js-rsa", needs: node, match: `\b(?:publicEncrypt|privateDecrypt)\s*\)?\s*\(`, emit: func(c *call) {
			pad := "oaep"
			if strings.Contains(c.f.Text(c.whole()), "RSA_PKCS1_PADDING") {
				pad = "pkcs1v15"
			}
			c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding(pad))
		}},
		{id: "js-rsa", needs: node, match: `\b(?:privateEncrypt|publicDecrypt)\s*\)?\s*\(`, emit: fixed(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))},
		{id: "js-kdf", needs: node, match: `\bpbkdf2(?:Sync)?\s*\)?\s*\(`, emit: func(c *call) { c.add(Derive, algo.NewKDF("PBKDF2", knownHash(c.str(4)))) }},
		{id: "js-kdf", needs: node, match: `\b(?:crypto\s*\.\s*)?(scrypt|hkdf)(?:Sync)\s*\)?\s*\(|\bcrypto\s*\.\s*(scrypt|hkdf)\s*\)?\s*\(`, emit: func(c *call) {
			c.add(Derive, algo.Parse(c.group(1)+c.group(2), algo.KDF)...)
		}},
		{id: "js-kdf", needs: node, match: `\bpromisify\s*\(\s*(?:\w+\s*\.\s*)?(scrypt|hkdf|pbkdf2)\s*\)`, emit: groupName(Derive, algo.KDF)},

		// Web Crypto
		{id: "js-webcrypto", needs: subtle, match: `\bsubtle(?:Crypto)?\s*(?:\?\s*)?\.\s*(digest|generateKey|importKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|wrapKey|unwrapKey|encapsulateKey|encapsulateBits)\s*\(`, emit: webCrypto},

		// TLS options
		{id: "js-tls-groups", needs: tls, match: `\becdhCurve\s*:\s*`, emit: func(c *call) {
			if v := c.valueAfter(); v.IsStr && v.Str != "auto" {
				c.groups(TLSConfig, algo.ParseList(v.Str, algo.KeyAgreement))
			}
		}},
		{id: "js-tls-version", needs: tls, match: `\bsecureProtocol\s*:\s*`, emit: func(c *call) {
			c.add(TLSConfig, tlsVersion(strings.NewReplacer("_method", "", "_client", "", "_server", "").Replace(c.valueAfter().Str))...)
		}},
		{id: "js-tls-version", needs: tls, match: `\bmaxVersion\s*:\s*`, emit: func(c *call) {
			for _, a := range tlsVersion(c.valueAfter().Str) {
				if a.Name != "TLS 1.3" {
					c.note(TLSConfig, tls12Note, a)
				}
			}
		}},
		{id: "js-tls-version", needs: tls, match: `\bminVersion\s*:\s*`, emit: func(c *call) {
			for _, a := range tlsVersion(c.valueAfter().Str) {
				if a.Name == "TLS 1.0" || a.Name == "TLS 1.1" {
					c.add(TLSConfig, a)
				}
			}
		}},
		{id: "js-tls-ciphers", needs: tls, match: `\bciphers\s*:\s*`, emit: func(c *call) { c.add(TLSConfig, algo.ParseList(c.valueAfter().Str, "")...) }},

		// Tokens
		{id: "js-jwt", needs: jwt, match: `\b(?:algorithms?|alg)\s*:\s*`, emit: jwtValue},
		{id: "js-jwt", needs: jwt, match: `\b(?:generateKeyPair|generateSecret|import(?:SPKI|PKCS8|X509|JWK))\s*(?:<[^>]*>)?\s*\(`, emit: func(c *call) {
			for i := range c.arguments() {
				if s := c.str(i); reJOSE.MatchString(s) {
					c.add(Tokens, algo.Parse(s, algo.Signature)...)
				}
			}
		}},

		// Packages
		{id: "js-forge", needs: forge, match: `\brsa\s*\.\s*(?:generateKeyPair|createKeyPairGenerationState)\s*\(`, emit: func(c *call) {
			v, _ := c.key("bits")
			bits := v.Int
			if bits == 0 {
				bits = c.anyNum()
			}
			c.add(KeyGen, algo.NewRSA(algo.PublicKey, bits))
		}},
		{id: "js-forge", needs: forge, match: `\bmd\s*\.\s*(md5|sha1|sha256|sha384|sha512)\s*\.\s*create\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "js-forge", needs: forge, match: `\bcipher\s*\.\s*create(?:Cipher|Decipher)\s*\(`, emit: argName(Encrypt, 0, "")},
		{id: "js-crypto-js", needs: cjs, match: `\bCryptoJS\s*\.\s*(AES|TripleDES|DES|RC4|Rabbit|Blowfish)\s*\.\s*(?:encrypt|decrypt)\s*\(`, emit: func(c *call) { cryptoJS(c, c.group(1)) }},
		{id: "js-crypto-js", needs: cjs, match: `\bCryptoJS\s*\.\s*((?:Hmac)?(?:MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160)|PBKDF2|EvpKDF)\s*\(`, emit: func(c *call) { cryptoJS(c, c.group(1)) }},
		{id: "js-elliptic", needs: `["']elliptic["']`, match: `\bnew\s+(?:\w+\s*\.\s*)?(ec|EC|eddsa|EdDSA)\s*\(`, emit: func(c *call) {
			if strings.EqualFold(c.group(1), "eddsa") {
				c.add(KeyGen, algo.NewEC(algo.Signature, "ed25519"))
			} else {
				c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(0)))
			}
		}},
		{id: "js-nacl", needs: `["'](?:tweetnacl|libsodium-wrappers(?:-sumo)?|sodium-native)["']`, match: `\b(?:nacl|sodium|tweetnacl)\s*\.\s*(box|sign|secretbox|scalarMult|crypto_box|crypto_sign|crypto_kx|crypto_secretbox|crypto_scalarmult|crypto_aead_xchacha20poly1305|crypto_kem|crypto_generichash)\w*`, emit: func(c *call) {
			sodium(c, c.group(1))
		}},
		{id: "js-noble-curves", needs: `["']@noble/(?:curves|ed25519|secp256k1)`, match: `\b(p256|p384|p521|secp256k1|ed25519|x25519|ed448|x448|bls12_381)\s*\.\s*(sign|verify|getSharedSecret|getPublicKey|scalarMult(?:Base)?|keygen|utils|ProjectivePoint|Point)\b`, emit: func(c *call) { nobleCurve(c, c.group(1), c.group(2)) }},
		{id: "js-noble-pq", needs: `["']@noble/post-quantum`, match: `\b(ml_kem\d+|ml_dsa\d+|slh_dsa_\w+|falcon\d+)\s*\.\s*(?:keygen|sign|verify|encapsulate|decapsulate)\s*\(`, emit: groupName(KeyGen, "")},
		{id: "js-forge", needs: forge, match: `\.\s*(?:encrypt|decrypt)\s*\(`, emit: func(c *call) {
			if len(c.arguments()) < 2 {
				return
			}
			switch c.str(1) {
			case "RSA-OAEP":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("oaep"))
			case "RSAES-PKCS1-V1_5":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))
			}
		}},
		{id: "js-jsrsasign", needs: `["']jsrsasign["']|\bKJUR\b|\bKEYUTIL\b`, match: `\bKEYUTIL\s*\.\s*generateKeypair\s*\(`, emit: func(c *call) {
			if c.str(0) == "RSA" {
				c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.num(1)))
			} else if c.str(0) == "EC" {
				c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(1)))
			}
		}},
		{id: "js-jsrsasign", needs: `\bKJUR\b`, match: `\bKJUR\s*\.\s*crypto\s*\.\s*(Signature|MessageDigest|Mac)\s*\(`, emit: func(c *call) {
			v, _ := c.key("alg")
			switch c.group(1) {
			case "Signature":
				c.add(SignVerify, algo.Parse(v.Str, algo.Signature)...)
			case "Mac":
				c.add(MACs, algo.Parse(v.Str, algo.MAC)...)
			default:
				c.add(Hashing, algo.Parse(v.Str, algo.Hash)...)
			}
		}},
		{id: "js-node-rsa", needs: `["']node-rsa["']`, match: `\bnew\s+NodeRSA\s*\(`, emit: func(c *call) {
			v, _ := c.key("b")
			c.add(KeyGen, algo.NewRSA(algo.PublicKey, v.Int))
		}},
		{id: "js-jsencrypt", needs: `["']jsencrypt["']|\bJSEncrypt\b`, match: `\bnew\s+JSEncrypt\s*\(`, emit: fixed(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))},
		{id: "js-password", needs: `["'](?:bcrypt|bcryptjs|argon2)["']`, match: `\b(bcrypt|bcryptjs|argon2)\s*\.\s*(?:hash|hashSync|compare|compareSync|verify)\s*\(`, emit: func(c *call) {
			c.add(Password, algo.Parse(strings.TrimSuffix(c.group(1), "js"), algo.KDF)...)
		}},
		{id: "js-md5", needs: `["'](?:md5|sha1|js-md5|js-sha1|blueimp-md5)["']`, match: `(?:^|[^\w.$])(md5|sha1)\s*\(`, emit: groupName(Hashing, algo.Hash)},
	}, source.JavaScript, source.TypeScript)

	registerImports([]importRule{
		// Functions imported by name from Node's crypto module
		{id: "js-sign", path: `^crypto#(?:sign|verify)$`, emit: func(c *call) {
			c.note(SignVerify, "The key decides the algorithm.", signatureByKey(c.str(0)))
		}},
		{id: "js-kdf", path: `^crypto#(scrypt|hkdf)$`, emit: func(c *call) { c.add(Derive, algo.Parse(c.part(1), algo.KDF)...) }},
		{id: "js-dh", path: `^crypto#diffieHellman$`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "js-hmac", path: `^crypto#createHmac$`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.str(0)))) }},
		{id: "js-hash", path: `^crypto#(?:hash|createHash)$`, emit: argName(Hashing, 0, algo.Hash)},

		// Hashes
		{id: "js-hash-package", path: `^(?:@noble/hashes/\w+|ethereum-cryptography/\w+|js-sha(?:1|256|512|3)|crypto-hash|hash-wasm|hash\.js)#(sha\w+|keccak\w+|blake\w+|ripemd160|md[45]|sm3)(?:\.create|\.update|\.hex|\.array)?$`, emit: func(c *call) {
			c.add(Hashing, algo.Parse(c.part(1), algo.Hash)...)
		}},
		{id: "js-hash-package", path: `^(?:js-)?(md5|sha1|sha256|sha512|sha224|ripemd160)#(?:sync|create|hex)?$`, emit: func(c *call) {
			c.add(Hashing, algo.Parse(c.part(1), algo.Hash)...)
		}},
		{id: "js-hash-package", path: `^(?:create-hash|sha\.js)#$`, emit: argName(Hashing, 0, algo.Hash)},
		{id: "js-hash-package", path: `^@aws-crypto/(sha\d+)-\w+#Sha\d+$`, emit: func(c *call) { c.add(Hashing, algo.Parse(c.part(1), algo.Hash)...) }},
		{id: "js-hmac", path: `^(?:@noble/hashes|ethereum-cryptography)/hmac#hmac(?:\.create)?$`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(c.hashName(c.arg(0)))) }},
		{id: "js-hmac", path: `^create-hmac#$`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.str(0)))) }},
		{id: "js-kdf", path: `^@noble/hashes/(hkdf|pbkdf2)#(?:hkdf|pbkdf2(?:Async)?)$`, emit: func(c *call) {
			c.add(Derive, algo.NewKDF(strings.ToUpper(c.part(1)), c.hashName(c.arg(0))))
		}},
		{id: "js-kdf", path: `^(?:@noble/hashes/scrypt|ethereum-cryptography/scrypt|scrypt-js|hash-wasm)#(scrypt)(?:Sync|Async)?$`, emit: func(c *call) { c.add(Derive, algo.Parse(c.part(1), algo.KDF)...) }},
		{id: "js-kdf", path: `^(?:pbkdf2|ethereum-cryptography/pbkdf2)#(?:pbkdf2(?:Sync)?)$`, emit: func(c *call) { c.add(Derive, algo.NewKDF("PBKDF2", knownHash(c.str(4)))) }},
		{id: "js-kdf", path: `^@panva/hkdf#(?:hkdf)?$`, emit: func(c *call) { c.add(Derive, algo.NewKDF("HKDF", knownHash(c.str(0)))) }},
		{id: "js-password", path: `^(?:@noble/hashes/argon2|hash-wasm|@node-rs/argon2|argon2)#(argon2(?:id|i|d)?|hash|verify)(?:Sync|Async)?$`, emit: func(c *call) {
			if n := c.part(1); strings.HasPrefix(n, "argon2") {
				c.add(Password, algo.Parse(n, algo.KDF)...)
			} else {
				c.add(Password, algo.Parse("argon2id", algo.KDF)...)
			}
		}},
		{id: "js-password", path: `^(?:bcrypt|bcryptjs|@node-rs/bcrypt)#(?:hash|verify|compare)(?:Sync)?$`, emit: named(Password, "bcrypt", algo.KDF)},

		// Ciphers
		{id: "js-noble-ciphers", path: `^@noble/ciphers/\w+#(gcm|cbc|ctr|ecb|cfb|siv|gcmsiv|aeskw|aessiv)$`, emit: func(c *call) {
			mode := map[string]string{"siv": "gcm-siv", "gcmsiv": "gcm-siv", "aeskw": "kw", "aessiv": "siv"}[c.part(1)]
			if mode == "" {
				mode = c.part(1)
			}
			c.add(Encrypt, algo.NewCipher("AES", 0, mode))
		}},
		{id: "js-noble-ciphers", path: `^@noble/ciphers/\w+#(x?chacha20|x?salsa20|secretbox)(poly1305)?$`, emit: func(c *call) {
			fam := map[string]string{"xchacha20": "XChaCha20", "chacha20": "ChaCha20", "xsalsa20": "XSalsa20", "salsa20": "Salsa20"}[c.part(1)]
			mode := c.part(2)
			if fam == "" {
				fam, mode = "XSalsa20", "poly1305"
			}
			c.add(Encrypt, algo.NewCipher(fam, 0, mode))
		}},
		{id: "js-crypto-js", path: `^crypto-js/(\S+)#(?:encrypt|decrypt)?$`, emit: func(c *call) { cryptoJS(c, c.part(1)) }},
		{id: "js-crypto-js", path: `^crypto-js#(\w+)(?:\.(?:encrypt|decrypt))?$`, emit: func(c *call) { cryptoJS(c, c.part(1)) }},

		// Curves
		{id: "js-noble-curves", path: `^(?:@noble/curves/\S+|ethereum-cryptography/\S+)#(p256|p384|p521|secp256k1|schnorr|ed25519|x25519|ed448|x448)\.(\w+)$`, emit: func(c *call) { nobleCurve(c, c.part(1), c.part(2)) }},
		{id: "js-noble-curves", path: `^@noble/(secp256k1|ed25519)#(\w+)$`, emit: func(c *call) { nobleCurve(c, c.part(1), c.part(2)) }},
		{id: "js-secp256k1", path: `^secp256k1#(\w+)$`, emit: func(c *call) {
			switch n := c.part(1); {
			case n == "ecdh":
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "secp256k1"))
			case n == "sign", n == "verify", n == "recover", strings.HasPrefix(n, "ecdsa"):
				c.add(SignVerify, algo.NewEC(algo.Signature, "secp256k1"))
			case n == "publicKeyCreate":
				c.add(KeyGen, algo.NewEC(algo.PublicKey, "secp256k1"))
			}
		}},
		{id: "js-wallet", path: `^ethers(?:/\w+)?#(?:ethers\.)?(?:Wallet|HDNodeWallet|SigningKey)(?:\.\w+)?$`, emit: named(KeyGen, "secp256k1", algo.PublicKey)},
		{id: "js-wallet", path: `^viem/accounts#(?:privateKeyToAccount|mnemonicToAccount|hdKeyToAccount|generatePrivateKey)$`, emit: named(KeyGen, "secp256k1", algo.PublicKey)},
		{id: "js-wallet", path: `^@scure/bip32#HDKey\.from\w+$`, emit: named(KeyGen, "secp256k1", algo.PublicKey)},
		{id: "js-nacl", path: `^(?:tweetnacl|libsodium-wrappers(?:-sumo)?|sodium-native)#(\w+)(?:\.\w+)*$`, emit: func(c *call) { sodium(c, c.part(1)) }},

		// Tokens and messages
		{id: "js-jwt", path: `^jsonwebtoken#sign$`, emit: func(c *call) {
			if len(c.arguments()) < 2 {
				return
			}
			opt := c.arg(2)
			_, alg := c.key("algorithm")
			if alg != "" || strings.Contains(opt, "...") || strings.Contains(opt, "algorithm") || opt != "" && !strings.HasPrefix(opt, "{") {
				return
			}
			c.note(Tokens, "No algorithm is given, so the library signs with HS256.", algo.NewHMAC("SHA-256"))
		}},
		{id: "js-jose", path: `^node-jose#JWK\.createKey$`, emit: func(c *call) {
			switch c.str(0) {
			case "RSA":
				c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.num(1)))
			case "EC", "OKP":
				c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(1)))
			}
		}},
		{id: "js-openpgp", path: `^openpgp#generateKey$`, emit: func(c *call) {
			if v, _ := c.key("type"); v.Str == "rsa" {
				n, _ := c.key("rsaBits")
				c.add(KeyGen, algo.NewRSA(algo.PublicKey, n.Int))
				return
			}
			crv, t := c.key("curve")
			if t == "" {
				crv.Str = "ed25519" // the default
			}
			c.add(KeyGen, algo.NewEC(algo.PublicKey, strings.TrimSuffix(crv.Str, "Legacy")))
		}},
	}, source.JavaScript, source.TypeScript)
}

var reCryptoJSMode = regexp.MustCompile(`\bmode\s*(?:\.\s*|:\s*(?:\w+\s*\.\s*)*)(ECB|CTR|CFB|OFB|CBC)\b`)

// cryptoJS reports a function of crypto-js by its name, such as "AES",
// "hmac-sha256" or "SHA3".
func cryptoJS(c *call, name string) {
	low := strings.ReplaceAll(strings.ToLower(name), "-", "")
	hash, isMAC := strings.CutPrefix(low, "hmac")
	if hash == "sha3" {
		hash = "sha3-512"
	}
	switch hash {
	case "aes", "tripledes", "des", "rc4", "rabbit", "blowfish":
		mode := "cbc"
		if m := reCryptoJSMode.FindStringSubmatch(c.f.Text(c.whole())); m != nil {
			mode = m[1]
		}
		for _, a := range algo.Parse(hash, "") {
			c.add(Encrypt, algo.NewCipher(a.Family, a.Bits, mode))
		}
	case "pbkdf2":
		c.add(Derive, algo.NewKDF("PBKDF2", ""))
	case "evpkdf":
		c.add(Derive, algo.NewKDF("EvpKDF", "MD5"))
	case "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-512", "ripemd160":
		if isMAC {
			c.add(MACs, algo.NewHMAC(knownHash(hash)))
		} else {
			c.add(Hashing, algo.NewHash(knownHash(hash)))
		}
	}
}

// nobleCurve reports a method of one curve in the noble libraries.
func nobleCurve(c *call, curve, method string) {
	if curve == "schnorr" {
		curve = "secp256k1"
	}
	switch strings.TrimSuffix(method, "Async") {
	case "sign", "verify", "recoverPublicKey":
		c.add(SignVerify, algo.NewEC(algo.Signature, curve))
	case "getSharedSecret", "scalarMult", "scalarMultBase":
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, curve))
	case "getPublicKey", "keygen", "utils", "ProjectivePoint", "Point":
		c.add(KeyGen, algo.NewEC(algo.PublicKey, curve))
	}
}

var modpBits = map[string]int{"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072, "modp16": 4096, "modp17": 6144, "modp18": 8192}

// knownHash returns the canonical name of a hash, or "".
func knownHash(s string) string {
	if a := algo.Parse(s, algo.Hash); len(a) == 1 && (a[0].Primitive == algo.Hash || a[0].Primitive == algo.XOF) {
		return a[0].Name
	}
	return ""
}

// signatureByKey is a signature whose algorithm depends on the key. All the
// key types a library accepts there are quantum-vulnerable today, except the
// newest ML-DSA keys, so it is reported for review.
func signatureByKey(hash string) algo.Algorithm {
	a := algo.Unresolved("signature")
	a.Digest = knownHash(hash)
	return a
}

// valueAfter resolves the expression that follows the match.
func (c *call) valueAfter() source.Value {
	end := c.m[1]
	for end < len(c.f.Bare) && strings.IndexByte(",;)}\n", c.f.Bare[end]) < 0 {
		end++
	}
	return c.f.Resolve(c.f.Text(source.Span{Start: c.m[1], End: end}))
}

func nodeKeyPair(c *call) {
	v := c.f.Resolve(c.arg(0))
	if !v.IsStr {
		// jose has a function with the same name, and its own rule.
		if len(c.arguments()) > 1 {
			c.unknown(KeyGen)
		}
		return
	}
	for _, a := range algo.Parse(v.Str, algo.PublicKey) {
		switch a.Family {
		case "RSA":
			n, _ := c.key("modulusLength")
			p := a.Primitive
			b := algo.NewRSA(p, n.Int)
			if a.Padding != "" {
				b = b.WithPadding(a.Padding)
			}
			a = b
		case "DSA":
			n, _ := c.key("modulusLength")
			a = algo.NewDSA(n.Int)
		case "EC":
			n, _ := c.key("namedCurve")
			a = algo.NewEC(algo.PublicKey, n.Str)
		case "DH":
			n, _ := c.key("primeLength")
			a = algo.NewDH(n.Int)
		case "HMAC", "AES":
			continue
		}
		c.add(KeyGen, a)
	}
}

func webCrypto(c *call) {
	method := c.group(1)
	args := c.arguments()
	// The algorithm is the first argument, except for the key formats that
	// importKey and unwrapKey take before it.
	at := map[string]int{"importKey": 2, "unwrapKey": 4, "wrapKey": 2}[method]
	if at >= len(args) {
		return
	}
	span := args[at]
	text := c.f.Text(span)
	name := c.f.Resolve(text).Str
	hash, curve, bits := "", "", 0
	if strings.HasPrefix(text, "{") {
		get := func(k string) source.Value {
			if s, ok := c.f.Key(span, k); ok {
				return c.f.Resolve(c.f.Text(s))
			}
			return source.Value{}
		}
		name, curve = get("name").Str, get("namedCurve").Str
		if hash = get("hash").Str; hash == "" {
			if s, ok := c.f.Key(span, "hash"); ok {
				if h, ok := c.f.Key(s, "name"); ok {
					hash = c.f.Resolve(c.f.Text(h)).Str
				}
			}
		}
		for _, k := range []string{"modulusLength", "length"} {
			if n := get(k).Int; n > 0 && (k == "modulusLength" || strings.HasPrefix(name, "AES")) {
				bits = n
				break
			}
		}
	}
	use := map[string]string{"digest": Hashing, "generateKey": KeyGen, "importKey": KeyImport, "unwrapKey": KeyImport}[method]
	if name == "" {
		if isIdent(text) || strings.Contains(text, "name") {
			if use == "" {
				use = KeyGen
			}
			c.unknown(use)
		}
		return
	}
	for _, a := range algo.Parse(name, "") {
		switch a.Family {
		case "RSA":
			b := algo.NewRSA(a.Primitive, bits)
			if a.Padding != "" {
				b = b.WithPadding(a.Padding)
			}
			a = b.WithDigest(knownHash(hash))
		case "ECDSA", "ECDH":
			if curve != "" {
				a = algo.NewEC(a.Primitive, curve)
			}
		case "HMAC":
			a = algo.NewHMAC(knownHash(hash))
		case "PBKDF2", "HKDF":
			a = algo.NewKDF(a.Family, knownHash(hash))
		case "AES":
			a = algo.NewCipher("AES", bits, a.Mode)
		}
		u := use
		if u == "" {
			u = useFor(a)
		}
		c.add(u, a)
	}
}

// sodium maps a NaCl or libsodium function prefix to its algorithm.
func sodium(c *call, fn string) {
	fn = strings.TrimPrefix(fn, "crypto_")
	switch {
	case strings.HasPrefix(fn, "secretbox"):
		c.add(Encrypt, algo.NewCipher("XSalsa20", 0, "poly1305"))
	case strings.HasPrefix(fn, "box"), strings.HasPrefix(fn, "kx"), strings.HasPrefix(fn, "scalar"):
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
	case strings.HasPrefix(fn, "sign"):
		c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
	case strings.HasPrefix(fn, "aead_x"), strings.HasPrefix(fn, "secretstream"):
		c.add(Encrypt, algo.NewCipher("XChaCha20", 0, "poly1305"))
	case strings.HasPrefix(fn, "aead_aes"):
		c.add(Encrypt, algo.NewCipher("AES", 256, "gcm"))
	case strings.HasPrefix(fn, "aead_chacha"):
		c.add(Encrypt, algo.NewCipher("ChaCha20", 0, "poly1305"))
	case strings.HasPrefix(fn, "generichash"):
		c.add(Hashing, algo.NewHash("BLAKE2b"))
	case strings.HasPrefix(fn, "pwhash"):
		c.add(Password, algo.Parse("argon2id", "")...)
	case strings.HasPrefix(fn, "kem_xwing"):
		c.add(KeyExchange, algo.NewHybrid("X-Wing", 768))
	case strings.HasPrefix(fn, "kem"):
		c.add(KeyExchange, algo.NewMLKEM(768))
	}
}
