package rules

import (
	"strings"

	"github.com/bitanon/pqc-scanner/internal/algo"
	"github.com/bitanon/pqc-scanner/internal/source"
)

func init() {
	const (
		node   = `(?:require\s*\(\s*|from\s*|import\s*\(\s*)["'](?:node:)?crypto["']|\bcrypto\s*\.\s*\w+`
		tls    = `["'](?:node:)?(?:tls|https|http2)["']|\bhttps\s*\.`
		jwt    = `["'](?:jsonwebtoken|jose|@nestjs/jwt|express-jwt|koa-jwt|jwks-rsa|passport-jwt|fast-jwt|jws)(?:/[^"']*)?["']`
		forge  = `["']node-forge["']|\bforge\s*\.`
		cjs    = `["']crypto-js(?:/[^"']*)?["']|\bCryptoJS\b`
		subtle = `\bsubtle\b`
	)
	register([]rule{
		// Node's crypto module
		{id: "js-hash", needs: node, match: `\bcreateHash\s*\(`, emit: argName(Hashing, 0, algo.Hash)},
		{id: "js-hash", needs: node, match: `\bcrypto\s*\.\s*hash\s*\(`, emit: argName(Hashing, 0, algo.Hash)},
		{id: "js-hmac", needs: node, match: `\bcreateHmac\s*\(`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.str(0)))) }},
		{id: "js-cipher", needs: node, match: `\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(`, emit: func(c *call) {
			// Node takes at least two arguments. One is somebody else's helper.
			if len(c.arguments()) > 1 {
				c.name(Encrypt, c.arg(0), "")
			}
		}},
		{id: "js-keypair", needs: node, match: `\bgenerateKeyPair(?:Sync)?\s*\(`, emit: nodeKeyPair},
		{id: "js-sign", needs: node, match: `\bcreate(?:Sign|Verify)\s*\(`, emit: func(c *call) {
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
		{id: "js-sign", needs: node, match: `\bcrypto\s*\.\s*(?:sign|verify)\s*\(`, emit: func(c *call) {
			c.note(SignVerify, "The key decides the algorithm.", signatureByKey(c.str(0)))
		}},
		{id: "js-ecdh", needs: node, match: `\bcreateECDH\s*\(`, emit: func(c *call) { c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, c.str(0))) }},
		{id: "js-dh", needs: node, match: `\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(`, emit: func(c *call) {
			bits := c.anyNum()
			if n, ok := modpBits[c.str(0)]; ok {
				bits = n
			}
			c.add(KeyExchange, algo.NewDH(bits))
		}},
		{id: "js-dh", needs: node, match: `\bcrypto\s*\.\s*diffieHellman\s*\(`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "js-rsa", needs: node, match: `\b(?:publicEncrypt|privateDecrypt)\s*\(`, emit: func(c *call) {
			pad := "oaep"
			if strings.Contains(c.f.Text(c.whole()), "RSA_PKCS1_PADDING") {
				pad = "pkcs1v15"
			}
			c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding(pad))
		}},
		{id: "js-rsa", needs: node, match: `\b(?:privateEncrypt|publicDecrypt)\s*\(`, emit: fixed(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))},
		{id: "js-kdf", needs: node, match: `\bpbkdf2(?:Sync)?\s*\(`, emit: func(c *call) { c.add(Derive, algo.NewKDF("PBKDF2", knownHash(c.str(4)))) }},
		{id: "js-kdf", needs: node, match: `\b(?:crypto\s*\.\s*)?(scrypt|hkdf)(?:Sync)\s*\(|\bcrypto\s*\.\s*(scrypt|hkdf)\s*\(`, emit: func(c *call) {
			c.add(Derive, algo.Parse(c.group(1)+c.group(2), algo.KDF)...)
		}},

		// Web Crypto
		{id: "js-webcrypto", needs: subtle, match: `\bsubtle\s*(?:\?\s*)?\.\s*(digest|generateKey|importKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|wrapKey|unwrapKey|encapsulateKey|encapsulateBits)\s*\(`, emit: webCrypto},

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
		{id: "js-crypto-js", needs: cjs, match: `\bCryptoJS\s*\.\s*(AES|TripleDES|DES|RC4|Rabbit|Blowfish)\s*\.\s*(?:encrypt|decrypt)\s*\(`, emit: func(c *call) {
			mode := "cbc"
			if m := mustRE(`\bmode\s*\.\s*(ECB|CTR|CFB|OFB|CBC)`).FindStringSubmatch(c.f.Text(c.whole())); m != nil {
				mode = m[1]
			}
			for _, a := range algo.Parse(c.group(1), "") {
				c.add(Encrypt, algo.NewCipher(a.Family, a.Bits, mode))
			}
		}},
		{id: "js-crypto-js", needs: cjs, match: `\bCryptoJS\s*\.\s*(Hmac)?(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160)\s*\(`, emit: func(c *call) {
			n := c.group(2)
			if n == "SHA3" {
				n = "SHA3-512"
			}
			if c.group(1) != "" {
				c.add(MACs, algo.NewHMAC(n))
			} else {
				c.add(Hashing, algo.NewHash(n))
			}
		}},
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
		{id: "js-noble-curves", needs: `["']@noble/(?:curves|ed25519|secp256k1)`, match: `\b(p256|p384|p521|secp256k1|ed25519|x25519|ed448|x448|bls12_381)\s*\.\s*(sign|verify|getSharedSecret|getPublicKey|scalarMult(?:Base)?|keygen|utils|ProjectivePoint|Point)\b`, emit: func(c *call) {
			p, use := algo.Signature, SignVerify
			switch c.group(2) {
			case "getSharedSecret", "scalarMult", "scalarMultBase":
				p, use = algo.KeyAgreement, KeyExchange
			case "getPublicKey", "keygen", "utils", "ProjectivePoint", "Point":
				p, use = algo.PublicKey, KeyGen
			}
			c.add(use, algo.NewEC(p, c.group(1)))
		}},
		{id: "js-noble-pq", needs: `["']@noble/post-quantum`, match: `\b(ml_kem\d+|ml_dsa\d+|slh_dsa_\w+|falcon\d+)\s*\.\s*(?:keygen|sign|verify|encapsulate|decapsulate)\s*\(`, emit: groupName(KeyGen, "")},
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
