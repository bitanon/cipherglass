package rules

import (
	"regexp"
	"strings"

	"github.com/bitanon/pqc-scanner/internal/algo"
	"github.com/bitanon/pqc-scanner/internal/source"
)

func init() {
	const (
		net   = `\bSystem\s*\.\s*Security\b|\bMicrosoft\s*\.\s*IdentityModel\b`
		token = `\bIdentityModel\b|\bSecurityAlgorithms\b`
	)
	register([]rule{
		{id: "cs-rsa", needs: net, match: `\bRSA\s*\.\s*Create\s*\(|\bnew\s+RSA(?:CryptoServiceProvider|Cng|OpenSsl)\s*\(`, emit: rsaBits(KeyGen)},
		{id: "cs-rsa", needs: net, match: `\bRSAEncryptionPadding\s*\.\s*(Oaep|Pkcs1)`, emit: func(c *call) {
			c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding(map[string]string{"Oaep": "oaep", "Pkcs1": "pkcs1v15"}[c.group(1)]))
		}},
		{id: "cs-rsa", needs: net, match: `\bRSASignaturePadding\s*\.\s*(Pss|Pkcs1)`, emit: func(c *call) {
			c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding(map[string]string{"Pss": "pss", "Pkcs1": "pkcs1v15"}[c.group(1)]))
		}},
		{id: "cs-ec", needs: net, match: `\b(?:new\s+)?(ECDsa|ECDiffieHellman)(?:\s*\.\s*Create|Cng|OpenSsl)\s*\(`, emit: func(c *call) {
			p, use := algo.Signature, KeyGen
			if c.group(1) != "ECDsa" {
				p, use = algo.KeyAgreement, KeyExchange
			}
			t := c.f.Text(c.whole())
			curve := lastCurve(t)
			if m := mustRE(`\bnist(P\d+)\b`).FindStringSubmatch(t); m != nil {
				curve = m[1]
			}
			if n := c.num(0); curve == "" && n > 0 {
				curve = map[int]string{256: "p256", 384: "p384", 521: "p521"}[n]
			}
			c.add(use, algo.NewEC(p, curve))
		}},
		{id: "cs-dsa", needs: net, match: `\bDSA\s*\.\s*Create\s*\(|\bnew\s+DSA(?:CryptoServiceProvider|Cng)\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewDSA(c.anyNum())) }},
		{id: "cs-pq", needs: net, match: `\b(MLKem|MLDsa|SlhDsa)Algorithm\s*\.\s*(\w+)`, emit: func(c *call) {
			c.add(KeyGen, algo.Parse(c.group(2), "")...)
		}},
		{id: "cs-cipher", needs: net, match: `\b(Aes|AesGcm|AesCcm|TripleDES|DES|RC2|Rijndael|ChaCha20Poly1305)\s*\.\s*Create\s*\(|\bnew\s+(Aes|AesGcm|AesCcm|TripleDES|DES|RC2|Rijndael|ChaCha20Poly1305)(?:CryptoServiceProvider|Managed|Cng)?\s*\(`, emit: func(c *call) {
			g := c.group(1) + c.group(2)
			switch g {
			case "AesGcm":
				g = "aes-gcm"
			case "AesCcm":
				g = "aes-ccm"
			case "ChaCha20Poly1305":
				g = "chacha20-poly1305"
			}
			c.add(Encrypt, algo.Parse(g, "")...)
		}},
		{id: "cs-cipher", needs: net, match: `\bCipherMode\s*\.\s*ECB\b`, emit: fixed(Encrypt, algo.Algorithm{Name: "ECB mode", Family: "unknown", Primitive: algo.BlockCipher, Mode: "ecb"})},
		{id: "cs-hash", needs: net, match: `\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\.\s*(?:Create|HashData|TryHashData|HashDataAsync)\s*\(|\bnew\s+(MD5|SHA1|SHA256|SHA384|SHA512)(?:CryptoServiceProvider|Managed|Cng)\s*\(`, emit: func(c *call) {
			c.add(Hashing, algo.NewHash(c.group(1)+c.group(2)))
		}},
		{id: "cs-hmac", needs: net, match: `\bHMAC(MD5|SHA1|SHA256|SHA384|SHA512)\b\s*(?:\(|\.\s*HashData)`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(c.group(1))) }},
		{id: "cs-kdf", needs: net, match: `\bRfc2898DeriveBytes\b\s*(?:\.\s*Pbkdf2\s*)?\(`, emit: func(c *call) {
			h := ""
			if m := mustRE(`\bHashAlgorithmName\s*\.\s*(\w+)`).FindStringSubmatch(c.f.Text(c.whole())); m != nil {
				h = knownHash(m[1])
			}
			c.add(Derive, algo.NewKDF("PBKDF2", h))
		}},
		{id: "cs-jwt", needs: token, match: `\bSecurityAlgorithms\s*\.\s*(RsaSha|EcdsaSha|HmacSha|RsaSsaPssSha)(256|384|512)(?:Signature)?\b`, emit: func(c *call) {
			p := map[string]string{"RsaSha": "RS", "EcdsaSha": "ES", "HmacSha": "HS", "RsaSsaPssSha": "PS"}[c.group(1)]
			c.add(Tokens, algo.Parse(p+c.group(2), algo.Signature)...)
		}},
		{id: "cs-jwt", needs: token, match: `\bSecurityAlgorithms\s*\.\s*(RsaOAEP|RsaPKCS1|EcdhEs\w*)\b`, emit: func(c *call) {
			switch g := c.group(1); {
			case g == "RsaOAEP":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("oaep"))
			case g == "RsaPKCS1":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))
			default:
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))
			}
		}},
		{id: "cs-tls", match: `\b(?:SslProtocols|SecurityProtocolType)\s*\.\s*(Ssl2|Ssl3|Tls11|Tls12|Tls13|Tls)\b`, emit: func(c *call) {
			// TLS 1.2 beside TLS 1.3 is a fallback, and not a cap.
			line, _ := c.f.Position(c.m[0])
			for _, a := range tlsVersion(c.group(1)) {
				switch a.Name {
				case "TLS 1.3":
				case "TLS 1.2":
					if !strings.Contains(c.f.Line(line), "Tls13") {
						c.note(TLSConfig, tls12Note, a)
					}
				default:
					c.add(TLSConfig, a)
				}
			}
		}},
	}, source.CSharp)

	register([]rule{
		{id: "php-openssl-key", match: `\bopenssl_pkey_new\s*\(`, emit: phpKeyNew},
		{id: "php-openssl-cipher", match: `\bopenssl_(?:encrypt|decrypt)\s*\(`, emit: argName(Encrypt, 1, "")},
		{id: "php-openssl-rsa", match: `\bopenssl_(?:public_encrypt|private_decrypt|seal|open)\s*\(`, emit: func(c *call) {
			pad := "pkcs1v15"
			if strings.Contains(c.f.Text(c.whole()), "OAEP") {
				pad = "oaep"
			}
			c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding(pad))
		}},
		{id: "php-openssl-sign", match: `\bopenssl_(?:sign|verify)\s*\(`, emit: func(c *call) {
			c.note(SignVerify, "The key decides the algorithm: RSA, DSA or ECDSA.", signatureByKey(""))
		}},
		{id: "php-hash", match: `(?:^|[^\w>:$\\]|\\)(md5|sha1)(?:_file)?\s*\(`, emit: func(c *call) {
			if !phpDeclares(c) {
				c.add(Hashing, algo.NewHash(c.group(1)))
			}
		}},
		{id: "php-hash", match: `(?:^|[^\w>:$])hash(?:_file|_init)?\s*\(`, emit: func(c *call) {
			if !phpDeclares(c) {
				c.add(Hashing, algo.Parse(c.str(0), algo.Hash)...)
			}
		}},
		{id: "php-hmac", match: `(?:^|[^\w>:$])hash_hmac(?:_file)?\s*\(`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.str(0)))) }},
		{id: "php-kdf", match: `(?:^|[^\w>:$])hash_(pbkdf2|hkdf)\s*\(`, emit: func(c *call) {
			c.add(Derive, algo.NewKDF(strings.ToUpper(c.group(1)), knownHash(c.str(0))))
		}},
		{id: "php-sodium", match: `\b(?:sodium_)(crypto_(?:box|kx|scalarmult|sign|secretbox|secretstream|aead_\w+|generichash|pwhash)\w*)\s*\(`, emit: func(c *call) { sodium(c, c.group(1)) }},
		{id: "php-mcrypt", match: `\bMCRYPT_(DES|3DES|TRIPLEDES|RIJNDAEL_\d+|BLOWFISH|RC2|ARCFOUR|CAST_128)\b`, emit: func(c *call) {
			c.add(Encrypt, algo.Parse(strings.ReplaceAll(c.group(1), "CAST_", "cast"), "")...)
		}},
		{id: "php-jwt", needs: `\bJWT\b|\bJose\b|\bLcobucci\b`, match: `\bJWT\s*::\s*encode\s*\(`, emit: func(c *call) {
			c.add(Tokens, algo.Parse(c.str(2), algo.Signature)...)
		}},
		{id: "php-jwt", needs: `\bJWT\b`, match: `\bnew\s+Key\s*\(`, emit: func(c *call) {
			if s := c.str(1); reJOSE.MatchString(s) {
				c.add(Tokens, algo.Parse(s, algo.Signature)...)
			}
		}},
		{id: "php-phpseclib", needs: `\bphpseclib\d?\b`, match: `\b(RSA|EC|DSA|DH)\s*::\s*createKey\s*\(`, emit: func(c *call) {
			switch c.group(1) {
			case "RSA":
				bits := c.anyNum()
				if len(c.arguments()) == 0 {
					bits = 0
				}
				c.add(KeyGen, algo.NewRSA(algo.PublicKey, bits))
			case "EC":
				c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(0)))
			case "DSA":
				c.add(KeyGen, algo.NewDSA(c.anyNum()))
			default:
				c.add(KeyExchange, algo.NewDH(c.anyNum()))
			}
		}},
		{id: "php-password", match: `\bpassword_hash\s*\(`, emit: func(c *call) {
			switch t := c.arg(1); {
			case strings.Contains(t, "ARGON2ID"):
				c.add(Password, algo.Parse("argon2id", "")...)
			case strings.Contains(t, "ARGON2I"):
				c.add(Password, algo.Parse("argon2i", "")...)
			default:
				c.add(Password, algo.NewKDF("bcrypt", ""))
			}
		}},
	}, source.PHP)

	register([]rule{
		{id: "rb-openssl-rsa", match: `\bPKey\s*::\s*RSA\s*(?:\.|::)\s*(?:new|generate)\b\s*[( ]\s*(\w+)`, emit: func(c *call) {
			n := c.f.Resolve(c.group(1)).Int
			if n == 0 {
				c.add(KeyImport, algo.NewRSA(algo.PublicKey, 0))
				return
			}
			c.add(KeyGen, algo.NewRSA(algo.PublicKey, n))
		}},
		{id: "rb-openssl-ec", match: `\bPKey\s*::\s*EC\s*(?:\.|::)\s*(?:new|generate)\b`, emit: func(c *call) {
			s := c.f.Strings(c.whole())
			curve := ""
			if len(s) > 0 {
				curve = s[0]
			}
			c.add(KeyGen, algo.NewEC(algo.PublicKey, curve))
		}},
		{id: "rb-openssl-dsa", match: `\bPKey\s*::\s*(DSA|DH)\s*(?:\.|::)\s*(?:new|generate)\b\s*\(?\s*(\d*)`, emit: func(c *call) {
			n := source.Literal(c.group(2)).Int
			if c.group(1) == "DSA" {
				c.add(KeyGen, algo.NewDSA(n))
			} else {
				c.add(KeyExchange, algo.NewDH(n))
			}
		}},
		{id: "rb-openssl-key", match: `\bPKey\s*\.\s*(?:generate_key|new_raw_(?:private|public)_key)\s*\(?`, emit: func(c *call) {
			name := c.f.Text(c.whole())
			name, _, _ = strings.Cut(strings.TrimSpace(name), ",")
			if v := c.f.Resolve(strings.Trim(name, "() ")); v.IsStr {
				for _, a := range algo.Parse(v.Str, "") {
					c.add(useFor(a), a)
				}
			}
		}},
		{id: "rb-openssl-cipher", match: `\bCipher(?:\s*::\s*Cipher)?\s*(?:\.|::)\s*new\s*\(?\s*["']([^"'\n]+)["']`, inStrings: true, emit: groupName(Encrypt, "")},
		{id: "rb-openssl-cipher", match: `\bCipher\s*::\s*AES(?:(128|192|256))?\s*\.\s*new`, emit: func(c *call) {
			c.add(Encrypt, algo.NewCipher("AES", source.Literal(c.group(1)).Int, ""))
		}},
		{id: "rb-digest", match: `\bDigest\s*::\s*(MD5|SHA1|SHA256|SHA384|SHA512|SHA2|RMD160)\b`, emit: groupName(Hashing, algo.Hash)},
		{id: "rb-digest", match: `\bDigest\s*(?:\.|::)\s*new\s*\(?\s*["']([^"'\n]+)["']`, inStrings: true, emit: groupName(Hashing, algo.Hash)},
		{id: "rb-hmac", match: `\bHMAC\s*(?:\.|::)\s*(?:hex)?digest\s*\(?\s*["']([^"'\n]+)["']`, inStrings: true, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.group(1)))) }},
		{id: "rb-jwt", needs: `\bJWT\b`, match: `\bJWT\s*\.\s*(?:encode|decode)\b`, emit: func(c *call) {
			for _, s := range c.f.Strings(c.whole()) {
				if reJOSE.MatchString(s) {
					c.add(Tokens, algo.Parse(s, algo.Signature)...)
				}
			}
		}},
		{id: "rb-nacl", needs: `\bRbNaCl\b`, match: `\bRbNaCl\s*::\s*(PrivateKey|SimpleBox|Box|SealedBox|SigningKey|VerifyKey|SecretBox)\b`, emit: func(c *call) {
			switch c.group(1) {
			case "SigningKey", "VerifyKey":
				c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
			case "SecretBox", "SimpleBox":
				c.add(Encrypt, algo.NewCipher("XSalsa20", 0, "poly1305"))
			default:
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
			}
		}},
		{id: "rb-tls", match: `\b(?:ssl_version|max_version)\s*=\s*:?["']?(SSLv3|TLSv1(?:_[12])?)\b`, inStrings: true, emit: maxTLS},
		{id: "rb-tls", match: `\bmax_version\s*[=:]\s*(?:OpenSSL\s*::\s*)?SSL\s*::\s*(TLS1(?:_[12])?)_VERSION\b`, emit: maxTLS},
		{id: "rb-password", needs: `\bBCrypt\b`, match: `\bBCrypt\s*::\s*Password\s*\.\s*create\b`, emit: fixed(Password, algo.NewKDF("bcrypt", ""))},
	}, source.Ruby)

	const (
		castle    = `package:(?:pointycastle|encrypt|basic_utils|fast_rsa)/`
		dartCrypt = `package:(?:cryptography(?:_\w+)?)/`
		dartHash  = `package:(?:crypto|hashlib)/`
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
		{id: "dart-pointycastle-digest", needs: castle, match: `\b(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160)Digest\s*\(`, emit: groupName(Hashing, algo.Hash)},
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
		{id: "dart-cryptography-cipher", needs: dartCrypt, match: `\bAes(Gcm|Cbc|Ctr)\s*\.\s*with(128|192|256)bits\s*\(`, emit: func(c *call) {
			c.add(Encrypt, algo.NewCipher("AES", source.Literal(c.group(2)).Int, c.group(1)))
		}},
		{id: "dart-hash", needs: dartHash, match: `(?:^|[^\w.])(md5|sha1|sha224|sha256|sha384|sha512)\s*\.\s*(?:convert|bind|startChunkedConversion|string|createSink)\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "dart-hash", needs: `package:hashlib/`, match: `\b(md5|sha1|sha224|sha256|sha384|sha512)sum\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "dart-hmac", needs: dartHash, match: `\bHmac\s*\(`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.arg(0)))) }},
		{id: "dart-cipherlib", needs: `package:cipherlib/`, match: `\bMLKEM\s*\.\s*kem(512|768|1024)\s*\(`, emit: func(c *call) {
			c.add(KeyExchange, algo.NewMLKEM(source.Literal(c.group(1)).Int))
		}},
		{id: "dart-jwt", needs: `package:(?:dart_jsonwebtoken|jose(?:_plus)?)/`, match: `\bJWTAlgorithm\s*\.\s*(\w+)`, emit: groupName(Tokens, algo.Signature)},
	}, source.Dart)
}

// phpDeclares reports a function declaration with the name of a built-in.
func phpDeclares(c *call) bool {
	before := strings.TrimRight(string(c.f.Bare[max(0, c.m[0]-30):c.m[0]+1]), " \t\n")
	return strings.HasSuffix(before, "function")
}

func phpKeyNew(c *call) {
	span := c.whole()
	text := c.f.Text(span)
	if len(c.arguments()) == 1 && strings.HasPrefix(text, "($") {
		// The options are in a variable, usually an array just above.
		name := strings.Trim(text, "() ")
		if m := mustRE(regexp.QuoteMeta(strings.ToValidUTF8(name, "?"))+`\s*=\s*(?:array\s*)?[\[(]`).FindAllIndex(c.f.Bare[:c.m[0]], -1); len(m) > 0 {
			open := m[len(m)-1][1] - 1
			_, end := c.f.Args(open)
			span = source.Span{Start: open, End: end}
			text = c.f.Text(span)
		}
	}
	get := func(k string) source.Value {
		if s, ok := c.f.Key(span, k); ok {
			return c.f.Resolve(c.f.Text(s))
		}
		return source.Value{}
	}
	curve := get("curve_name").Str
	switch {
	case strings.Contains(text, "KEYTYPE_EC") || curve != "":
		c.add(KeyGen, algo.NewEC(algo.PublicKey, curve))
	case strings.Contains(text, "KEYTYPE_DSA"):
		c.add(KeyGen, algo.NewDSA(get("private_key_bits").Int))
	case strings.Contains(text, "KEYTYPE_DH"):
		c.add(KeyGen, algo.NewDH(get("private_key_bits").Int))
	default:
		c.add(KeyGen, algo.NewRSA(algo.PublicKey, get("private_key_bits").Int))
	}
}
