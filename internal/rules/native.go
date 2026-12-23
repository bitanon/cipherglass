package rules

import (
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/source"
)

func init() {
	register([]rule{
		// OpenSSL key generation
		{id: "c-openssl-rsa", match: `\b(?:RSA_generate_key(?:_ex)?|EVP_RSA_gen|EVP_PKEY_CTX_set_rsa_keygen_bits)\s*\(`, emit: rsaBits(KeyGen)},
		{id: "c-openssl-keygen", match: `\bEVP_PKEY_Q_keygen\s*\(`, emit: func(c *call) {
			for _, a := range algo.Parse(c.str(2), algo.PublicKey) {
				switch a.Family {
				case "RSA":
					a = algo.NewRSA(algo.PublicKey, c.num(3))
				case "EC":
					a = algo.NewEC(algo.PublicKey, c.str(3))
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "c-openssl-keygen", match: `\bEVP_PKEY_CTX_new_id\s*\(\s*(?:EVP_PKEY|NID)_(\w+)`, emit: func(c *call) {
			n := map[string]string{"RSA_PSS": "RSASSA-PSS", "rsaEncryption": "RSA", "X9_62_id_ecPublicKey": "EC"}[c.group(1)]
			if n == "" {
				n = c.group(1)
			}
			for _, a := range algo.Parse(n, algo.PublicKey) {
				if a.IsPublicKey() {
					c.add(KeyGen, a)
				}
			}
		}},
		{id: "c-openssl-keygen", match: `\bEVP_PKEY_CTX_new_from_name\s*\(`, emit: func(c *call) {
			for _, a := range algo.Parse(c.str(1), algo.PublicKey) {
				c.add(useFor(a), a)
			}
		}},
		{id: "c-openssl-ec", match: `\bEVP_EC_gen\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewEC(algo.PublicKey, c.str(0))) }},
		{id: "c-openssl-ec", match: `\b(?:EC_KEY_new_by_curve_name(?:_ex)?|EC_GROUP_new_by_curve_name(?:_ex)?|EVP_PKEY_CTX_set_ec_paramgen_curve_nid)\s*\([^;)]*\bNID_(\w+)`, emit: func(c *call) {
			c.add(KeyGen, algo.NewEC(algo.PublicKey, c.group(1)))
		}},
		{id: "c-openssl-dsa", match: `\bDSA_generate_(?:key|parameters(?:_ex)?)\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewDSA(c.anyNum())) }},
		{id: "c-openssl-dh", match: `\bDH_(?:generate_key|generate_parameters(?:_ex)?|compute_key)\s*\(|\bSSL_(?:CTX_)?set_tmp_dh(?:_callback)?\s*\(`, emit: func(c *call) {
			c.add(KeyExchange, algo.NewDH(c.anyNum()))
		}},
		{id: "c-openssl-dh", match: `\bDH_get_(\d{4})_(?:256|224|160)\s*\(|\bBN_get_rfc3526_prime_(\d{4})\s*\(`, emit: func(c *call) {
			c.add(KeyExchange, algo.NewDH(source.Literal(c.group(1)+c.group(2)).Int))
		}},

		// OpenSSL operations
		{id: "c-openssl-rsa-encrypt", match: `\bRSA_(?:public_encrypt|private_decrypt)\s*\(`, emit: func(c *call) {
			t := c.f.Text(c.whole())
			a := algo.NewRSA(algo.Encryption, 0)
			if strings.Contains(t, "OAEP") {
				a = a.WithPadding("oaep")
			} else if strings.Contains(t, "RSA_PKCS1_PADDING") {
				a = a.WithPadding("pkcs1v15")
			}
			c.add(Encrypt, a)
		}},
		{id: "c-openssl-rsa-sign", match: `\bRSA_(?:sign|verify|private_encrypt|public_decrypt)\s*\(`, emit: fixed(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))},
		{id: "c-openssl-ecdsa", match: `\bECDSA_(?:do_)?(?:sign|verify)(?:_ex)?\s*\(`, emit: fixed(SignVerify, algo.NewEC(algo.Signature, ""))},
		{id: "c-openssl-ecdh", match: `\bECDH_compute_key\s*\(`, emit: fixed(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))},
		{id: "c-openssl-dsa", match: `\bDSA_(?:do_)?(?:sign|verify)\s*\(`, emit: fixed(SignVerify, algo.NewDSA(0))},
		{id: "c-openssl-cipher", match: `\bEVP_(aes|des|rc4|rc2|bf|idea|cast5|camellia|aria|sm4|chacha20|seed)((?:_\w+)?)\s*\(\s*(?:void\s*)?\)`, emit: func(c *call) {
			n := strings.ReplaceAll(c.group(1)+c.group(2), "_", "-")
			if c.group(1) == "des" && strings.HasPrefix(c.group(2), "_ede") {
				n = "3des" + strings.ReplaceAll(strings.TrimPrefix(strings.TrimPrefix(c.group(2), "_ede3"), "_ede"), "_", "-")
			}
			c.add(Encrypt, algo.Parse(n, "")...)
		}},
		{id: "c-openssl-cipher", match: `\b(?:EVP_CIPHER_fetch|EVP_get_cipherbyname)\s*\(`, emit: func(c *call) {
			i := 0
			if len(c.arguments()) > 1 {
				i = 1
			}
			c.name(Encrypt, c.arg(i), "")
		}},
		{id: "c-openssl-cipher", match: `\b(AES|DES|RC4|BF)_(?:set_(?:encrypt_|decrypt_)?key(?:_checked|_unchecked)?)\s*\(`, emit: func(c *call) {
			for _, a := range algo.Parse(c.group(1), "") {
				if n := c.num(1); a.Family == "AES" && n > 0 {
					a = algo.NewCipher("AES", n, "")
				}
				c.add(Encrypt, a)
			}
		}},
		{id: "c-openssl-digest", match: `\bEVP_(md4|md5|sha1|sha224|sha256|sha384|sha512(?:_\d+)?|sha3_\d+|shake\d+|ripemd160|blake2\w+|sm3|whirlpool)\s*\(\s*(?:void\s*)?\)`, emit: groupName(Hashing, algo.Hash)},
		{id: "c-openssl-digest", match: `\b(?:EVP_MD_fetch|EVP_get_digestbyname)\s*\(`, emit: func(c *call) {
			i := 0
			if len(c.arguments()) > 1 {
				i = 1
			}
			c.name(Hashing, c.arg(i), algo.Hash)
		}},
		{id: "c-openssl-digest", needs: `openssl/|\bCommonCrypto\b|\bwolfssl\b`, match: `\b(?:CC_)?(MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160)(?:_Init)?\s*\(\s*[^)\s]`, emit: groupName(Hashing, algo.Hash)},
		{id: "c-openssl-kdf", match: `\bPKCS5_PBKDF2_HMAC(_SHA1)?\s*\(`, emit: func(c *call) {
			h := ""
			if c.group(1) != "" {
				h = "SHA-1"
			} else if m := mustRE(`EVP_(sha\w+|md5)`).FindStringSubmatch(c.f.Text(c.whole())); m != nil {
				h = knownHash(m[1])
			}
			c.add(Derive, algo.NewKDF("PBKDF2", h))
		}},

		// OpenSSL TLS settings
		{id: "c-openssl-groups", match: `\bSSL_(?:CTX_)?set1_(?:groups|curves)_list\s*\(`, emit: func(c *call) { c.groups(TLSConfig, algo.ParseList(c.str(1), algo.KeyAgreement)) }},
		{id: "c-openssl-ciphers", match: `\bSSL_(?:CTX_)?set_(?:cipher_list|ciphersuites)\s*\(`, emit: func(c *call) { c.add(TLSConfig, algo.ParseList(c.str(1), "")...) }},
		{id: "c-openssl-version", match: `\bSSL_(?:CTX_)?set_max_proto_version\s*\([^,;]*,\s*(\w+)_VERSION\b`, emit: maxTLS},
		{id: "c-openssl-version", match: `\bSSL_(?:CTX_)?set_min_proto_version\s*\([^,;]*,\s*(SSL3|TLS1|TLS1_1)_VERSION\b`, emit: func(c *call) { c.add(TLSConfig, tlsVersion(c.group(1))...) }},
		{id: "c-openssl-version", match: `\b(SSLv3|TLSv1|TLSv1_1|TLSv1_2)_(?:client_|server_)?method\s*\(\s*\)`, emit: func(c *call) { c.add(TLSConfig, tlsVersion(c.group(1))...) }},

		// Mbed TLS, wolfSSL, libsodium, liboqs, Windows, Apple
		{id: "c-mbedtls", match: `\bmbedtls_rsa_gen_key\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.num(3))) }},
		{id: "c-mbedtls", match: `\bmbedtls_(rsa|ecdsa|ecdh|dhm)_(?:pkcs1_(?:sign|verify|encrypt|decrypt)|rsassa_pss_\w+|rsaes_oaep_\w+|write_signature|read_signature|sign|verify|calc_secret|compute_shared|make_public|gen_public|genkey)\s*\(`, emit: func(c *call) {
			switch c.group(1) {
			case "ecdsa":
				c.add(SignVerify, algo.NewEC(algo.Signature, ""))
			case "ecdh":
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))
			case "dhm":
				c.add(KeyExchange, algo.NewDH(0))
			default:
				fn := string(c.f.Code[c.m[0]:c.m[1]])
				if strings.Contains(fn, "crypt") || strings.Contains(fn, "oaep") {
					c.add(Encrypt, algo.NewRSA(algo.Encryption, 0))
				} else {
					c.add(SignVerify, algo.NewRSA(algo.Signature, 0))
				}
			}
		}},
		{id: "c-mbedtls", match: `\bmbedtls_ecp_gen_key\s*\(\s*MBEDTLS_ECP_DP_(\w+)`, emit: func(c *call) { c.add(KeyGen, algo.NewEC(algo.PublicKey, c.group(1))) }},
		{id: "c-mbedtls", match: `\bmbedtls_(md5|sha1|sha256|sha512|ripemd160)(?:_ret)?\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "c-wolfssl", match: `\bwc_(MakeRsaKey|RsaPublicEncrypt|RsaPrivateDecrypt|RsaSSL_Sign|RsaSSL_Verify|ecc_make_key|ecc_sign_hash|ecc_verify_hash|ecc_shared_secret|ed25519_\w+|curve25519_\w+|MlKemKey_\w+|KyberKey_\w+|dilithium_\w+|MlDsaKey_\w+)\s*\(`, emit: wolfSSL},
		{id: "c-libsodium", match: `\b(crypto_(?:box|kx|scalarmult|sign|secretbox|secretstream|aead_\w+|generichash|pwhash|kem)\w*)\s*\(`, emit: func(c *call) {
			if strings.HasSuffix(c.group(1), "bytes") {
				return
			}
			sodium(c, c.group(1))
		}},
		{id: "c-liboqs", match: `\bOQS_(?:KEM|SIG)_alg_(\w+)`, emit: func(c *call) { c.add(KeyGen, algo.Parse(c.group(1), "")...) }},
		{id: "c-cng", match: `\bBCRYPT_(RSA|ECDSA_P\d+|ECDH_P\d+|ECDSA|ECDH|DSA|DH|AES|3DES|DES|RC4|MD5|SHA1|SHA256|SHA384|SHA512|MLKEM|MLDSA)_ALGORITHM\b`, emit: func(c *call) { cngName(c, c.group(1)) }},
		{id: "c-capi", match: `\bCALG_(RSA_KEYX|RSA_SIGN|DES|3DES|RC4|RC2|AES_128|AES_256|MD5|SHA1|SHA_256|ECDH|ECDSA)\b`, emit: func(c *call) {
			switch c.group(1) {
			case "RSA_KEYX":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0))
			case "RSA_SIGN":
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0))
			default:
				for _, a := range algo.Parse(c.group(1), "") {
					c.add(useFor(a), a)
				}
			}
		}},
		{id: "c-apple", match: `\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b`, emit: appleKeyType},
		{id: "c-apple", match: `\bkCCAlgorithm(AES(?:128)?|3DES|DES|RC4|RC2|Blowfish|CAST)\b`, emit: func(c *call) { c.add(Encrypt, algo.Parse(strings.Replace(c.group(1), "CAST", "CAST5", 1), "")...) }},
		// curl
		{id: "c-curl", match: `\bCURLOPT_SSL_EC_CURVES\s*,\s*`, emit: func(c *call) {
			c.groups(TLSConfig, algo.ParseList(c.valueAfter().Str, algo.KeyAgreement))
		}},
	}, source.C, source.CPP)

	register([]rule{
		{id: "swift-cryptokit-curve", match: `\b(P256|P384|P521|Curve25519)\s*\.\s*(Signing|KeyAgreement)\s*\.\s*(PrivateKey|PublicKey)\b`, emit: func(c *call) {
			if c.group(2) == "Signing" {
				c.add(SignVerify, algo.NewEC(algo.Signature, c.group(1)))
			} else {
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, c.group(1)))
			}
		}},
		{id: "swift-cryptokit-pq", match: `\b(MLKEM768|MLKEM1024|MLDSA65|MLDSA87)\s*\.\s*(?:PrivateKey|PublicKey)\b`, emit: groupName(KeyGen, "")},
		{id: "swift-cryptokit-pq", match: `\bXWingMLKEM768X25519\s*\.\s*(?:PrivateKey|PublicKey)\b`, emit: fixed(KeyExchange, algo.NewHybrid("X-Wing", 768))},
		{id: "swift-cryptokit-hash", needs: `\bimport\s+(?:CryptoKit|Crypto)\b`, match: `\b(?:Insecure\s*\.\s*)?(MD5|SHA1|SHA256|SHA384|SHA512)\s*(?:\.\s*hash)?\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "swift-cryptokit-hmac", match: `\bHMAC\s*<\s*(?:Insecure\s*\.\s*)?(\w+)\s*>`, emit: func(c *call) { c.add(MACs, algo.NewHMAC(knownHash(c.group(1)))) }},
		{id: "swift-cryptokit-cipher", match: `\b(AES\s*\.\s*GCM|ChaChaPoly)\s*\.\s*(?:seal|open|SealedBox)\s*\(`, emit: func(c *call) {
			if strings.HasPrefix(c.group(1), "AES") {
				c.add(Encrypt, algo.NewCipher("AES", 0, "gcm"))
			} else {
				c.add(Encrypt, algo.NewCipher("ChaCha20", 0, "poly1305"))
			}
		}},
		{id: "swift-security", match: `\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b`, emit: appleKeyType},
		{id: "swift-commoncrypto", match: `\bCC_(MD5|SHA1|SHA256|SHA384|SHA512)\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "swift-commoncrypto", match: `\bkCCAlgorithm(AES(?:128)?|3DES|DES|RC4)\b`, emit: groupName(Encrypt, "")},
	}, source.Swift)

	register([]rule{
		{id: "rust-rsa", needs: `\brsa\b`, match: `\bRsaPrivateKey\s*::\s*new(?:_with_exp)?\s*\(`, emit: rsaBits(KeyGen)},
		{id: "rust-rsa", needs: `\brsa\b`, match: `\b(Oaep|Pkcs1v15Encrypt|Pkcs1v15Sign|Pss)\s*(?:::\s*new|\b)`, emit: func(c *call) {
			if importLine(c) {
				return
			}
			switch c.group(1) {
			case "Oaep":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("oaep"))
			case "Pkcs1v15Encrypt":
				c.add(Encrypt, algo.NewRSA(algo.Encryption, 0).WithPadding("pkcs1v15"))
			case "Pkcs1v15Sign":
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
			default:
				c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pss"))
			}
		}},
		{id: "rust-openssl", needs: `\bopenssl\b`, match: `\bRsa\s*::\s*generate(?:_with_e)?\s*\(`, emit: rsaBits(KeyGen)},
		{id: "rust-openssl", needs: `\bopenssl\b`, match: `\bNid\s*::\s*(X9_62_PRIME256V1|SECP\w+|BRAINPOOL_\w+)\b`, emit: func(c *call) {
			c.add(KeyGen, algo.NewEC(algo.PublicKey, c.group(1)))
		}},
		{id: "rust-openssl", needs: `\bopenssl\b`, match: `\bCipher\s*::\s*((?:aes|des|rc4|bf|chacha20)_?\w*)\s*\(`, emit: func(c *call) { c.add(Encrypt, algo.Parse(strings.ReplaceAll(c.group(1), "_", "-"), "")...) }},
		{id: "rust-openssl", needs: `\bopenssl\b`, match: `\bMessageDigest\s*::\s*(md5|sha\w+)\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "rust-ring", needs: `\b(?:ring|aws_lc_rs)\b`, match: `\b(?:signature|agreement|digest|aead|hmac|pbkdf2|hkdf|kem)\s*::\s*(RSA_\w+|ECDSA_\w+|ED25519\w*|Ed25519KeyPair|ECDH_\w+|X25519|SHA\w+|AES_\w+|CHACHA20_\w+|HMAC_\w+|PBKDF2_\w+|HKDF_\w+|ML_KEM_\d+|ML_DSA_\d+)\b`, emit: ringName},
		{id: "rust-curves", match: `\b(p256|p384|p521|k256)\s*::\s*(?:(ecdsa|ecdh)\s*::)?\s*\{?\s*(\w+)`, emit: func(c *call) {
			p, use := algo.PublicKey, KeyGen
			switch c.group(2) {
			case "ecdsa":
				p, use = algo.Signature, SignVerify
			case "ecdh":
				p, use = algo.KeyAgreement, KeyExchange
			}
			c.add(use, algo.NewEC(p, c.group(1)))
		}},
		{id: "rust-dalek", match: `\b(ed25519_dalek|x25519_dalek)\s*::`, emit: func(c *call) {
			if strings.HasPrefix(c.group(1), "ed") {
				c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
			} else {
				c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
			}
		}},
		{id: "rust-hash", needs: `\b(?:sha1|sha2|sha3|md5|md_5|ripemd|blake2|blake3)\b`, match: `\b(Sha1|Sha224|Sha256|Sha384|Sha512|Sha3_\d+|Md5|Ripemd160|Blake2b512|Blake2s256)\s*::\s*(?:new|digest|default)\b`, emit: groupName(Hashing, algo.Hash)},
		{id: "rust-hash", match: `\b(md5)\s*::\s*compute\s*\(|\b(blake3)\s*::\s*hash\s*\(`, emit: func(c *call) { c.add(Hashing, algo.NewHash(c.group(1)+c.group(2))) }},
		{id: "rust-aead", match: `\b(Aes128Gcm|Aes256Gcm|Aes128GcmSiv|Aes256GcmSiv|XChaCha20Poly1305|ChaCha20Poly1305)\s*::\s*(?:new|new_from_slice|generate_key)\b`, emit: func(c *call) {
			g := c.group(1)
			switch {
			case g[0] == 'X':
				c.add(Encrypt, algo.NewCipher("XChaCha20", 0, "poly1305"))
			case g[0] == 'C':
				c.add(Encrypt, algo.NewCipher("ChaCha20", 0, "poly1305"))
			default:
				m := "gcm"
				if strings.HasSuffix(g, "Siv") {
					m = "gcm-siv"
				}
				bits := 256
				if strings.HasPrefix(g, "Aes128") {
					bits = 128
				}
				c.add(Encrypt, algo.NewCipher("AES", bits, m))
			}
		}},
		{id: "rust-pq", match: `\b(MlKem(?:512|768|1024)|MlDsa(?:44|65|87)|mlkem(?:512|768|1024)|mldsa(?:44|65|87)|kyber(?:512|768|1024)|dilithium[235])\s*::`, emit: groupName(KeyGen, "")},
		{id: "rust-jwt", needs: `\bjsonwebtoken\b`, match: `\bAlgorithm\s*::\s*((?:[REPH]S(?:256|384|512))|EdDSA)\b`, emit: groupName(Tokens, algo.Signature)},
		{id: "rust-rustls-groups", needs: `\brustls\b`, match: `\bkx_group\s*::\s*(SECP\w+|X25519(?:MLKEM768)?)\b`, emit: func(c *call) {
			c.add(TLSConfig, algo.Parse(strings.ToLower(c.group(1)), algo.KeyAgreement)...)
		}},
	}, source.Rust)
}

func importLine(c *call) bool {
	line, _ := c.f.Position(c.m[0])
	t := strings.TrimSpace(c.f.Line(line))
	return strings.HasPrefix(t, "use ") || strings.HasPrefix(t, "pub use ")
}

func ringName(c *call) {
	if importLine(c) {
		return
	}
	g := c.group(1)
	switch {
	case strings.HasPrefix(g, "RSA_PSS"):
		c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pss"))
	case strings.HasPrefix(g, "RSA_"):
		c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
	case strings.HasPrefix(g, "ECDSA_"):
		c.add(SignVerify, algo.NewEC(algo.Signature, strings.Split(g, "_")[1]))
	case strings.HasPrefix(strings.ToUpper(g), "ED25519"):
		c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
	case strings.HasPrefix(g, "ECDH_"):
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, strings.TrimPrefix(g, "ECDH_")))
	case g == "X25519":
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
	case strings.HasPrefix(g, "SHA1"):
		c.add(Hashing, algo.NewHash("SHA-1"))
	case strings.HasPrefix(g, "HKDF_"), strings.HasPrefix(g, "PBKDF2_"):
		k, _, _ := strings.Cut(g, "_")
		c.add(Derive, algo.NewKDF(k, ""))
	default:
		for _, a := range algo.Parse(strings.ReplaceAll(g, "_", "-"), "") {
			c.add(useFor(a), a)
		}
	}
}

func appleKeyType(c *call) {
	bits := 0
	line, _ := c.f.Position(c.m[0])
	from := c.m[0]
	for from > 0 && line-lineOf(c, from) < 6 {
		from--
	}
	window := source.Span{Start: from, End: min(len(c.f.Bare), c.m[1]+400)}
	if m := mustRE(`kSecAttrKeySizeInBits[^,\]}]*?:\s*(\w+)`).FindSubmatchIndex(c.f.Bare[window.Start:window.End]); m != nil {
		bits = c.f.Resolve(string(c.f.Code[window.Start+m[2] : window.Start+m[3]])).Int
	}
	if c.group(1) == "RSA" {
		c.add(KeyGen, algo.NewRSA(algo.PublicKey, bits))
		return
	}
	c.add(KeyGen, algo.NewEC(algo.PublicKey, map[int]string{256: "p256", 384: "p384", 521: "p521"}[bits]))
}

func lineOf(c *call, off int) int { l, _ := c.f.Position(off); return l }

func wolfSSL(c *call) {
	switch g := c.group(1); {
	case g == "MakeRsaKey":
		c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.num(1)))
	case strings.HasPrefix(g, "RsaSSL"):
		c.add(SignVerify, algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15"))
	case strings.HasPrefix(g, "Rsa"):
		c.add(Encrypt, algo.NewRSA(algo.Encryption, 0))
	case g == "ecc_make_key":
		c.add(KeyGen, algo.NewEC(algo.PublicKey, map[int]string{32: "p256", 48: "p384", 66: "p521"}[c.num(1)]))
	case g == "ecc_shared_secret":
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, ""))
	case strings.HasPrefix(g, "ecc_"):
		c.add(SignVerify, algo.NewEC(algo.Signature, ""))
	case strings.HasPrefix(g, "ed25519"):
		c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
	case strings.HasPrefix(g, "curve25519"):
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, "x25519"))
	case strings.HasPrefix(g, "MlKem"), strings.HasPrefix(g, "Kyber"):
		c.add(KeyExchange, algo.NewMLKEM(0))
	default:
		c.add(SignVerify, algo.NewMLDSA(0))
	}
}

func cngName(c *call, name string) {
	fam, curve, _ := strings.Cut(name, "_")
	switch fam {
	case "ECDSA":
		c.add(SignVerify, algo.NewEC(algo.Signature, curve))
	case "ECDH":
		c.add(KeyExchange, algo.NewEC(algo.KeyAgreement, curve))
	default:
		for _, a := range algo.Parse(name, algo.PublicKey) {
			c.add(useFor(a), a)
		}
	}
}
