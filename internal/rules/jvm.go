package rules

import (
	"regexp"
	"strings"

	"github.com/bitanon/cipherglass/internal/algo"
	"github.com/bitanon/cipherglass/internal/source"
)

func init() {
	const (
		jca     = `\b(?:java\.security|javax\.crypto|KeyPairGenerator|MessageDigest|Cipher|KeyAgreement)\b`
		jsse    = `\bjavax\.net\.ssl\b|\bSSLContext\b|\bokhttp3\b|\bio\.netty\b`
		bc      = `\borg\.(?:bouncycastle|spongycastle)\b`
		tinkPkg = `\bcom\.google\.crypto\.tink\b`
		tokens  = `\bio\.jsonwebtoken\b|\bcom\.auth0\b|\bcom\.nimbusds\b|\borg\.jose4j\b|\bspringframework\.security\b`
	)
	register([]rule{
		{id: "java-cipher", needs: jca, match: `\bCipher\s*\.\s*getInstance\s*\(`, emit: argName(Encrypt, 0, algo.Encryption)},
		{id: "java-keypair", needs: jca, match: `\bKeyPairGenerator\s*\.\s*getInstance\s*\(`, emit: func(c *call) { javaKeyGen(c, algo.PublicKey) }},
		{id: "java-keygen", needs: jca, match: `\bKeyGenerator\s*\.\s*getInstance\s*\(`, emit: func(c *call) { javaKeyGen(c, "") }},
		{id: "java-key-factory", needs: jca, match: `\b(?:KeyFactory|AlgorithmParameters|AlgorithmParameterGenerator)\s*\.\s*getInstance\s*\(`, emit: func(c *call) {
			for _, a := range algo.Parse(c.str(0), algo.PublicKey) {
				if a.IsPublicKey() {
					c.add(KeyImport, a)
				}
			}
		}},
		{id: "java-signature", needs: jca, match: `\bSignature\s*\.\s*getInstance\s*\(`, emit: argName(SignVerify, 0, algo.Signature)},
		{id: "java-agreement", needs: jca, match: `\bKeyAgreement\s*\.\s*getInstance\s*\(`, emit: argName(KeyExchange, 0, algo.KeyAgreement)},
		{id: "java-kem", needs: `\bKEM\b`, match: `\bKEM\s*\.\s*getInstance\s*\(`, emit: argName(KeyExchange, 0, algo.KEM)},
		{id: "java-digest", needs: jca, match: `\bMessageDigest\s*\.\s*getInstance\s*\(`, emit: argName(Hashing, 0, algo.Hash)},
		{id: "java-mac", needs: jca, match: `\bMac\s*\.\s*getInstance\s*\(`, emit: argName(MACs, 0, algo.MAC)},
		{id: "java-secret-factory", needs: jca, match: `\bSecretKeyFactory\s*\.\s*getInstance\s*\(`, emit: argName(Derive, 0, algo.KDF)},
		{id: "java-kdf", needs: `\bjavax\.crypto\.KDF\b`, match: `\bKDF\s*\.\s*getInstance\s*\(`, emit: argName(Derive, 0, algo.KDF)},
		{id: "java-curve", needs: jca, match: `\bECGenParameterSpec\s*\(`, emit: argName(KeyGen, 0, algo.PublicKey)},
		{id: "java-curve", needs: jca, match: `\bNamedParameterSpec\s*\.\s*(X25519|X448|ED25519|ED448|ML_KEM_\d+|ML_DSA_\d+)\b`, emit: func(c *call) {
			c.add(KeyGen, algo.Parse(strings.ToLower(c.group(1)), algo.PublicKey)...)
		}},
		{id: "java-rsa-spec", needs: jca, match: `\bRSAKeyGenParameterSpec\s*\(`, emit: rsaBits(KeyGen)},

		// TLS
		{id: "java-tls-context", needs: jsse, match: `\bSSLContext\s*\.\s*getInstance\s*\(`, emit: func(c *call) {
			switch v := c.str(0); v {
			case "SSL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2":
				if v == "SSL" {
					v = "SSLv3"
				}
				for _, a := range tlsVersion(v) {
					n := ""
					if a.Name == "TLS 1.2" {
						n = tls12Note
					}
					c.note(TLSConfig, n, a)
				}
			}
		}},
		{id: "java-tls-protocols", needs: jsse, match: `\.\s*(?:setEnabledProtocols|setProtocols|protocols)\s*\(`, emit: func(c *call) { c.protocols(c.f.Strings(c.whole())) }},
		{id: "java-tls-suites", needs: jsse, match: `\.\s*(?:setEnabledCipherSuites|setCipherSuites)\s*\(`, emit: func(c *call) {
			c.add(TLSConfig, algo.ParseList(strings.Join(c.f.Strings(c.whole()), ":"), "")...)
		}},
		{id: "java-tls-groups", needs: jsse, match: `\.\s*setNamedGroups\s*\(`, emit: func(c *call) {
			c.groups(TLSConfig, algo.ParseList(strings.Join(c.f.Strings(c.whole()), ":"), algo.KeyAgreement))
		}},
		{id: "java-tls-groups", match: `jdk\.tls\.namedGroups["']?\s*,\s*["']([^"']+)`, inStrings: true, emit: func(c *call) {
			c.groups(TLSConfig, algo.ParseList(c.group(1), algo.KeyAgreement))
		}},

		// Tokens
		{id: "java-jwt", needs: tokens, match: `\b(?:SignatureAlgorithm|Jwts\s*\.\s*SIG|JWSAlgorithm|MacAlgorithm)\s*\.\s*((?:[REPH]S(?:256|384|512))|ES256K|EdDSA|Ed25519)\b`, emit: groupName(Tokens, algo.Signature)},
		{id: "java-jwt", needs: tokens, match: `\bAlgorithm\s*\.\s*(RSA|ECDSA|HMAC)(256K?|384|512)\s*\(`, emit: func(c *call) {
			p := map[string]string{"RSA": "RS", "ECDSA": "ES", "HMAC": "HS"}[c.group(1)]
			c.add(Tokens, algo.Parse(p+c.group(2), algo.Signature)...)
		}},
		{id: "java-jwe", needs: tokens, match: `\bJWEAlgorithm\s*\.\s*(RSA_OAEP(?:_\d+)?|RSA1_5|ECDH_ES(?:_A\d+KW)?)\b`, emit: func(c *call) {
			s := strings.Replace(c.group(1), "ECDH_ES_", "ECDH-ES+", 1)
			c.add(Encrypt, algo.Parse(strings.Replace(s, "ECDH_ES", "ECDH-ES", 1), algo.Encryption)...)
		}},

		// Bouncy Castle's own API
		{id: "java-bc-key", needs: bc, match: `\bnew\s+(RSA|EC|DSA|DH|ElGamal|Ed25519|Ed448|X25519|X448|MLKEM|MLDSA|SLHDSA|Kyber|Dilithium)KeyPairGenerator\s*\(|\b(RSA|EC|DSA|DH|Ed25519|Ed448|X25519|X448|MLKEM|MLDSA|SLHDSA)KeyPairGenerator\s*\(\s*\)`, emit: func(c *call) {
			c.add(KeyGen, algo.Parse(c.group(1)+c.group(2), algo.PublicKey)...)
		}},
		{id: "java-bc-rsa-params", needs: bc, match: `\bRSAKeyGenerationParameters\s*\(`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, c.num(2))) }},
		{id: "java-bc-engine", needs: bc, match: `\b(RSA|ElGamal|SM2)(?:Blinded)?Engine\s*\(`, emit: groupName(Encrypt, algo.Encryption)},
		{id: "java-tink", needs: tinkPkg, match: `\bX25519\s*\.\s*(?:generatePrivateKey|publicFromPrivate|computeSharedSecret)\s*\(`, emit: named(KeyExchange, "x25519", algo.KeyAgreement)},
		{id: "java-tink", needs: tinkPkg, match: `\bEd25519(?:Sign|Verify)\s*(?:\(|\.\s*KeyPair\b)`, emit: named(SignVerify, "ed25519", algo.Signature)},
		{id: "java-bc-signer", needs: bc, match: `\b(Ed25519|Ed448|ECDSA|DSA|RSADigest|PSS|SM2|MLDSA|SLHDSA)(?:ph|ctx)?Signer\s*\(`, emit: func(c *call) {
			g := c.group(1)
			switch g {
			case "RSADigest":
				g = "rs256"
			case "PSS":
				g = "RSASSA-PSS"
			}
			for _, a := range algo.Parse(g, algo.Signature) {
				a.Digest = ""
				c.add(SignVerify, a)
			}
		}},
		{id: "java-bc-agreement", needs: bc, match: `\b(X25519|X448|ECDH|ECDHC|ECMQV|DH)(?:Basic)?Agreement\s*\(`, emit: groupName(KeyExchange, algo.KeyAgreement)},
		{id: "java-bc-content-signer", needs: bc, match: `\b(?:JcaContentSignerBuilder|JcaContentVerifierProviderBuilder)\s*\(`, emit: argName(CertUse, 0, algo.Signature)},
		{id: "java-bc-digest", needs: bc, match: `\bnew\s+(SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|MD[245]|RIPEMD\d+|SM3|Blake2[bs]|Blake3|Whirlpool)Digest\s*\(`, emit: func(c *call) {
			n := c.group(1)
			if n == "SHA3" {
				n = "SHA3-256"
			}
			c.add(Hashing, algo.Parse(n, algo.Hash)...)
		}},
		{id: "java-bc-cipher", needs: bc, match: `\bnew\s+(AES|DES|DESede|RC4|RC2|Blowfish|Twofish|Camellia|ChaCha|SM4|Salsa20)(?:Fast|Light|7539|Legacy)?Engine\s*\(`, emit: groupName(Encrypt, "")},

		// Helpers
		{id: "java-digest-utils", needs: `\bDigestUtils\b`, match: `\bDigestUtils\s*\.\s*(md5|sha1|sha256|sha384|sha512|sha)(?:Hex|DigestAsHex|Digest)?\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "java-guava-hashing", needs: `\bcom\.google\.common\.hash\b`, match: `\bHashing\s*\.\s*(md5|sha1|sha256|sha384|sha512)\s*\(`, emit: groupName(Hashing, algo.Hash)},
		{id: "java-password", needs: `\bspringframework\.security\b|\bBCrypt\b`, match: `\b(BCrypt|SCrypt|Argon2|Pbkdf2)PasswordEncoder\s*\(`, emit: groupName(Password, algo.KDF)},
		{id: "java-tink", needs: `\bcom\.google\.crypto\.tink\b`, match: `["'](ECIES_P256|ECDSA_P\d+|ED25519|RSA_SSA_P\w+?_\d+|DHKEM_X25519|DHKEM_P256|AES\d+_GCM|AES\d+_CTR|CHACHA20_POLY1305)`, inStrings: true, emit: tink},
	}, source.Java, source.Kotlin, source.Scala)
}

// javaKeyGen reads the key size from initialize(...) or init(...) on the
// variable the generator is stored in.
func javaKeyGen(c *call, hint algo.Primitive) {
	v := c.f.Resolve(c.arg(0))
	if !v.IsStr {
		c.unknown(KeyGen)
		return
	}
	list := algo.Parse(v.Str, hint)
	if len(list) == 0 {
		return
	}
	bits, curve := 0, ""
	name := c.f.AssignedTo(c.m[0])
	c.arguments()
	rest := c.f.Bare[c.end:min(len(c.f.Bare), c.end+3000)]
	pattern := `^\s*(?:\.\s*apply\s*\{\s*|\.\s*)(?:initialize|init)\s*\(`
	if name != "" {
		pattern += `|\b` + regexp.QuoteMeta(name) + `\s*\??\.\s*(?:initialize|init)\s*\(`
	}
	if m := regexp.MustCompile(pattern).FindIndex(rest); m != nil {
		args, end := c.f.Args(c.end + m[1] - 1)
		if len(args) > 0 {
			bits = c.f.Resolve(c.f.Text(args[0])).Int
			for _, s := range c.f.Strings(source.Span{Start: c.end + m[1], End: end}) {
				if algo.Curve(s) != "" {
					curve = s
				} else if pq := algo.Parse(s, hint); len(pq) == 1 && pq[0].IsPostQuantum() {
					list = pq
				}
			}
		}
	}
	a := list[0]
	switch a.Family {
	case "RSA":
		a = algo.NewRSA(algo.PublicKey, bits)
	case "DSA":
		a = algo.NewDSA(bits)
	case "DH":
		a = algo.NewDH(bits)
	case "EC":
		if curve == "" {
			// A size picks the NIST curve of that size.
			curve = map[int]string{224: "p224", 256: "p256", 384: "p384", 521: "p521"}[bits]
		}
		a = algo.NewEC(algo.PublicKey, curve)
	case "AES":
		if a.Bits == 0 {
			a = algo.NewCipher("AES", bits, a.Mode)
		}
	}
	c.add(KeyGen, a)
}

func tink(c *call) {
	g := c.group(1)
	switch {
	case strings.HasPrefix(g, "ECIES"):
		c.add(Encrypt, algo.NewEC(algo.Encryption, "p256"))
	case strings.HasPrefix(g, "ECDSA"):
		c.add(SignVerify, algo.NewEC(algo.Signature, g[len("ECDSA_"):]))
	case g == "ED25519":
		c.add(SignVerify, algo.NewEC(algo.Signature, "ed25519"))
	case strings.HasPrefix(g, "RSA"):
		pad := "pkcs1v15"
		if strings.Contains(g, "PSS") {
			pad = "pss"
		}
		c.add(SignVerify, algo.NewRSA(algo.Signature, lastNumber(g)).WithPadding(pad))
	case strings.HasPrefix(g, "DHKEM"):
		c.add(Encrypt, algo.NewEC(algo.KeyAgreement, g[len("DHKEM_"):]))
	default:
		c.add(Encrypt, algo.Parse(strings.ReplaceAll(g, "_", "-"), "")...)
	}
}

var reLastNumber = regexp.MustCompile(`(\d+)\D*$`)

func lastNumber(s string) int {
	if m := reLastNumber.FindStringSubmatch(s); m != nil {
		return source.Literal(m[1]).Int
	}
	return 0
}
