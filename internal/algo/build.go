package algo

import (
	"strconv"
	"strings"
)

func num(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// NewRSA is an RSA algorithm for the given use. bits may be 0.
func NewRSA(p Primitive, bits int) Algorithm {
	return Algorithm{Name: join("RSA", num(bits)), Family: "RSA", Primitive: p, Bits: bits}
}

// WithPadding names the padding of an RSA algorithm.
func (a Algorithm) WithPadding(p string) Algorithm {
	a.Padding = p
	label := map[string]string{"oaep": "OAEP", "pkcs1v15": "PKCS1v15", "pss": "PSS"}[p]
	a.Name = join("RSA", label, num(a.Bits))
	return a
}

// WithDigest records the hash of a signature.
func (a Algorithm) WithDigest(d string) Algorithm {
	a.Digest = d
	return a
}

// NewDSA is finite-field DSA.
func NewDSA(bits int) Algorithm {
	return Algorithm{Name: join("DSA", num(bits)), Family: "DSA", Primitive: Signature, Bits: bits}
}

// NewDH is finite-field Diffie-Hellman.
func NewDH(bits int) Algorithm {
	return Algorithm{Name: join("DH", num(bits)), Family: "DH", Primitive: KeyAgreement, Bits: bits}
}

// NewEC is an elliptic-curve algorithm; curve may be any known alias.
func NewEC(p Primitive, curve string) Algorithm {
	c := Curve(curve)
	switch c {
	case "Ed25519", "Ed448":
		if p == KeyAgreement {
			break
		}
		return Algorithm{Name: c, Family: "EdDSA", Primitive: Signature, Curve: c}
	case "Curve25519", "Curve448":
		if p == Signature {
			c = map[string]string{"Curve25519": "Ed25519", "Curve448": "Ed448"}[c]
			return Algorithm{Name: c, Family: "EdDSA", Primitive: Signature, Curve: c}
		}
		name := map[string]string{"Curve25519": "X25519", "Curve448": "X448"}[c]
		return Algorithm{Name: name, Family: "ECDH", Primitive: KeyAgreement, Curve: c}
	case "SM2":
		return Algorithm{Name: "SM2", Family: "SM2", Primitive: p, Curve: c}
	}
	fam := "EC"
	switch p {
	case Signature:
		fam = "ECDSA"
	case KeyAgreement:
		fam = "ECDH"
	case Encryption:
		fam = "ECIES"
	}
	name := fam
	if fam == "EC" {
		name = "EC key"
	}
	if c != "" {
		name += " " + c
	}
	return Algorithm{Name: name, Family: fam, Primitive: p, Curve: c}
}

// NewEdDSA is EdDSA with a curve that is not visible.
func NewEdDSA() Algorithm {
	return Algorithm{Name: "EdDSA", Family: "EdDSA", Primitive: Signature}
}

// NewHash is a hash function by its canonical name, such as SHA-256.
func NewHash(name string) Algorithm {
	h, ok := hashes[squash(name)]
	if !ok {
		return Algorithm{Name: name, Family: name, Primitive: Hash}
	}
	return h
}

// NewHMAC is HMAC over the named hash, which may be empty.
func NewHMAC(hash string) Algorithm {
	a := Algorithm{Name: "HMAC", Family: "HMAC", Primitive: MAC}
	if hash != "" {
		h := NewHash(hash)
		a.Name, a.Digest = "HMAC-"+h.Name, h.Name
	}
	return a
}

// NewKDF is a key derivation or password hash function.
func NewKDF(name, hash string) Algorithm {
	a := Algorithm{Name: name, Family: name, Primitive: KDF}
	if hash != "" {
		a.Digest = NewHash(hash).Name
		a.Name = name + "-" + a.Digest
	}
	return a
}

// NewCipher is a symmetric cipher. bits and mode may be empty.
func NewCipher(family string, bits int, mode string) Algorithm {
	mode = strings.ToLower(mode)
	p := BlockCipher
	switch mode {
	case "gcm", "ccm", "ocb", "eax", "siv", "gcm-siv", "poly1305":
		p = AEAD
	case "kw", "kwp", "wrap":
		p = KeyWrap
		mode = "kw"
	}
	name := join(family, num(bits), strings.ToUpper(mode))
	switch family {
	case "ChaCha20", "XChaCha20", "Salsa20", "XSalsa20":
		bits = 256
		name = family
		if p == AEAD {
			name += "-Poly1305"
		} else {
			p = StreamCipher
		}
	case "RC4":
		p, name = StreamCipher, "RC4"
	case "DES":
		bits = 56
		name = join(family, strings.ToUpper(mode))
	case "3DES":
		bits = 112
		name = join(family, strings.ToUpper(mode))
	}
	return Algorithm{Name: name, Family: family, Primitive: p, Bits: bits, Mode: mode}
}

// NewMLKEM is ML-KEM; set is 512, 768, 1024 or 0.
func NewMLKEM(set int) Algorithm {
	return Algorithm{Name: join("ML-KEM", num(set)), Family: "ML-KEM", Primitive: KEM, Bits: set}
}

// NewMLDSA is ML-DSA; set is 44, 65, 87 or 0.
func NewMLDSA(set int) Algorithm {
	return Algorithm{Name: join("ML-DSA", num(set)), Family: "ML-DSA", Primitive: Signature, Bits: set}
}

// NewSLHDSA is SLH-DSA; bits is 128, 192, 256 or 0.
func NewSLHDSA(bits int) Algorithm {
	return Algorithm{Name: join("SLH-DSA", num(bits)), Family: "SLH-DSA", Primitive: Signature, Bits: bits}
}

// NewPQ is any other post-quantum scheme.
func NewPQ(name, family string, p Primitive) Algorithm {
	return Algorithm{Name: name, Family: family, Primitive: p}
}

// NewHybrid is a hybrid key exchange; mlkem is its ML-KEM set, or 0.
func NewHybrid(name string, mlkem int) Algorithm {
	return Algorithm{Name: name, Family: "Hybrid-KEM", Primitive: KEM, Bits: mlkem}
}

// NewProtocol is a protocol version, such as TLS 1.2.
func NewProtocol(name string) Algorithm {
	return Algorithm{Name: name, Family: strings.Fields(name)[0], Primitive: Protocol}
}

// Unresolved is cryptography whose algorithm the scanner could not see.
func Unresolved(what string) Algorithm {
	return Algorithm{Name: "Unknown " + what, Family: "unknown", Primitive: Unknown}
}

func squash(s string) string {
	s = strings.ToLower(s)
	return strings.NewReplacer("-", "", "_", "", " ", "", "/", "", ".", "", ":", "").Replace(s)
}

var hashes = map[string]Algorithm{}

func init() {
	add := func(name, family string, bits int, p Primitive, aliases ...string) {
		a := Algorithm{Name: name, Family: family, Primitive: p, Bits: bits}
		hashes[squash(name)] = a
		for _, s := range aliases {
			hashes[s] = a
		}
	}
	add("MD2", "MD2", 128, Hash)
	add("MD4", "MD4", 128, Hash)
	add("MD5", "MD5", 128, Hash)
	add("SHA-1", "SHA-1", 160, Hash, "sha", "sha160")
	add("SHA-224", "SHA-2", 224, Hash, "sha2224")
	add("SHA-256", "SHA-2", 256, Hash, "sha2256", "sha2", "sha256d")
	add("SHA-384", "SHA-2", 384, Hash, "sha2384")
	add("SHA-512", "SHA-2", 512, Hash, "sha2512")
	add("SHA-512/224", "SHA-2", 224, Hash, "sha2512224", "sha512t224")
	add("SHA-512/256", "SHA-2", 256, Hash, "sha2512256", "sha512t256")
	add("SHA3-224", "SHA-3", 224, Hash)
	add("SHA3-256", "SHA-3", 256, Hash)
	add("SHA3-384", "SHA-3", 384, Hash)
	add("SHA3-512", "SHA-3", 512, Hash)
	add("Keccak-256", "SHA-3", 256, Hash)
	add("Keccak-512", "SHA-3", 512, Hash)
	add("SHAKE128", "SHA-3", 256, XOF)
	add("SHAKE256", "SHA-3", 512, XOF)
	add("BLAKE2b", "BLAKE2", 512, Hash, "blake2b512", "blake2")
	add("BLAKE2b-256", "BLAKE2", 256, Hash)
	add("BLAKE2s", "BLAKE2", 256, Hash, "blake2s256")
	add("BLAKE3", "BLAKE3", 256, Hash)
	add("RIPEMD-128", "RIPEMD-128", 128, Hash)
	add("RIPEMD-160", "RIPEMD", 160, Hash, "rmd160", "ripemd")
	add("RIPEMD-256", "RIPEMD", 256, Hash)
	add("RIPEMD-320", "RIPEMD", 320, Hash)
	add("Whirlpool", "Whirlpool", 512, Hash)
	add("SM3", "SM3", 256, Hash)
}

// curveAliases maps squashed names to one display name per curve.
var curveAliases = map[string]string{
	"p192": "P-192", "prime192v1": "P-192", "secp192r1": "P-192", "nistp192": "P-192",
	"p224": "P-224", "secp224r1": "P-224", "nistp224": "P-224",
	"p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256", "nistp256": "P-256", "x962prime256v1": "P-256", "nist256p": "P-256", "ansip256r1": "P-256", "curvep256": "P-256",
	"p384": "P-384", "secp384r1": "P-384", "nistp384": "P-384", "nist384p": "P-384", "ansip384r1": "P-384", "curvep384": "P-384",
	"p521": "P-521", "secp521r1": "P-521", "nistp521": "P-521", "nist521p": "P-521", "ansip521r1": "P-521", "curvep521": "P-521",
	"secp256k1": "secp256k1", "p256k1": "secp256k1", "k256": "secp256k1", "secp224k1": "secp224k1", "secp192k1": "secp192k1", "secp160r1": "secp160r1", "secp160k1": "secp160k1",
	"brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1", "brainpoolp512r1": "brainpoolP512r1",
	"brainpoolp256r1tls13": "brainpoolP256r1", "brainpoolp384r1tls13": "brainpoolP384r1", "brainpoolp512r1tls13": "brainpoolP512r1",
	"bp256r1": "brainpoolP256r1", "bp384r1": "brainpoolP384r1", "bp512r1": "brainpoolP512r1",
	"sect163k1": "K-163", "sect233k1": "K-233", "sect283k1": "K-283", "sect409k1": "K-409", "sect571k1": "K-571",
	"sect163r2": "B-163", "sect233r1": "B-233", "sect283r1": "B-283", "sect409r1": "B-409", "sect571r1": "B-571",
	"ed25519": "Ed25519", "ed448": "Ed448", "edwards25519": "Ed25519",
	"x25519": "Curve25519", "curve25519": "Curve25519", "x448": "Curve448", "curve448": "Curve448",
	"bls12381": "BLS12-381", "bls12381g1": "BLS12-381", "bls12381g2": "BLS12-381",
	"sm2": "SM2", "sm2p256v1": "SM2", "curvesm2": "SM2",
}

// Curve returns the display name of a curve, or "" when it is not one.
func Curve(name string) string { return curveAliases[squash(name)] }

func curveStrength(curve string) int {
	switch curve {
	case "":
		return 0
	case "P-192", "secp192k1", "secp160r1", "secp160k1", "K-163", "B-163":
		return 80
	case "P-224", "secp224k1", "K-233", "B-233":
		return 112
	case "P-384", "brainpoolP384r1", "K-409", "B-409":
		return 192
	case "P-521", "brainpoolP512r1", "K-571", "B-571":
		return 256
	case "Ed448", "Curve448":
		return 224
	}
	return 128
}
