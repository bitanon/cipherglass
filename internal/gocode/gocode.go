// Package gocode finds cryptography in Go code. It uses Go's own parser, so
// it knows which package a name belongs to, whatever it was imported as.
package gocode

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"

	"github.com/dipu-bd/pqc-scanner/internal/algo"
	"github.com/dipu-bd/pqc-scanner/internal/rules"
	"github.com/dipu-bd/pqc-scanner/internal/source"
)

// Scan reports the cryptography in one Go file. A file that does not parse
// gives an error and whatever was readable.
func Scan(f *source.File) ([]rules.Hit, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, f.Path, f.Src, parser.SkipObjectResolution)
	if file == nil {
		return nil, err
	}
	// A new file set gives its first file the base 1. Without a package
	// clause the file has no position to ask for it.
	s := &scanner{f: f, base: 1, imports: map[string]string{}, consts: map[string]ast.Expr{}, done: map[ast.Node]bool{}}
	for _, im := range file.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := path.Base(p)
		if len(name) > 1 && name[0] == 'v' && name[1] >= '0' && name[1] <= '9' {
			name = path.Base(path.Dir(p)) // .../jwt/v5
		}
		name = strings.TrimPrefix(name, "go-")
		if im.Name != nil {
			name = im.Name.Name
		}
		s.imports[name] = p
	}
	ast.Inspect(file, s.collect)
	ast.Inspect(file, s.visit)
	return rules.Dedupe(f, s.hits), err
}

type scanner struct {
	f       *source.File
	base    int
	imports map[string]string
	consts  map[string]ast.Expr
	// done holds the nodes a surrounding call has already reported.
	done map[ast.Node]bool
	hits []rules.Hit
}

func (s *scanner) add(n ast.Node, rule, use, note string, list ...algo.Algorithm) {
	for _, a := range list {
		s.hits = append(s.hits, rules.Hit{Rule: "go-" + rule, Algorithm: a, Use: use, Offset: int(n.Pos()) - s.base, Note: note})
	}
}

// collect remembers names that are given one literal value.
func (s *scanner) collect(n ast.Node) bool {
	set := func(name string, v ast.Expr) {
		if old, ok := s.consts[name]; ok && old != v {
			s.consts[name] = nil
			return
		}
		s.consts[name] = v
	}
	switch n := n.(type) {
	case *ast.ValueSpec:
		for i, id := range n.Names {
			if i < len(n.Values) {
				set(id.Name, n.Values[i])
			}
		}
	case *ast.AssignStmt:
		if len(n.Lhs) == len(n.Rhs) {
			for i, l := range n.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					set(id.Name, n.Rhs[i])
				}
			}
		}
	}
	return true
}

func (s *scanner) resolve(e ast.Expr) ast.Expr {
	for range 5 {
		switch v := e.(type) {
		case *ast.ParenExpr:
			e = v.X
		case *ast.Ident:
			c := s.consts[v.Name]
			if c == nil {
				return e
			}
			e = c
		default:
			return e
		}
	}
	return e
}

func (s *scanner) num(e ast.Expr) int {
	if l, ok := s.resolve(e).(*ast.BasicLit); ok && l.Kind == token.INT {
		n, _ := strconv.ParseInt(l.Value, 0, 64)
		return int(n)
	}
	return 0
}

func (s *scanner) str(e ast.Expr) string {
	if l, ok := s.resolve(e).(*ast.BasicLit); ok && l.Kind == token.STRING {
		v, _ := strconv.Unquote(l.Value)
		return v
	}
	return ""
}

// ref splits pkg.Name into the import path and the name.
func (s *scanner) ref(e ast.Expr) (pkg, name string) {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		if id, ok := v.X.(*ast.Ident); ok {
			return s.imports[id.Name], v.Sel.Name
		}
	case *ast.CallExpr:
		return s.ref(v.Fun)
	case *ast.IndexExpr:
		return s.ref(v.X)
	}
	return "", ""
}

func arg(c *ast.CallExpr, i int) ast.Expr {
	if i < len(c.Args) {
		return c.Args[i]
	}
	return &ast.BadExpr{}
}

// curve reads elliptic.P256() or ecdh.X25519() and marks it as reported.
func (s *scanner) curve(e ast.Expr) string {
	r := s.resolve(e)
	pkg, name := s.ref(r)
	if (pkg == "crypto/elliptic" || pkg == "crypto/ecdh" || strings.Contains(pkg, "secp256k1") || strings.Contains(pkg, "btcec")) && name != "" {
		if r == e {
			s.done[r] = true
			if c, ok := r.(*ast.CallExpr); ok {
				s.done[c.Fun] = true
			}
		}
		if name == "S256" {
			return "secp256k1"
		}
		return name
	}
	return ""
}

func hashPkg(p, name string) string {
	switch p {
	case "crypto/md5", "golang.org/x/crypto/md4", "crypto/sha1", "golang.org/x/crypto/ripemd160":
		return path.Base(p)
	case "crypto/sha256":
		if strings.Contains(name, "224") {
			return "sha224"
		}
		return "sha256"
	case "crypto/sha512":
		switch {
		case strings.Contains(name, "384"):
			return "sha384"
		case strings.Contains(name, "512_256"):
			return "sha512-256"
		case strings.Contains(name, "512_224"):
			return "sha512-224"
		}
		return "sha512"
	case "crypto/sha3", "golang.org/x/crypto/sha3":
		for _, n := range []string{"224", "256", "384", "512"} {
			if strings.HasSuffix(name, n) && !strings.Contains(strings.ToLower(name), "shake") {
				return "sha3-" + n
			}
		}
		if strings.HasSuffix(name, "SHAKE128") || strings.HasSuffix(name, "Shake128") {
			return "shake128"
		}
		return "shake256"
	case "golang.org/x/crypto/blake2b":
		return "blake2b"
	case "golang.org/x/crypto/blake2s":
		return "blake2s"
	case "lukechampine.com/blake3", "github.com/zeebo/blake3":
		return "blake3"
	}
	return ""
}

// hashOf names the hash of a constructor argument such as sha256.New.
func (s *scanner) hashOf(e ast.Expr) string {
	pkg, name := s.ref(e)
	if h := hashPkg(pkg, name); h != "" {
		s.done[e] = true
		return algo.NewHash(h).Name
	}
	return ""
}

func (s *scanner) visit(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.CallExpr:
		if !s.done[n] {
			s.call(n)
		}
	case *ast.SelectorExpr:
		if !s.done[n] {
			s.selector(n)
		}
	case *ast.CompositeLit:
		s.composite(n)
	}
	return true
}

func (s *scanner) call(c *ast.CallExpr) {
	pkg, name := s.ref(c.Fun)
	if pkg == "" {
		return
	}
	// The function's own selector says nothing more than the call does.
	s.done[c.Fun] = true
	sign, enc, kex := algo.Signature, algo.Encryption, algo.KeyAgreement
	switch pkg {
	case "crypto/rsa":
		switch name {
		case "GenerateKey":
			s.add(c, "rsa", rules.KeyGen, "", algo.NewRSA(algo.PublicKey, s.num(arg(c, 1))))
		case "GenerateMultiPrimeKey":
			s.add(c, "rsa", rules.KeyGen, "", algo.NewRSA(algo.PublicKey, s.num(arg(c, 2))))
		case "EncryptOAEP", "DecryptOAEP", "EncryptOAEPWithOptions":
			s.add(c, "rsa", rules.Encrypt, "", algo.NewRSA(enc, 0).WithPadding("oaep"))
		case "EncryptPKCS1v15", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey":
			s.add(c, "rsa", rules.Encrypt, "", algo.NewRSA(enc, 0).WithPadding("pkcs1v15"))
		case "SignPSS", "VerifyPSS":
			s.add(c, "rsa", signUse(name), "", algo.NewRSA(sign, 0).WithPadding("pss"))
		case "SignPKCS1v15", "VerifyPKCS1v15":
			s.add(c, "rsa", signUse(name), "", algo.NewRSA(sign, 0).WithPadding("pkcs1v15"))
		}
	case "crypto/ecdsa":
		switch name {
		case "GenerateKey":
			s.add(c, "ecdsa", rules.KeyGen, "", algo.NewEC(sign, s.curve(arg(c, 0))))
		case "Sign", "SignASN1", "Verify", "VerifyASN1":
			s.add(c, "ecdsa", signUse(name), "", algo.NewEC(sign, ""))
		}
	case "crypto/ed25519", "golang.org/x/crypto/ed25519":
		switch name {
		case "GenerateKey", "NewKeyFromSeed":
			s.add(c, "ed25519", rules.KeyGen, "", algo.NewEC(sign, "ed25519"))
		case "Sign", "Verify", "VerifyWithOptions":
			s.add(c, "ed25519", signUse(name), "", algo.NewEC(sign, "ed25519"))
		}
	case "crypto/ecdh":
		s.add(c, "ecdh", rules.KeyExchange, "", algo.NewEC(kex, name))
	case "crypto/elliptic":
		if name != "Marshal" && name != "Unmarshal" && name != "MarshalCompressed" && name != "UnmarshalCompressed" && name != "GenerateKey" {
			s.add(c, "elliptic", rules.KeyGen, "", algo.NewEC(algo.PublicKey, name))
		} else if name == "GenerateKey" {
			s.add(c, "elliptic", rules.KeyGen, "", algo.NewEC(algo.PublicKey, s.curve(arg(c, 0))))
		}
	case "crypto/dsa":
		if name == "GenerateKey" || name == "GenerateParameters" || name == "Sign" || name == "Verify" {
			s.add(c, "dsa", rules.SignVerify, "", algo.NewDSA(0))
		}
	case "crypto/mlkem":
		set := 768
		if strings.Contains(name, "1024") {
			set = 1024
		}
		s.add(c, "mlkem", rules.KeyExchange, "", algo.NewMLKEM(set))
	case "crypto/mldsa":
		if strings.HasPrefix(name, "MLDSA") {
			s.add(c, "mldsa", rules.SignVerify, "", algo.Parse(name, "")...)
		}
	case "crypto/hpke":
		s.hpke(c, name)
	case "crypto/des":
		if name == "NewCipher" {
			s.add(c, "des", rules.Encrypt, "", algo.NewCipher("DES", 0, ""))
		} else {
			s.add(c, "des", rules.Encrypt, "", algo.NewCipher("3DES", 0, ""))
		}
	case "crypto/rc4":
		s.add(c, "rc4", rules.Encrypt, "", algo.NewCipher("RC4", 0, ""))
	case "crypto/aes":
		s.add(c, "aes", rules.Encrypt, "The key length decides between AES-128, AES-192 and AES-256.", algo.NewCipher("AES", 0, ""))
	case "crypto/hmac":
		if name == "New" {
			h := s.hashOf(arg(c, 0))
			s.add(c, "hmac", rules.MACs, "", algo.NewHMAC(h))
		}
	case "crypto/pbkdf2", "golang.org/x/crypto/pbkdf2":
		at := 4
		if pkg == "crypto/pbkdf2" {
			at = 0
		}
		s.add(c, "kdf", rules.Derive, "", algo.NewKDF("PBKDF2", s.hashOf(arg(c, at))))
	case "crypto/hkdf", "golang.org/x/crypto/hkdf":
		s.add(c, "kdf", rules.Derive, "", algo.NewKDF("HKDF", s.hashOf(arg(c, 0))))
	case "golang.org/x/crypto/scrypt", "golang.org/x/crypto/argon2", "golang.org/x/crypto/bcrypt":
		if name == "Key" || name == "IDKey" || name == "GenerateFromPassword" {
			s.add(c, "kdf", rules.Password, "", algo.Parse(path.Base(pkg), "")...)
		}
	case "golang.org/x/crypto/chacha20poly1305":
		fam := "ChaCha20"
		if name == "NewX" {
			fam = "XChaCha20"
		}
		s.add(c, "chacha20", rules.Encrypt, "", algo.NewCipher(fam, 0, "poly1305"))
	case "golang.org/x/crypto/blowfish", "golang.org/x/crypto/cast5", "golang.org/x/crypto/twofish":
		s.add(c, "cipher", rules.Encrypt, "", algo.Parse(path.Base(pkg), "")...)
	case "golang.org/x/crypto/curve25519":
		s.add(c, "ecdh", rules.KeyExchange, "", algo.NewEC(kex, "x25519"))
	case "golang.org/x/crypto/nacl/box":
		s.add(c, "nacl", rules.KeyExchange, "", algo.NewEC(kex, "x25519"))
	case "golang.org/x/crypto/nacl/secretbox":
		s.add(c, "nacl", rules.Encrypt, "", algo.NewCipher("XSalsa20", 0, "poly1305"))
	case "golang.org/x/crypto/nacl/sign":
		s.add(c, "nacl", rules.SignVerify, "", algo.NewEC(sign, "ed25519"))
	case "github.com/decred/dcrd/dcrec/secp256k1/v4", "github.com/btcsuite/btcd/btcec/v2", "github.com/btcsuite/btcd/btcec":
		if strings.Contains(name, "PrivateKey") || strings.Contains(name, "PrivKey") {
			s.add(c, "secp256k1", rules.KeyGen, "", algo.NewEC(algo.PublicKey, "secp256k1"))
		}
	default:
		if h := hashPkg(pkg, name); h != "" && (strings.HasPrefix(name, "New") || strings.HasPrefix(name, "Sum") || strings.HasPrefix(name, "Shake")) {
			s.add(c, "hash", rules.Hashing, "", algo.NewHash(h))
			return
		}
		if strings.HasPrefix(pkg, "github.com/cloudflare/circl/") {
			s.add(c, "circl", rules.KeyGen, "", algo.Parse(path.Base(pkg), "")...)
			return
		}
		s.done[c.Fun] = false
	}
}

func signUse(name string) string {
	if strings.HasPrefix(name, "Verify") {
		return rules.Verify
	}
	return rules.Sign
}

func (s *scanner) hpke(c *ast.CallExpr, name string) {
	switch name {
	case "MLKEM768X25519", "MLKEM768P256", "MLKEM1024P384":
		set := 768
		if strings.Contains(name, "1024") {
			set = 1024
		}
		s.add(c, "hpke", rules.KeyExchange, "", algo.NewHybrid(name, set))
	case "MLKEM768", "MLKEM1024":
		s.add(c, "hpke", rules.KeyExchange, "", algo.Parse(name, "")...)
	case "DHKEM":
		s.add(c, "hpke", rules.KeyExchange, "", algo.NewEC(algo.KeyAgreement, s.curve(arg(c, 0))))
	case "AES128GCM", "AES256GCM":
		bits, _ := strconv.Atoi(name[3:6])
		s.add(c, "hpke", rules.Encrypt, "", algo.NewCipher("AES", bits, "gcm"))
	case "ChaCha20Poly1305":
		s.add(c, "hpke", rules.Encrypt, "", algo.NewCipher("ChaCha20", 0, "poly1305"))
	}
}

func (s *scanner) selector(n *ast.SelectorExpr) {
	pkg, name := s.ref(n)
	switch {
	case pkg == "crypto/x509":
		if a := x509Signature(name); a != nil {
			s.add(n, "x509", rules.CertUse, "", *a)
		}
	case strings.HasPrefix(pkg, "github.com/golang-jwt/jwt"), pkg == "github.com/dgrijalva/jwt-go", pkg == "github.com/form3tech-oss/jwt-go":
		if v, ok := strings.CutPrefix(name, "SigningMethod"); ok {
			s.add(n, "jwt", rules.Tokens, "", algo.Parse(v, algo.Signature)...)
		}
	case strings.HasPrefix(pkg, "github.com/lestrrat-go/jwx"), strings.HasPrefix(pkg, "github.com/go-jose/go-jose"), strings.HasPrefix(pkg, "gopkg.in/square/go-jose"), strings.HasPrefix(pkg, "gopkg.in/go-jose"):
		n2 := strings.NewReplacer("RSA_OAEP_256", "RSA-OAEP-256", "RSA_OAEP", "RSA-OAEP", "ECDH_ES", "ECDH-ES").Replace(name)
		switch {
		case len(name) == 5 && (name[1] == 'S') && strings.Contains("RPEH", name[:1]), n2 != name, name == "EdDSA":
			for _, a := range algo.Parse(n2, algo.Signature) {
				use := rules.Tokens
				if a.Primitive == algo.Encryption {
					use = rules.Encrypt
				} else if a.Primitive == algo.KeyAgreement {
					use = rules.KeyExchange
				}
				s.add(n, "jose", use, "", a)
			}
		}
	case strings.HasPrefix(pkg, "github.com/cloudflare/circl/"):
		s.add(n, "circl", rules.KeyGen, "", algo.Parse(path.Base(pkg), "")...)
	case pkg == "crypto" && len(name) > 2:
		if h := algo.Parse(name, algo.Hash); len(h) == 1 && h[0].Primitive == algo.Hash {
			s.add(n, "hash", rules.Hashing, "", h[0])
		}
	default:
		// A hash passed as a function value, as in hkdf.New(sha256.New, ...).
		if h := hashPkg(pkg, name); h != "" && strings.HasPrefix(name, "New") {
			s.add(n, "hash", rules.Hashing, "", algo.NewHash(h))
		}
	}
}

func x509Signature(name string) *algo.Algorithm {
	var a algo.Algorithm
	switch name {
	case "MD5WithRSA", "SHA1WithRSA", "SHA256WithRSA", "SHA384WithRSA", "SHA512WithRSA":
		a = algo.NewRSA(algo.Signature, 0).WithPadding("pkcs1v15")
	case "SHA256WithRSAPSS", "SHA384WithRSAPSS", "SHA512WithRSAPSS":
		a = algo.NewRSA(algo.Signature, 0).WithPadding("pss")
	case "ECDSAWithSHA1", "ECDSAWithSHA256", "ECDSAWithSHA384", "ECDSAWithSHA512":
		a = algo.NewEC(algo.Signature, "")
	case "PureEd25519":
		a = algo.NewEC(algo.Signature, "ed25519")
	case "MLDSA44", "MLDSA65", "MLDSA87":
		a = algo.Parse(name, "")[0]
	default:
		return nil
	}
	return &a
}

func (s *scanner) composite(n *ast.CompositeLit) {
	var elem ast.Expr
	switch t := n.Type.(type) {
	case *ast.ArrayType:
		elem = t.Elt
	case *ast.MapType:
		elem = t.Value
	}
	if elem != nil {
		if pkg, name := s.ref(elem); pkg == "crypto/tls" && name == "CurveID" {
			s.curveIDs(n)
		}
		return
	}
	pkg, name := s.ref(n.Type)
	switch {
	case pkg == "crypto/tls" && name == "Config":
		for _, e := range n.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if id, ok := kv.Key.(*ast.Ident); ok {
					s.tlsField(kv, id.Name)
				}
			}
		}
	case pkg == "golang.org/x/crypto/ssh" && name == "Config":
		for _, e := range n.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			id, ok := kv.Key.(*ast.Ident)
			lit, ok2 := s.resolve(kv.Value).(*ast.CompositeLit)
			if !ok || !ok2 {
				continue
			}
			var names []string
			for _, v := range lit.Elts {
				names = append(names, s.str(v))
			}
			hint := map[string]algo.Primitive{"KeyExchanges": algo.KeyAgreement, "MACs": algo.MAC}[id.Name]
			list := algo.ParseList(strings.Join(names, ","), hint)
			if id.Name == "KeyExchanges" {
				s.groups(kv, "ssh", rules.SSHConfig, list)
			} else {
				s.add(kv, "ssh", rules.SSHConfig, "", list...)
			}
		}
	}
}

// curveIDs reads a list of TLS key exchange groups.
func (s *scanner) curveIDs(lit *ast.CompositeLit) {
	if s.done[lit] {
		return
	}
	s.done[lit] = true
	var list []algo.Algorithm
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			e = kv.Value
		}
		_, id := s.ref(e)
		list = append(list, algo.Parse(strings.TrimPrefix(id, "Curve"), algo.KeyAgreement)...)
	}
	s.groups(lit, "tls", rules.TLSConfig, list)
}

func (s *scanner) tlsField(kv *ast.KeyValueExpr, field string) {
	_, version := s.ref(kv.Value)
	switch field {
	case "MinVersion":
		switch version {
		case "VersionTLS10":
			s.add(kv, "tls", rules.TLSConfig, "", algo.NewProtocol("TLS 1.0"))
		case "VersionTLS11":
			s.add(kv, "tls", rules.TLSConfig, "", algo.NewProtocol("TLS 1.1"))
		case "VersionSSL30":
			s.add(kv, "tls", rules.TLSConfig, "", algo.NewProtocol("SSL 3.0"))
		}
	case "MaxVersion":
		if version == "VersionTLS12" || version == "VersionTLS11" || version == "VersionTLS10" {
			s.add(kv, "tls", rules.TLSConfig, "The highest version allowed is "+map[string]string{"VersionTLS12": "TLS 1.2", "VersionTLS11": "TLS 1.1", "VersionTLS10": "TLS 1.0"}[version]+". Post-quantum key exchange needs TLS 1.3.", algo.NewProtocol("TLS 1."+version[len(version)-1:]))
		}
	case "CurvePreferences":
		if lit, ok := s.resolve(kv.Value).(*ast.CompositeLit); ok {
			s.curveIDs(lit)
		}
	case "CipherSuites":
		lit, ok := s.resolve(kv.Value).(*ast.CompositeLit)
		if !ok {
			return
		}
		var names []string
		for _, e := range lit.Elts {
			_, id := s.ref(e)
			names = append(names, id)
		}
		s.add(kv, "tls", rules.TLSConfig, "", algo.ParseList(strings.Join(names, ","), "")...)
	}
}

// groups marks classical groups as a fallback when a post-quantum one is
// offered too, and as a problem when the list leaves post-quantum out.
func (s *scanner) groups(n ast.Node, rule, use string, list []algo.Algorithm) {
	start := len(s.hits)
	s.add(n, rule, use, "", list...)
	rules.MarkGroups(s.hits[start:])
}
