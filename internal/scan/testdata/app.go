package app

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

const bits = 2048

// rsa.GenerateKey(rand.Reader, 1024) is only a comment.
func run() {
	k, _ := stdrsa.GenerateKey(rand.Reader, bits)                         // want: RSA-2048
	stdrsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, nil, nil) // want: RSA-OAEP | SHA-256
	stdrsa.SignPKCS1v15(nil, k, 0, nil)                                   // want: RSA-PKCS1v15
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)                       // want: ECDSA P-256
	curve := elliptic.P384()                                              // want: EC key P-384
	ecdsa.GenerateKey(curve, rand.Reader)                                 // want: ECDSA P-384
	ecdh.X25519().GenerateKey(rand.Reader)                                // want: X25519
	ed25519.GenerateKey(rand.Reader)                                      // want: Ed25519
	mlkem.GenerateKey768()                                                // want: ML-KEM-768
	md5.Sum(nil)                                                          // want: MD5
	hmac.New(sha256.New, nil)                                             // want: HMAC-SHA-256
	hkdf.Extract(sha256.New, nil, nil)                                    // want: HKDF-SHA-256
	jwt.NewWithClaims(jwt.SigningMethodRS256, nil)                        // want: RSA-PKCS1v15
	_ = x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA256}        // want: ECDSA
	_ = &tls.Config{
		MinVersion:       tls.VersionTLS10,                         // want: TLS 1.0
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // want: X25519 | ECDH P-256
	}
	_ = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // want: X25519MLKEM768 | X25519
	_ = ssh.Config{KeyExchanges: []string{"curve25519-sha256"}}                      // want: X25519
	text := "rsa.GenerateKey(rand.Reader, 1024)"
	_ = text
}
