import CryptoKit
let a = P256.Signing.PrivateKey() // want: ECDSA P-256
let b = Curve25519.KeyAgreement.PrivateKey() // want: X25519
let c = try MLKEM768.PrivateKey() // want: ML-KEM-768
let d = SHA256.hash(data: x) // want: SHA-256
let e = Insecure.MD5.hash(data: x) // want: MD5
let f = try AES.GCM.seal(x, using: k) // want: AES-GCM
let attributes: [String: Any] = [
  kSecAttrKeyType as String: kSecAttrKeyTypeRSA, // want: RSA-2048
  kSecAttrKeySizeInBits as String: 2048,
]
