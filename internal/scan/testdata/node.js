const crypto = require('crypto')
const { generateKeyPairSync, createHash } = require('node:crypto')
const jwt = require('jsonwebtoken')
const https = require('https')

const ALG = 'aes-256-gcm'
crypto.createHash('sha1').update(x) // want: SHA-1
createHash('sha256') // want: SHA-256
crypto.createHash(alg) // want: Unknown hash
crypto.createHmac("sha512", k) // want: HMAC-SHA-512
crypto.createCipheriv(ALG, k, iv) // want: AES-256-GCM
crypto.createCipheriv('des-ede3-cbc', k, iv) // want: 3DES-CBC
const pair = generateKeyPairSync('rsa', { modulusLength: 2048 }) // want: RSA-2048
crypto.generateKeyPair('ec', { // want: EC key secp256k1
  namedCurve: 'secp256k1',
}, cb)
crypto.generateKeyPairSync('ed25519') // want: Ed25519
crypto.generateKeyPairSync('ml-kem-768') // want: ML-KEM-768
crypto.createECDH('prime256v1') // want: ECDH P-256
crypto.createDiffieHellman(2048) // want: DH-2048
crypto.getDiffieHellman('modp14') // want: DH-2048
crypto.publicEncrypt(pub, buf) // want: RSA-OAEP
crypto.createSign('RSA-SHA256') // want: RSA-PKCS1v15
crypto.createSign('SHA256') // want: Unknown signature
crypto.pbkdf2Sync(p, s, 1000, 32, 'sha256') // want: PBKDF2-SHA-256
crypto.scryptSync(p, s, 32) // want: scrypt
jwt.sign(claims, key, { algorithm: 'RS256' }) // want: RSA-PKCS1v15
jwt.verify(token, key, { algorithms: ['ES256', 'HS256'] }) // want: ECDSA P-256 | HMAC-SHA-256
https.createServer({ ecdhCurve: 'X25519:P-256', maxVersion: 'TLSv1.2' }) // want: X25519 | ECDH P-256 | TLS 1.2
https.createServer({ ecdhCurve: 'auto', minVersion: 'TLSv1.2' })
const text = "crypto.createHash('md5')"
const re = /createHash\('md5'\)/g
const tpl = `id ${crypto.createHash('md5').digest('hex')}` // want: MD5
/* crypto.createHash('md5') */

function createCipher(config) {}
createCipher(settings);
