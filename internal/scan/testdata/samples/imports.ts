import { createHash as hashOf, sign as signRaw, promisify } from 'node:crypto'
import { sha256 as digest, sha512 } from '@noble/hashes/sha2.js'
import { hmac } from '@noble/hashes/hmac.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { cbc, gcm } from '@noble/ciphers/aes.js'
import { secp256k1 as curve } from '@noble/curves/secp256k1.js'
import * as ed from '@noble/ed25519'
import { hash as argon2Hash } from 'argon2'
import hkdf from '@panva/hkdf'
import { Wallet } from 'ethers'
import jwt from 'jsonwebtoken'
import nacl from 'tweetnacl'
import { md5, createHash } from './helpers.js'
import { sha1 } from '@/lib/labels'

hashOf('sha384') // want: SHA-384
digest(data) // want: SHA-256
sha512.create() // want: SHA-512
hmac(digest, key, data) // want: HMAC-SHA-256
pbkdf2(sha512, password, salt, { c: 1000 }) // want: PBKDF2-SHA-512
pbkdf2(long ? sha512 : digest, password, salt, { c: 1000 }) // want: PBKDF2
gcm(key, nonce).encrypt(data) // want: AES-GCM
cbc(key, iv) // want: AES-CBC
curve.sign(hash, key) // want: ECDSA secp256k1
curve.getSharedSecret(key, peer) // want: ECDH secp256k1
ed.getPublicKey(key) // want: Ed25519
argon2Hash(password) // want: Argon2id
hkdf('sha256', key, salt, info, 32) // want: HKDF-SHA-256
Wallet.createRandom() // want: EC key secp256k1
jwt.sign(claims, secret) // want: HMAC-SHA-256
nacl.sign.keyPair() // want: Ed25519
createHash(`${token}${secret}`)
createHash('sha256') // want: SHA-256
md5(data)
sha1(label)
