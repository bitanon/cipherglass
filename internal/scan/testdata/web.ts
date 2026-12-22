import { SignJWT, generateKeyPair } from 'jose'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { p256 } from '@noble/curves/nist.js'

const RSA: RsaHashedKeyGenParams = { name: 'RSA-OAEP', modulusLength: 4096, publicExponent, hash: 'SHA-256' }
await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096, hash: 'SHA-256' }, true, ['encrypt']) // want: RSA-OAEP-4096
await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']) // want: ECDH P-256
await crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']) // want: HMAC-SHA-256
await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']) // want: PBKDF2
await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data) // want: AES-GCM
await crypto.subtle.digest('SHA-1', data) // want: SHA-1
await crypto.subtle.sign({ name: 'ECDSA', hash: { name: 'SHA-384' } }, key, data) // want: ECDSA
const keys = await generateKeyPair('PS256') // want: RSA-PSS
new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA' }) // want: EdDSA
const kem = ml_kem768.keygen() // want: ML-KEM-768
const s = p256.getSharedSecret(a, b) // want: ECDH P-256
function digest(x: string): string { return x }
digest('md5')
