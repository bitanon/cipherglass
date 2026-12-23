"""Names that a file gives to what it imports."""
import hashlib as _hashlib
import hmac as _hmac
import OpenSSL
import asyncssh
import bcrypt
import jwt
import nacl.bindings
import pysodium
from argon2 import PasswordHasher
from Crypto.Cipher import AES as _AES, ChaCha20_Poly1305 as Chacha
from Crypto.Hash import CMAC, HMAC as DomeHMAC, SHA1 as DomeSHA1
from Crypto.Protocol.KDF import PBKDF2, scrypt as dome_scrypt
from Crypto.PublicKey import ElGamal
from coincurve import PrivateKey
from cryptography.hazmat.primitives import cmac, hashes as _hashes, hmac, keywrap
from cryptography.hazmat.primitives.asymmetric import ec as _ec
from cryptography.hazmat.primitives.asymmetric.dh import DHParameterNumbers
from cryptography.hazmat.primitives.asymmetric.dsa import generate_private_key as new_dsa
from cryptography.hazmat.primitives.asymmetric.ec import ECDH, SECP384R1
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, OAEP, PKCS1v15, PSS
from cryptography.hazmat.primitives.asymmetric.rsa import (
    generate_private_key as new_rsa,
)
from cryptography.hazmat.primitives.ciphers import algorithms as _algs
from cryptography.hazmat.primitives.hashes import SHA256, SHA384
from cryptography.hazmat.primitives.poly1305 import Poly1305
from hashlib import md5 as fast_hash, pbkdf2_hmac, sha256
from joserfc.jwk import ECKey, OKPKey, RSAKey
from jwcrypto import jwk
from passlib.context import CryptContext
from passlib.hash import sha512_crypt

from .helpers import keygen

_hashlib.sha1(data)  # want: SHA-1
fast_hash(data)  # want: MD5
sha256(data)  # want: SHA-256
keygen(2048)
getattr(_hashlib, name)
_hashlib.new("sha3_256")  # want: SHA3-256
_hmac.new(key, data, _hashlib.sha256)  # want: HMAC-SHA-256
_hmac.new(key, data, digest)  # want: HMAC
pbkdf2_hmac("sha512", password, salt, 1000)  # want: PBKDF2-SHA-512
new_rsa(65537, 2048)  # want: RSA-2048
new_rsa(public_exponent=65537, key_size=3072)  # want: RSA-3072
new_dsa(2048)  # want: DSA-2048
_ec.generate_private_key(SECP384R1())  # want: EC key P-384
private_key.exchange(ECDH(), peer)  # want: ECDH
DHParameterNumbers(group.p, group.g)  # want: DH
g = 2
DHParameterNumbers(p, g)  # want: DH
public_key.encrypt(data, OAEP(MGF1(SHA384()), SHA384(), None))  # want: RSA-OAEP | SHA-384
private_key.sign(data, PKCS1v15(), prehashed)  # want: RSA-PKCS1v15
pss = PSS(mgf=mgf, salt_length=32)  # want: RSA-PSS
digest = _hashes.SHA512()  # want: SHA-512
hmac.HMAC(key, SHA256())  # want: HMAC-SHA-256 | SHA-256
cmac.CMAC(_algs.AES(key))  # want: CMAC
Poly1305.generate_tag(key, data)  # want: Poly1305
keywrap.aes_key_wrap(key, other)  # want: AES-KW
_algs.TripleDES(key)  # want: 3DES
_AES.new(key, _AES.MODE_GCM)  # want: AES-GCM
Chacha.new(key=key)  # want: ChaCha20-Poly1305
DomeHMAC.new(key, data, DomeSHA1)  # want: HMAC-SHA-1
CMAC.new(key, ciphermod=_AES)  # want: CMAC
PBKDF2(password, salt, 32)  # want: PBKDF2
dome_scrypt(password, salt, 32, 16384, 8, 1)  # want: scrypt
ElGamal.generate(2048, rng)  # want: ElGamal
key.generate_key(OpenSSL.crypto.TYPE_RSA, 2048)  # want: RSA-2048
jwt.encode(claims, key, "ES256")  # want: ECDSA P-256
jwt.encode(claims, key)  # want: HMAC-SHA-256
RSAKey.generate_key()  # want: RSA-2048
RSAKey.generate_key(4096)  # want: RSA-4096
ECKey.generate_key("P-521")  # want: EC key P-521
OKPKey.generate_key("X25519")  # want: X25519
jwk.JWK.generate(kty="EC", curve="P-256")  # want: EC key P-256
jwk.JWK(generate="RSA", size=3072)  # want: RSA-3072
PasswordHasher().hash(password)  # want: Argon2id
bcrypt.kdf(password, salt, 32, 100)  # want: bcrypt
sha512_crypt.hash(password)  # want: SHA-crypt-SHA-512
CryptContext(schemes=["bcrypt", "pbkdf2_sha256"])  # want: bcrypt | PBKDF2-SHA-256
PrivateKey()  # want: EC key secp256k1
asyncssh.generate_private_key("ssh-ed25519")  # want: Ed25519
pysodium.crypto_sign_keypair()  # want: Ed25519
nacl.bindings.crypto_box_keypair()  # want: X25519
