"""RSA.generate(1024) in a docstring is not code."""
import hashlib
import hmac
import ssl
import jwt
import paramiko
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 3072
ALGORITHM = "RS256"

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: RSA-2048
key2 = rsa.generate_private_key(65537, KEY_SIZE)  # want: RSA-3072
key3 = rsa.generate_private_key(  # want: RSA-4096
    public_exponent=65537,
    key_size=4096,
)
# rsa.generate_private_key(65537, 1024)
note = "call rsa.generate_private_key(65537, 1024) here"
curve_key = ec.generate_private_key(ec.SECP256R1())  # want: EC key P-256
curve_key2 = ec.generate_private_key(ec.SECP384R1(), None)  # want: EC key P-384
signature = curve_key.sign(b"data", ec.ECDSA(hashes.SHA256()))  # want: ECDSA | SHA-256
shared = curve_key.exchange(ec.ECDH(), peer)  # want: ECDH
params = dh.generate_parameters(generator=2, key_size=2048)  # want: DH-2048
dsa_key = dsa.generate_private_key(key_size=1024)  # want: DSA-1024
ed = Ed25519PrivateKey.generate()  # want: Ed25519
x = X25519PrivateKey.generate()  # want: X25519
kem = MLKEM768PrivateKey.generate()  # want: ML-KEM-768
pq = MLDSA65PrivateKey.generate()  # want: ML-DSA-65
ct = key.public_key().encrypt(b"x", padding.OAEP(mgf=None, algorithm=None, label=None))  # want: RSA-OAEP
sig = key.sign(b"x", padding.PKCS1v15(), hashes.SHA1())  # want: RSA-PKCS1v15 | SHA-1
c1 = Cipher(algorithms.AES(k), modes.CBC(iv))  # want: AES-CBC
c2 = Cipher(algorithms.TripleDES(k), modes.ECB())  # want: 3DES-ECB
gcm = AESGCM(AESGCM.generate_key(bit_length=256))  # want: AES-256-GCM
f = Fernet(token)  # want: AES-128-CBC | HMAC-SHA-256
kdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"")  # want: HKDF | SHA-256
h = hashlib.md5(b"x").hexdigest()  # want: MD5
h2 = hashlib.new("sha512", b"x")  # want: SHA-512
h3 = hashlib.new(chosen)  # want: Unknown hash
mac = hmac.new(k, m, hashlib.sha256)  # want: HMAC-SHA-256 | SHA-256
token = jwt.encode(claims, key, algorithm=ALGORITHM)  # want: RSA-PKCS1v15
claims = jwt.decode(token, key, algorithms=["ES256", "HS256"])  # want: ECDSA P-256 | HMAC-SHA-256
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # want: TLS 1.0
ctx.set_ecdh_curve("prime256v1")  # want: ECDH P-256
ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # want: TLS 1.2
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.set_ciphers("ECDHE+AESGCM:!aNULL")
ssh_key = paramiko.RSAKey.generate(2048)  # want: RSA-2048
old = hashlib.sha1(b"x")  # cipherglass:ignore a file checksum
# cipherglass:ignore the partner's format
old2 = hashlib.md5(b"x")


def md5(path):
    """A function named like a hash is not a use of it."""


numbers = rsa.RSAPublicNumbers(65537, modulus)  # want: RSA
point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)  # want: EC key P-256
etag = hashlib.md5(body, usedforsecurity=False)  # want: MD5
