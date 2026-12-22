from Crypto.Cipher import AES, ARC4, DES3, PKCS1_OAEP, PKCS1_v1_5
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, MLKEM, RSA
from Crypto.Signature import DSS, pkcs1_15

key = RSA.generate(2048)  # want: RSA-2048
ecc = ECC.generate(curve="P-256")  # want: EC key P-256
kem = MLKEM.generate(param_set=MLKEM.ML_KEM_768)  # want: ML-KEM-768
cipher = PKCS1_OAEP.new(key)  # want: RSA-OAEP
old = PKCS1_v1_5.new(key)  # want: RSA-PKCS1v15
aes = AES.new(k, AES.MODE_GCM)  # want: AES-GCM
ecb = AES.new(k, AES.MODE_ECB)  # want: AES-ECB
des = DES3.new(k, DES3.MODE_CBC)  # want: 3DES-CBC
rc4 = ARC4.new(k)  # want: RC4
h = SHA256.new(b"x")  # want: SHA-256
s = pkcs1_15.new(key).sign(h)  # want: RSA-PKCS1v15
d = DSS.new(ecc, "fips-186-3")  # want: ECDSA
