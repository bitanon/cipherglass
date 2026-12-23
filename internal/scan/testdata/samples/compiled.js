"use strict";
const sha2_1 = require("@noble/hashes/sha2");
const hmac_1 = require("@noble/hashes/hmac");
const crypto_1 = require("node:crypto");
const md5 = require('js-md5');
const createHash = require('create-hash');
const CryptoJS = require('crypto-js');
const rs = require('jsrsasign');
const secp256k1 = require('secp256k1');
const { md5: checksum } = require('./checksum');

(0, sha2_1.sha256)(data); // want: SHA-256
(0, hmac_1.hmac)(sha2_1.sha512, key, data); // want: HMAC-SHA-512
md5(data); // want: MD5
createHash('ripemd160').update(data); // want: RIPEMD-160
CryptoJS.PBKDF2(password, salt); // want: PBKDF2
new rs.KJUR.crypto.Signature({ alg: 'SHA1withRSA' }); // want: RSA-PKCS1v15
secp256k1.publicKeyCreate(key); // want: EC key secp256k1
checksum(data);
(0, crypto_1.createHash)("sha256").update(data); // want: SHA-256
(0, crypto_1.createCipheriv)("aes-256-gcm", key, iv); // want: AES-256-GCM
(0, crypto_1.generateKeyPairSync)("rsa", { modulusLength: 2048 }); // want: RSA-2048
(0, crypto_1.createSign)("RSA-SHA256"); // want: RSA-PKCS1v15
