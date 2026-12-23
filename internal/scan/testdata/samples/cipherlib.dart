import 'dart:convert';
import 'package:cipherlib/cipherlib.dart' show AES, ChaCha20Poly1305, MLDSA;
import 'package:hashlib/hashlib.dart'
    show Argon2Security, HMAC, TOTP, argon2id, md5, pbkdf2, scrypt, sha1, sha256;
import 'package:hashlib/random.dart' show randomBytes;

enum KdfKind { argon2id, scrypt, pbkdf2 }

void main() {
  final sealed = AES(key).gcm().encrypt(message, nonce: nonce); // want: AES-GCM
  final old = AES( // want: AES-GCM
    key.sublist(0, 32), // the comment does not end the call
  ).gcm(nonce, aad: header).decrypt(data);
  final aes = AES(key);
  final page = aes.cbc().encrypt(message, iv: iv); // want: AES-CBC
  final tag = aes.cmac().sign(message); // want: CMAC
  final disk = AES.xts(key).encrypt(sector); // want: AES-XTS
  final siv = AES(key).gcmSiv(); // want: AES-GCM-SIV
  final fish = Blowfish(key).ctr(); // want: Blowfish-CTR
  final box = XChaCha20Poly1305(key).seal(message); // want: XChaCha20-Poly1305
  final raw = XSalsa20(key); // want: XSalsa20
  final kem = MLKEM.kem768(); // want: ML-KEM-768
  final both = XWing(); // want: X-Wing
  final cnsa = MLKEM1024P384(); // want: MLKEM1024P384
  final dh = X25519(); // want: X25519
  final ec = ECDH.p384(); // want: ECDH P-384
  final signer = Ed25519(); // want: Ed25519
  final ecdsa = ECDSA.p384(der: true); // want: ECDSA P-384
  final dsa = MLDSA.dsa65(); // want: ML-DSA-65
  final slh = SLHDSA.sha2_128s(); // want: SLH-DSA-128

  final hash = switch (name) {
    'sha256' => sha256, // want: SHA-256
    _ => sha1, // want: SHA-1
  };
  final mac = sha256.hmac.by(key); // want: HMAC-SHA-256
  final same = HMAC(sha256).by(key); // want: HMAC-SHA-256
  final code = TOTP(secret); // want: HMAC-SHA-1
  final longer = TOTP(secret, algo: sha256, digits: 8); // want: HMAC-SHA-256
  final a = argon2id(password, salt, security: Argon2Security.good); // want: Argon2id
  final s = scrypt(password, salt, N: 1 << 15); // want: scrypt
  final p = pbkdf2(password, salt, 600000); // want: PBKDF2
  final q = sha256.pbkdf2(salt, iterations: 600000); // want: PBKDF2-SHA-256
  final h = sha256.hkdf(salt: salt, info: info); // want: HKDF-SHA-256
  final b = blake2b256.string('x'); // want: BLAKE2b-256
  final c = sha3_256sum('x'); // want: SHA3-256

  final any = algo.hmac.by(key); // want: HMAC
  final out = algo.hkdf(salt: salt); // want: HKDF
  print('digest: ${sha384.string('sha1').hex()}'); // want: SHA-384

  print('${name == 'sha1' ? '' : ', algo: $name'}');
  final pattern = RegExp(r'^\w+\'); // a raw string has no escapes
  final kind = KdfKind.argon2id;
  final sum = file.sha256;
  final text = 'AES(key).gcm() and sha1';
  final map = {'md5': 1};
  print(json.encode({'sha256': digest}));
}
