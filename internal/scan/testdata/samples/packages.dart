import 'package:cryptography/cryptography.dart';
import 'package:encrypt/encrypt.dart';
import 'package:pointycastle/export.dart';

class RSASigner extends Signer {
  RSASigner(this.key);
}

void main() {
  final gcm = GCMBlockCipher(AESEngine()); // want: AES-GCM
  final des = CBCBlockCipher(DESedeEngine()); // want: 3DES-CBC
  final engine = AESEngine(); // want: AES
  final chacha = ChaCha7539Engine(); // want: ChaCha20
  final digest = Digest('SHA-256'); // want: SHA-256
  final keccak = KeccakDigest(256); // want: Keccak-256
  final block = PaddedBlockCipher('AES/CBC/PKCS7'); // want: AES-CBC
  final mac = HMac(SHA256Digest(), 64); // want: HMAC-SHA-256
  final kdf = PBKDF2KeyDerivator(mac); // want: PBKDF2
  final password = Argon2BytesGenerator(); // want: Argon2
  final aes = AES(key, mode: AESMode.cbc); // want: AES-CBC
  final sic = AES(key); // want: AES-CTR
  final box = Xchacha20.poly1305Aead(); // want: XChaCha20-Poly1305
  final hash = Sha256(); // want: SHA-256
  final hmac = Hmac.sha512(); // want: HMAC-SHA-512
  final hmac2 = Hmac(Sha256()); // want: HMAC-SHA-256
  final hkdf = Hkdf(hmac: hmac, outputLength: 32); // want: HKDF
  final argon = Argon2id(memory: 19456, parallelism: 1, iterations: 2, hashLength: 32); // want: Argon2id
}
