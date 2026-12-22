import 'package:pointycastle/export.dart';
import 'package:cryptography/cryptography.dart';
import 'package:hashlib/hashlib.dart';

void main() async {
  final p = RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64); // want: RSA-2048
  final d = ECDomainParameters('prime256v1'); // want: EC key P-256
  final e = await X25519().newKeyPair(); // want: X25519
  final s = Ed25519(); // want: Ed25519
  final g = AesGcm.with256bits(); // want: AES-256-GCM
  final h = md5.convert(x); // want: MD5
  final i = sha256sum('x'); // want: SHA-256
}
