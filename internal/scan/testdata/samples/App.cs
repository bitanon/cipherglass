using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
class App {
  void Run() {
    var a = RSA.Create(2048); // want: RSA-2048
    var b = new RSACryptoServiceProvider(1024); // want: RSA-1024
    var c = ECDsa.Create(ECCurve.NamedCurves.nistP256); // want: ECDSA P-256
    var d = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384); // want: ECDH P-384
    var e = a.Encrypt(x, RSAEncryptionPadding.OaepSHA256); // want: RSA-OAEP
    var f = TripleDES.Create(); // want: 3DES
    var g = SHA256.HashData(x); // want: SHA-256
    var h = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // want: ML-KEM-768
    var i = new SigningCredentials(k, SecurityAlgorithms.RsaSha256); // want: RSA-PKCS1v15
    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11; // want: TLS 1.1
    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;
    var p = @"C:\"; var q = MD5.Create(); // want: MD5
  }
}
