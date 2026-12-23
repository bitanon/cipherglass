import com.google.common.hash.Hashing;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.*;
import io.jsonwebtoken.Jwts;
import okhttp3.TlsVersion;
import org.apache.commons.codec.digest.*;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.engines.AESWrapEngine;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.jose4j.jwk.*;
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.mindrot.jbcrypt.BCrypt;

public class Libraries extends JcaContentSignerBuilder {
    private Libraries(String name) {
        super(name);
    }

    public static Libraries of(String name) {
        return new Libraries(name);
    }

    void run() throws Exception {
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256); // want: RSA-PKCS1v15
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_PSS_USING_SHA512); // want: RSA-PSS
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P384_CURVE_AND_SHA384); // want: ECDSA P-384
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.HMAC_SHA256); // want: HMAC-SHA-256
        jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.RSA_OAEP_256); // want: RSA-OAEP
        jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.DIRECT);
        RsaJwkGenerator.generateJwk(2048); // want: RSA-2048
        EcJwkGenerator.generateJwk(EllipticCurves.P256); // want: EC key P-256
        new RSAKeyGenerator(3072).keyID("1").generate(); // want: RSA-3072
        new ECKeyGenerator(Curve.P_256).generate(); // want: EC key P-256
        new OctetKeyPairGenerator(Curve.Ed25519).generate(); // want: Ed25519
        Jwts.builder().encryptWith(key, Jwts.KEY.RSA_OAEP_256, enc); // want: RSA-OAEP
        Jwts.builder().encryptWith(key, Jwts.KEY.ECDH_ES_A128KW, enc); // want: ECDH | AES-128-KW
        new DigestUtils("SHA3-256").digestAsHex(data); // want: SHA3-256
        new DigestUtils(MessageDigestAlgorithms.SHA_1).digest(data); // want: SHA-1
        DigestUtils.sha3_384Hex(data); // want: SHA3-384
        new HmacUtils(HmacAlgorithms.HMAC_SHA_512, key).hmac(data); // want: HMAC-SHA-512
        HmacUtils.hmacMd5Hex(key, data); // want: HMAC-MD5
        Hashing.hmacSha256(key).hashBytes(data); // want: HMAC-SHA-256
        new SHA3Digest(512); // want: SHA3-512
        new SHA3Digest(); // want: SHA3-256
        new SHAKEDigest(256); // want: SHAKE256
        new KeccakDigest(256); // want: Keccak-256
        HMac mac = new HMac(new SHA384Digest()); // want: HMAC-SHA-384 | SHA-384
        HMac other = new HMac(digest); // want: HMAC
        new AESWrapEngine(); // want: AES-KW
        new HKDFBytesGenerator(digest); // want: HKDF
        new PKCS5S2ParametersGenerator(); // want: PBKDF2
        new Argon2BytesGenerator(); // want: Argon2
        SCrypt.generate(password, salt, 16384, 8, 1, 32); // want: scrypt
        new MLKEMGenerator(random).generateEncapsulated(key); // want: ML-KEM
        ECNamedCurveTable.getParameterSpec("secp256k1"); // want: EC key secp256k1
        ECNamedCurveTable.getParameterSpec(name);
        BCrypt.hashpw(password, BCrypt.gensalt()); // want: bcrypt
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"); // want: EC key
        new ConnectionSpec.Builder(spec).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_0); // want: TLS 1.0
        data.sha1(); // want: SHA-1
        // new SHA3Digest(224)
        String text = "new RSAKeyGenerator(1024)";
    }
}
