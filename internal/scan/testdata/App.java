import java.security.*;
import javax.crypto.*;
import javax.net.ssl.SSLContext;
import io.jsonwebtoken.SignatureAlgorithm;

/** KeyPairGenerator.getInstance("DSA") is only mentioned. */
class App {
    static final int BITS = 3072;
    static final String TRANSFORM = "AES/GCM/NoPadding";

    void run(String chosen, SSLParameters params) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // want: RSA-2048
        kpg.initialize(2048);
        KeyPairGenerator big = KeyPairGenerator.getInstance("RSA"); // want: RSA-3072
        big.initialize(BITS);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // want: EC key P-256
        ec.initialize(new ECGenParameterSpec("secp256r1")); // want: EC key P-256
        KeyPairGenerator x = KeyPairGenerator.getInstance("X25519"); // want: X25519
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM-768"); // want: ML-KEM-768
        Cipher a = Cipher.getInstance(TRANSFORM); // want: AES-GCM
        Cipher b = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // want: RSA-OAEP
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // want: 3DES-CBC
        Cipher d = Cipher.getInstance(chosen); // want: Unknown cipher
        Signature s = Signature.getInstance("SHA256withECDSA"); // want: ECDSA
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // want: ECDH
        KEM kem = KEM.getInstance("ML-KEM"); // want: ML-KEM
        MessageDigest md = MessageDigest.getInstance("MD5"); // want: MD5
        Mac mac = Mac.getInstance("HmacSHA256"); // want: HMAC-SHA-256
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); // want: PBKDF2-SHA-256
        KeyGenerator kg = KeyGenerator.getInstance("AES"); // want: AES-256
        kg.init(256);
        SSLContext old = SSLContext.getInstance("TLSv1.1"); // want: TLS 1.1
        SSLContext tls = SSLContext.getInstance("TLS");
        params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); // want: X25519MLKEM768 | X25519
        socket.setEnabledProtocols(new String[] {"TLSv1.2"}); // want: TLS 1.2
        socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
        Jwts.builder().signWith(key, SignatureAlgorithm.RS256); // want: RSA-PKCS1v15
        String text = "Signature.getInstance(\"SHA1withRSA\")";
        char quote = '"'; Signature t = Signature.getInstance("Ed25519"); // want: Ed25519
    }
}
