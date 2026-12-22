import java.security.KeyPairGenerator
import java.security.MessageDigest

fun main() {
    val gen = KeyPairGenerator.getInstance("RSA").apply { initialize(4096) } // want: RSA-4096
    val md = MessageDigest.getInstance("SHA-256") // want: SHA-256
    val text = """KeyPairGenerator.getInstance("DSA")"""
}
