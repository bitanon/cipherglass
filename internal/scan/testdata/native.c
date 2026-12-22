#include <openssl/evp.h>
#include <openssl/rsa.h>
#define KEY_BITS 2048
/* RSA_generate_key_ex(rsa, 512, e, NULL); */
void run(void) {
  RSA_generate_key_ex(rsa, KEY_BITS, e, NULL); /* want: RSA-2048 */
  EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072); // want: RSA
  EVP_PKEY *q = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); // want: ML-KEM-768
  EVP_PKEY *g = EVP_EC_gen("P-256"); // want: EC key P-256
  EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // want: EC key P-256
  RSA_public_encrypt(n, from, to, rsa, RSA_PKCS1_OAEP_PADDING); // want: RSA-OAEP
  ECDH_compute_key(out, 32, pub, ec, NULL); // want: ECDH
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv); // want: AES-256-GCM
  EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv); // want: 3DES-CBC
  EVP_DigestInit_ex(md, EVP_sha1(), NULL); // want: SHA-1
  MD5_Init(&c); // want: MD5
  SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519"); // want: X25519MLKEM768 | X25519
  SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256"); // want: ECDH | RSA | AES-128-GCM | SHA-256
  SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION); // want: TLS 1.2
  crypto_box_easy(c1, m, len, n, pk, sk); // want: X25519
  int c = crypto_box_noncebytes();
  puts("EVP_md5()");
}
