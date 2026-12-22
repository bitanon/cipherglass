<html>don't md5('x')</html>
<?php
use Firebase\JWT\JWT;
$config = ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
$key = openssl_pkey_new($config); // want: RSA-2048
$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); // want: EC key P-256
$c = openssl_encrypt($d, 'aes-256-cbc', $k, 0, $iv); // want: AES-256-CBC
openssl_public_encrypt($d, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING); // want: RSA-OAEP
$h = md5($x); # want: MD5
$h = hash('sha256', $x); // want: SHA-256
$h = $obj->md5($x);
$m = hash_hmac('sha256', $x, $k); // want: HMAC-SHA-256
$t = JWT::encode($claims, $k, 'RS256'); // want: RSA-PKCS1v15
$b = sodium_crypto_box($m, $n, $kp); // want: X25519
$p = password_hash($x, PASSWORD_DEFAULT); // want: bcrypt
