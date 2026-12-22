use rsa::{Oaep, RsaPrivateKey};
use sha2::{Digest, Sha256};
use ring::signature;

fn run<'a>(x: &'a str) {
    let k = RsaPrivateKey::new(&mut rng, 2048); // want: RSA-2048
    let c = k.encrypt(&mut rng, Oaep::new::<Sha256>(), b"x"); // want: RSA-OAEP
    let h = Sha256::new(); // want: SHA-256
    let s = &signature::ECDSA_P256_SHA256_ASN1; // want: ECDSA P-256
    let a = Aes256Gcm::new(&key); // want: AES-256-GCM
    let e = ed25519_dalek::SigningKey::generate(&mut rng); // want: Ed25519
    let q = MlKem768::generate(&mut rng); // want: ML-KEM-768
    let t = r#"RsaPrivateKey::new(&mut rng, 1024)"#;
}
