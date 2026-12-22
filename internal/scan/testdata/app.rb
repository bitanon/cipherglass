require 'openssl'
key = OpenSSL::PKey::RSA.new(2048) # want: RSA-2048
key = OpenSSL::PKey::RSA.generate 4096 # want: RSA-4096
pub = OpenSSL::PKey::RSA.new(File.read(path)) # want: RSA
ec = OpenSSL::PKey::EC.generate('prime256v1') # want: EC key P-256
c = OpenSSL::Cipher.new('aes-256-gcm') # want: AES-256-GCM
d = Digest::MD5.hexdigest(x) # want: MD5
m = OpenSSL::HMAC.hexdigest('SHA256', k, x) # want: HMAC-SHA-256
t = JWT.encode(claims, key, 'RS256') # want: RSA-PKCS1v15

exchange = OpenSSL::PKey.generate_key("X25519") # want: X25519
signer = OpenSSL::PKey.generate_key("ML-DSA-65") # want: ML-DSA-65
