#!/bin/sh
openssl genrsa -out key.pem 2048 # want: RSA-2048
openssl req -x509 -newkey rsa:4096 -keyout k.pem -out c.pem # want: RSA-4096
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 # want: RSA-3072
openssl genpkey -algorithm ML-DSA-65 -out k.pem # want: ML-DSA-65
openssl ecparam -genkey -name prime256v1 # want: EC key P-256
openssl dhparam -out dh.pem 2048 # want: DH-2048
ssh-keygen -t rsa -b 4096 -f id -N '' # want: RSA-4096
ssh-keygen -t ed25519 -f id # want: Ed25519
ssh-keygen -R host
keytool -genkeypair -alias a -keyalg RSA -keysize 2048 # want: RSA-2048
md5sum file # want: MD5
