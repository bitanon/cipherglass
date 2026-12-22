resource "tls_private_key" "a" { # want: RSA-4096
  algorithm = "RSA"
  rsa_bits  = 4096
}
resource "aws_kms_key" "b" {
  customer_master_key_spec = "ECC_NIST_P256" # want: EC key P-256
}
resource "aws_kms_key" "c" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
resource "aws_lb_listener" "d" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06" # want: ECDH
}
