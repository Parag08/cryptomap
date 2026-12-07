# Annotated cases for rules/semgrep/config.yaml (Terraform).
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  # ruleid: cryptomap.config.terraform-lb-policy-classical
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.web.arn
}

resource "aws_lb_listener" "pq" {
  load_balancer_arn = aws_lb.web.arn
  port              = 8443
  protocol          = "HTTPS"
  # ruleid: cryptomap.config.terraform-lb-policy-pq
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_kms_key" "signing" {
  # ruleid: cryptomap.config.terraform-kms-rsa
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "curve" {
  # ruleid: cryptomap.config.terraform-kms-ecc
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  # ok: cryptomap.config.terraform-kms-rsa, cryptomap.config.terraform-kms-ecc
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}

resource "aws_acm_certificate" "web" {
  domain_name       = "www.example.com"
  validation_method = "DNS"
  # ruleid: cryptomap.config.terraform-acm-ecdsa
  key_algorithm     = "EC_prime256v1"
}

resource "aws_acm_certificate" "legacy" {
  domain_name   = "legacy.example.com"
  # ruleid: cryptomap.config.terraform-acm-rsa
  key_algorithm = "RSA_2048"
}

resource "aws_cloudfront_distribution" "other" {
  # ok: cryptomap.config.terraform-lb-policy-classical
  ssl_policy = "TLSv1.2_2021"
}
