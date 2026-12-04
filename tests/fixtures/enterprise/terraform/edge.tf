resource "aws_lb_listener" "payments_https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/pay/1"
  port              = 443
  protocol          = "HTTPS"
  # ssl_policy intentionally omitted -> IaC defaults to ELBSecurityPolicy-2016-08
}

resource "aws_cloudfront_distribution" "portal" {
  enabled = true
  origin {
    domain_name = "origin.onprem.example.com"
    origin_id   = "onprem-origin"
  }
}

resource "azurerm_cdn_frontdoor_custom_domain" "api_eu" {
  name = "api-eu"
  tls {
    minimum_tls_version = "TLS12"
  }
}

resource "google_compute_ssl_policy" "public_lb" {
  name    = "public-lb-policy"
  profile = "COMPATIBLE"
}
