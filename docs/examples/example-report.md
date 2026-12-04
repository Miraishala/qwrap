# QWrap Quantum-Risk Summary & Design Suggestions

- **Tool**: `qwrap 0.1.0`
- **Content SHA-512**: `39af67ca818d5395564706d6159648eef2fa6f3f66d7d9b807fa8a7a6319d61adfa4893d8ba0cb6cf7c077d463b3d97d6ebffe0fbc44ba1988cf9d543861422a`
- **Assets**: 30 (unclassified: 1)
- **Rule set**: `1.0.0`
- **Mosca clock / CRQC**: `2026-12-04` -> `2033-01-01` (Z = 6.08y)

## Summary by Priority

| Priority | Count |
|---|---|
| `critical` | 21 |
| `high` | 1 |
| `info` | 8 |

## High-Priority Design Suggestions

### `k8s/ingress.yaml#Ingress/payments/checkout-ingress.ssl-ecdh-curve[P-256]` (critical)
- **Finding**: `key_exchange` uses `P-256` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:k8s_ingress_tls`)
- **Evidence**: `Ingress payments/checkout-ingress ssl-ecdh-curve=X25519:P-256`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **Rationale**: Long-lived data crossing an untrusted boundary is immediately vulnerable to harvest-now-decrypt-later; terminate hybrid ML-KEM at an encapsulation gateway while keeping internal services stable.
- **Why over alternatives**: `library_upgrade`: Appropriate once the boundary is protected or for shorter shelf-life data.; `native_pqc`: Higher coordination cost across legacy runtimes; schedule native PQC migration before the gateway sunset date.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `k8s/ingress.yaml#Ingress/payments/checkout-ingress.ssl-ecdh-curve[X25519]` (critical)
- **Finding**: `key_exchange` uses `X25519` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:k8s_ingress_tls`)
- **Evidence**: `Ingress payments/checkout-ingress ssl-ecdh-curve=X25519:P-256`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **Rationale**: Long-lived data crossing an untrusted boundary is immediately vulnerable to harvest-now-decrypt-later; terminate hybrid ML-KEM at an encapsulation gateway while keeping internal services stable.
- **Why over alternatives**: `library_upgrade`: Appropriate once the boundary is protected or for shorter shelf-life data.; `native_pqc`: Higher coordination cost across legacy runtimes; schedule native PQC migration before the gateway sunset date.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `k8s/ingress.yaml#Ingress/payments/checkout-ingress.ssl-protocols[TLSv1.2]` (critical)
- **Finding**: `protocol` uses `TLS-1.2` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:k8s_ingress_tls`)
- **Evidence**: `Ingress payments/checkout-ingress ssl-protocols=TLSv1.2 TLSv1.3`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-004`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [CISA-PQC-ROADMAP](https://www.cisa.gov/quantum))
- **Rationale**: TLS 1.2 and earlier cannot negotiate standard ML-KEM hybrid key exchange and allow downgrade attacks; terminate TLS 1.3 with PQC at the boundary.
- **Why over alternatives**: `library_upgrade`: Disable TLS <= 1.2 directly on the origin if the runtime already supports TLS 1.3 and PQC groups.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `nginx/edge.conf#server[payments.example.com].ssl_ecdh_curve[X25519]` (critical)
- **Finding**: `key_exchange` uses `X25519` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `boundary_rule:path:nginx/**`)
- **Evidence**: `ssl_ecdh_curve X25519:prime256v1;`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **Rationale**: Long-lived data crossing an untrusted boundary is immediately vulnerable to harvest-now-decrypt-later; terminate hybrid ML-KEM at an encapsulation gateway while keeping internal services stable.
- **Why over alternatives**: `library_upgrade`: Appropriate once the boundary is protected or for shorter shelf-life data.; `native_pqc`: Higher coordination cost across legacy runtimes; schedule native PQC migration before the gateway sunset date.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `nginx/edge.conf#server[payments.example.com].ssl_ecdh_curve[prime256v1]` (critical)
- **Finding**: `key_exchange` uses `P-256` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `boundary_rule:path:nginx/**`)
- **Evidence**: `ssl_ecdh_curve X25519:prime256v1;`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **Rationale**: Long-lived data crossing an untrusted boundary is immediately vulnerable to harvest-now-decrypt-later; terminate hybrid ML-KEM at an encapsulation gateway while keeping internal services stable.
- **Why over alternatives**: `library_upgrade`: Appropriate once the boundary is protected or for shorter shelf-life data.; `native_pqc`: Higher coordination cost across legacy runtimes; schedule native PQC migration before the gateway sunset date.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `nginx/edge.conf#server[payments.example.com].ssl_protocols[TLSv1.2]` (critical)
- **Finding**: `protocol` uses `TLS-1.2` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `boundary_rule:path:nginx/**`)
- **Evidence**: `ssl_protocols TLSv1.2 TLSv1.3;`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-004`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [CISA-PQC-ROADMAP](https://www.cisa.gov/quantum))
- **Rationale**: TLS 1.2 and earlier cannot negotiate standard ML-KEM hybrid key exchange and allow downgrade attacks; terminate TLS 1.3 with PQC at the boundary.
- **Why over alternatives**: `library_upgrade`: Disable TLS <= 1.2 directly on the origin if the runtime already supports TLS 1.3 and PQC groups.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_cloudfront_distribution.portal.min_protocol[tls1.2]` (critical)
- **Finding**: `protocol` uses `TLS-1.2` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_cloudfront_distribution`)
- **Evidence**: `aws_cloudfront_distribution.portal viewer_certificate.minimum_protocol_version=CloudFront-Viewer-Default-PQ (provider default)`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-TLS-004`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [CISA-PQC-ROADMAP](https://www.cisa.gov/quantum))
- **Rationale**: TLS 1.2 and earlier cannot negotiate standard ML-KEM hybrid key exchange and allow downgrade attacks; terminate TLS 1.3 with PQC at the boundary.
- **Why over alternatives**: `library_upgrade`: Disable TLS <= 1.2 directly on the origin if the runtime already supports TLS 1.3 and PQC groups.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_cloudfront_distribution.portal.origin[onprem-origin].kex[P-256]` (critical)
- **Finding**: `key_exchange` uses `P-256` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_cloudfront_distribution.origin_leg`)
- **Evidence**: `aws_cloudfront_distribution.portal origin[onprem-origin] edge->origin leg`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **Rationale**: Long-lived data crossing an untrusted boundary is immediately vulnerable to harvest-now-decrypt-later; terminate hybrid ML-KEM at an encapsulation gateway while keeping internal services stable.
- **Why over alternatives**: `library_upgrade`: Appropriate once the boundary is protected or for shorter shelf-life data.; `native_pqc`: Higher coordination cost across legacy runtimes; schedule native PQC migration before the gateway sunset date.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_cloudfront_distribution.portal.origin[onprem-origin].kex[X25519]` (critical)
- **Finding**: `key_exchange` uses `X25519` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_cloudfront_distribution.origin_leg`)
- **Evidence**: `aws_cloudfront_distribution.portal origin[onprem-origin] edge->origin leg`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `self_hosted_gateway` (rule `QBOM-TLS-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **Rationale**: Long-lived data crossing an untrusted boundary is immediately vulnerable to harvest-now-decrypt-later; terminate hybrid ML-KEM at an encapsulation gateway while keeping internal services stable.
- **Why over alternatives**: `library_upgrade`: Appropriate once the boundary is protected or for shorter shelf-life data.; `native_pqc`: Higher coordination cost across legacy runtimes; schedule native PQC migration before the gateway sunset date.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_lb_listener.payments_https.kex[P-256]` (critical)
- **Finding**: `key_exchange` uses `P-256` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_lb_listener`)
- **Evidence**: `aws_lb_listener.payments_https ssl_policy=ELBSecurityPolicy-2016-08 (provider default)`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_lb_listener.payments_https.kex[P-384]` (critical)
- **Finding**: `key_exchange` uses `P-384` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_lb_listener`)
- **Evidence**: `aws_lb_listener.payments_https ssl_policy=ELBSecurityPolicy-2016-08 (provider default)`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_lb_listener.payments_https.kex[RSA-2048]` (critical)
- **Finding**: `key_exchange` uses `RSA-2048` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_lb_listener`)
- **Evidence**: `aws_lb_listener.payments_https ssl_policy=ELBSecurityPolicy-2016-08 (provider default)`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#aws_lb_listener.payments_https.min_protocol[tls1.2]` (critical)
- **Finding**: `protocol` uses `TLS-1.2` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:aws:aws_lb_listener`)
- **Evidence**: `aws_lb_listener.payments_https ssl_policy=ELBSecurityPolicy-2016-08 (provider default)`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-TLS-004`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [CISA-PQC-ROADMAP](https://www.cisa.gov/quantum))
- **Rationale**: TLS 1.2 and earlier cannot negotiate standard ML-KEM hybrid key exchange and allow downgrade attacks; terminate TLS 1.3 with PQC at the boundary.
- **Why over alternatives**: `library_upgrade`: Disable TLS <= 1.2 directly on the origin if the runtime already supports TLS 1.3 and PQC groups.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#azurerm_cdn_frontdoor_custom_domain.api_eu.kex[P-256]` (critical)
- **Finding**: `key_exchange` uses `P-256` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:azure:azurerm_cdn_frontdoor_custom_domain`)
- **Evidence**: `azurerm_cdn_frontdoor_custom_domain.api_eu tls.minimum_tls_version=TLS12`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#azurerm_cdn_frontdoor_custom_domain.api_eu.kex[X25519]` (critical)
- **Finding**: `key_exchange` uses `X25519` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:azure:azurerm_cdn_frontdoor_custom_domain`)
- **Evidence**: `azurerm_cdn_frontdoor_custom_domain.api_eu tls.minimum_tls_version=TLS12`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#azurerm_cdn_frontdoor_custom_domain.api_eu.min_protocol[tls1.2]` (critical)
- **Finding**: `protocol` uses `TLS-1.2` (`shor_broken`, protocol `tls1.2`, exposure `untrusted` via `asset_fact:azure:azurerm_cdn_frontdoor_custom_domain`)
- **Evidence**: `azurerm_cdn_frontdoor_custom_domain.api_eu tls.minimum_tls_version=TLS12`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-TLS-004`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [CISA-PQC-ROADMAP](https://www.cisa.gov/quantum))
- **Rationale**: TLS 1.2 and earlier cannot negotiate standard ML-KEM hybrid key exchange and allow downgrade attacks; terminate TLS 1.3 with PQC at the boundary.
- **Why over alternatives**: `library_upgrade`: Disable TLS <= 1.2 directly on the origin if the runtime already supports TLS 1.3 and PQC groups.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#google_compute_ssl_policy.public_lb.kex[P-256]` (critical)
- **Finding**: `key_exchange` uses `P-256` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:gcp:google_compute_ssl_policy`)
- **Evidence**: `google_compute_ssl_policy.public_lb profile=COMPATIBLE`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#google_compute_ssl_policy.public_lb.kex[RSA-2048]` (critical)
- **Finding**: `key_exchange` uses `RSA-2048` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:gcp:google_compute_ssl_policy`)
- **Evidence**: `google_compute_ssl_policy.public_lb profile=COMPATIBLE`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#google_compute_ssl_policy.public_lb.kex[X25519]` (critical)
- **Finding**: `key_exchange` uses `X25519` (`shor_broken`, protocol `tls1.3`, exposure `untrusted` via `asset_fact:gcp:google_compute_ssl_policy`)
- **Evidence**: `google_compute_ssl_policy.public_lb profile=COMPATIBLE`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-EDGE-001`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [NIST-FIPS-203](https://csrc.nist.gov/pubs/fips/203/final))
- **Rationale**: The trust boundary is already a managed edge that supports a post-quantum TLS policy; switching the IaC policy protects client-to-edge traffic immediately with minimal blast radius.
- **Why over alternatives**: `native_pqc`: Backends can migrate to native PQC incrementally after the public boundary is protected.; `self_hosted_gateway`: Avoid deploying an extra proxy tier when the managed edge natively supports hybrid ML-KEM.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `terraform/edge.tf#google_compute_ssl_policy.public_lb.min_protocol[tls1.0]` (critical)
- **Finding**: `protocol` uses `TLS-1.0` (`shor_broken`, protocol `tls1.0`, exposure `untrusted` via `asset_fact:gcp:google_compute_ssl_policy`)
- **Evidence**: `google_compute_ssl_policy.public_lb profile=COMPATIBLE`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `gateway_wrap` via `managed_edge_policy` (rule `QBOM-TLS-004`, sources: [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/), [NIST-IR-8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [CISA-PQC-ROADMAP](https://www.cisa.gov/quantum))
- **Rationale**: TLS 1.2 and earlier cannot negotiate standard ML-KEM hybrid key exchange and allow downgrade attacks; terminate TLS 1.3 with PQC at the boundary.
- **Why over alternatives**: `library_upgrade`: Disable TLS <= 1.2 directly on the origin if the runtime already supports TLS 1.3 and PQC groups.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

### `ipsec/swanctl.conf#conn[wan-legacy].ike_kex[ecp384]` (critical)
- **Finding**: `key_exchange` uses `P-384` (`shor_broken`, protocol `ikev2`, exposure `untrusted` via `boundary_rule:path:ipsec/**`)
- **Evidence**: `proposals = aes256gcm16-sha384-ecp384`
- **Mosca**: X=8.00y, Y=2.00y, Z=6.08y, margin=3.92y, at_risk=True
- **Action**: `gateway_wrap` via `ipsec_tunnel` (rule `QBOM-IPSEC-001`, sources: [NSA-CNSA2](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), [IETF-RFC-9370](https://www.rfc-editor.org/rfc/rfc9370), [NSA-PP-26-4956](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/))
- **Rationale**: Classical Diffie-Hellman/ECDH IKEv2 tunnels over WAN/inter-DC links are exposed to harvest-now-decrypt-later; upgrade peers to IKEv2 multiple key exchanges (RFC 9370) with ML-KEM-1024 and enable IKE fragmentation.
- **Why over alternatives**: `native_pqc`: Application workloads behind the VPN stay untouched while the tunnel encapsulates traffic.
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2030-12-31` (owner: `netops`)

### `k8s/ingress.yaml#Deployment/payments/legacy-proxy.container[proxy].image` (high)
- **Finding**: `key_exchange` uses `ECDHE` (`shor_broken`, protocol `tls1.2`, exposure `unknown` via `unresolved`)
- **Evidence**: `Deployment payments/legacy-proxy image=nginx:1.25-bookworm`
- **Mosca**: X=10.00y, Y=2.00y, Z=6.08y, margin=5.92y, at_risk=True
- **Action**: `unclassified` (requires human review; never guessed)
- **Identity note**: client identity continuity is `unknown` — propagate via mTLS/SPIFFE or XFCC when terminating at a gateway.
- **Sunset date**: `2033-12-31` (owner: `payments`)

## Out-of-Scope / Separate Tracks (Not Covered by Wrapper)

| Track | Status | Assets | Note |
|---|---|---|---|
| `signatures_pki` | `out_of_scope_separate_track` | 0 | Out of scope for gateway wrapper: migrate certificates, CAs and trust anchors separately. |
| `firmware_hrot` | `out_of_scope_separate_track` | 0 | Out of scope / separate track: hardware roots of trust and firmware signing. |
| `data_at_rest` | `out_of_scope_separate_track` | 0 | Out of scope / separate track: storage, backups and KMS envelope encryption. |
| `code_crypto` | `out_of_scope_separate_track` | 0 | Out of scope / separate track: application-level crypto (extension point for CBOMkit). |
| `inside_wrapper` | `out_of_scope_separate_track` | 0 | Out of scope for wrapper: internal traffic behind the encapsulation boundary. |
