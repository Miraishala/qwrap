# QWrap Generated Change Proposal (Human Approval Required)

> **Guardrail**: `qwrap generate` writes configuration files and unified diffs ONLY. Nothing has been applied to live infrastructure, gateways, or trust anchors.

- **Tool**: `qwrap 0.1.0`
- **Policy file**: `qbom-policy.example.yaml`
- **Generated files**: 4
- **Integrity digest**: NSA CNSA 2.0 `SHA-512` (FIPS 180-4)

## Required Human Approvals
- [ ] Security Engineering: verify crypto profile and full NSA CNSA 2.0 suite (`ML-KEM-1024`, `ML-DSA-87`, `LMS/XMSS`, `AES-256-GCM`, `SHA-512/SHA-384`).
- [ ] Platform / Network Engineering: review HA topology, MTU/fragmentation impact, and rollback plan.
- [ ] Workload Owner(s): confirm sunset dates and client identity propagation behavior.

## Workloads
| Workload | Target | Mode | Topology | Profile | CNSA 2.0 | Signature | Hash | Identity | Sunset |
|---|---|---|---|---|---|---|---|---|---|
| `payments-edge` | `nginx` | `gateway_wrap` | `ingress` | `cnsa2-hybrid` | `True` | `ML-DSA-87` | `SHA-512` | `xfcc` | `2029-12-31` |
| `public-envoy` | `envoy` | `gateway_wrap` | `ingress` | `commercial-hybrid` | `False` | `ECDSA-P256` | `SHA-384` | `spiffe` | `2030-06-30` |
| `inter-dc-vpn` | `strongswan` | `gateway_wrap` | `paired` | `cnsa2-hybrid` | `True` | `ML-DSA-87` | `SHA-512` | `spiffe` | `2030-12-31` |
| `payments-k8s-gw` | `kubernetes` | `gateway_wrap` | `ingress` | `cnsa2-hybrid` | `True` | `ML-DSA-87` | `SHA-512` | `xfcc` | `2029-12-31` |

## Compliance & Identity Notes
### `payments-edge`
- **Compliance**: Full NSA CNSA 2.0 hybrid transition suite: ML-KEM-1024 (SecP384r1MLKEM1024), ML-DSA-87 (with CNSA 1.0 ECDSA-P384 transition), AES-256-GCM, SHA-512/SHA-384, and LMS/XMSS for firmware signing. Confirm with your authorizing official whether your regime requires standalone ML-KEM-1024 + ML-DSA-87 (profile: cnsa2-pure).
- **Firmware signing track**: `LMS, XMSS, ML-DSA-87` (NIST SP 800-208 / FIPS 204).
- **Identity continuity**: **PROPAGATED** via `xfcc`.
- **Progression path**: change `mode: gateway_wrap` to `mode: native_pqc` in `qwrap-policy.yaml` once the workload supports native PQC, before sunset `2029-12-31`.

### `public-envoy`
- **Compliance**: Commercial hybrid mode (X25519MLKEM768, RFC 10024). Widest browser and cloud client interoperability, but NOT CNSA 2.0 compliant because it uses ML-KEM-768 and allows ChaCha20-SHA256. Switch to cnsa2-hybrid or cnsa2-pure for NSS/CNSA 2.0 workloads.
- **Firmware signing track**: `LMS, XMSS, ML-DSA-87` (NIST SP 800-208 / FIPS 204).
- **Identity continuity**: **PROPAGATED** via `spiffe`.
- **Progression path**: change `mode: gateway_wrap` to `mode: native_pqc` in `qwrap-policy.yaml` once the workload supports native PQC, before sunset `2030-06-30`.

### `inter-dc-vpn`
- **Compliance**: Full NSA CNSA 2.0 hybrid transition suite: ML-KEM-1024 (SecP384r1MLKEM1024), ML-DSA-87 (with CNSA 1.0 ECDSA-P384 transition), AES-256-GCM, SHA-512/SHA-384, and LMS/XMSS for firmware signing. Confirm with your authorizing official whether your regime requires standalone ML-KEM-1024 + ML-DSA-87 (profile: cnsa2-pure).
- **Firmware signing track**: `LMS, XMSS, ML-DSA-87` (NIST SP 800-208 / FIPS 204).
- **Identity continuity**: **PROPAGATED** via `spiffe`.
- **Progression path**: change `mode: gateway_wrap` to `mode: native_pqc` in `qwrap-policy.yaml` once the workload supports native PQC, before sunset `2030-12-31`.

### `payments-k8s-gw`
- **Compliance**: Full NSA CNSA 2.0 hybrid transition suite: ML-KEM-1024 (SecP384r1MLKEM1024), ML-DSA-87 (with CNSA 1.0 ECDSA-P384 transition), AES-256-GCM, SHA-512/SHA-384, and LMS/XMSS for firmware signing. Confirm with your authorizing official whether your regime requires standalone ML-KEM-1024 + ML-DSA-87 (profile: cnsa2-pure).
- **Firmware signing track**: `LMS, XMSS, ML-DSA-87` (NIST SP 800-208 / FIPS 204).
- **Identity continuity**: **PROPAGATED** via `xfcc`.
- **Progression path**: change `mode: gateway_wrap` to `mode: native_pqc` in `qwrap-policy.yaml` once the workload supports native PQC, before sunset `2029-12-31`.


## Explicitly NOT Covered by the Encapsulation Layer (Separate Tracks)
- **Digital signatures & PKI / trust anchors**: migrate certificates and CAs to **ML-DSA-87** (FIPS 204) on the `signatures_pki` track.
- **Firmware signing & hardware roots of trust**: adopt **LMS / XMSS** (SP 800-208) or **ML-DSA-87** (flagged by NSA PP-26-4956); address via procurement and `firmware_hrot` track.
- **Data at rest**: storage, databases, backups, and KMS envelope encryption using **AES-256** (`data_at_rest` track).
- **Application-level crypto**: code-level asymmetric crypto (`code_crypto` track).
- **Traffic inside the wrapper**: east-west traffic behind the gateway remains classical until migrated to `native_pqc`.

## Generated Artifacts (SHA-512)
| Path | Kind | SHA-512 |
|---|---|---|
| `payments-edge.nginx.conf` | `nginx` | `056d89a0fdd602f51cca0de5ce91c72665a74cd5d57cdfaff35313ca892a064bff35a1c5b0234a26ce403d708db958941b998bb82532a4b28c9b451a089cb8af` |
| `public-envoy.envoy.yaml` | `envoy` | `acdb7b7725d53866ce4a5f35c5ae63ebed926b02db21be73866eb2c0e1f8e635fbb9f0aa12c4c45ab69ec4edcc77996b03666c74df8ccfd913b1e01c8c6339c0` |
| `inter-dc-vpn.swanctl.conf` | `strongswan` | `d4b89e9e40f4b776e56adefa60d00da742d213b94a9ec49f08c5b6f65dedc51c67f4b58d14729f045a811499050abe5dfdd7f3663c0d568899610fe7b0dae356` |
| `payments-k8s-gw.k8s.yaml` | `kubernetes` | `e4823a9ed29065c939ce8f4b3e0f4f417ea2579b498f5f8e98f3325b53bbf521004a053f67e1e8f6f59680b90c725cae822824ffac51694aeefb74358ad10139` |
