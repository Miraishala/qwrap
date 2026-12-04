# QWrap Generated Change Proposal (Human Approval Required)

> **Guardrail**: `qwrap generate` writes configuration files and unified diffs ONLY. Nothing has been applied to live infrastructure, gateways, or trust anchors.

- **Tool**: `qwrap 0.1.0`
- **Policy file**: `qbom-policy.yaml`
- **Generated files**: 1
- **Integrity digest**: NSA CNSA 2.0 `SHA-512` (FIPS 180-4)

## Required Human Approvals
- [ ] Security Engineering: verify crypto profile and full NSA CNSA 2.0 suite (`ML-KEM-1024`, `ML-DSA-87`, `LMS/XMSS`, `AES-256-GCM`, `SHA-512/SHA-384`).
- [ ] Platform / Network Engineering: review HA topology, MTU/fragmentation impact, and rollback plan.
- [ ] Workload Owner(s): confirm sunset dates and client identity propagation behavior.

## Workloads
| Workload | Target | Mode | Topology | Profile | CNSA 2.0 | Signature | Hash | Identity | Sunset |
|---|---|---|---|---|---|---|---|---|---|
| `lab-edge` | `nginx` | `gateway_wrap` | `ingress` | `cnsa2-hybrid` | `True` | `ML-DSA-87` | `SHA-512` | `xfcc` | `2030-12-31` |

## Compliance & Identity Notes
### `lab-edge`
- **Compliance**: Full NSA CNSA 2.0 hybrid transition suite: ML-KEM-1024 (SecP384r1MLKEM1024), ML-DSA-87 (with CNSA 1.0 ECDSA-P384 transition), AES-256-GCM, SHA-512/SHA-384, and LMS/XMSS for firmware signing. Confirm with your authorizing official whether your regime requires standalone ML-KEM-1024 + ML-DSA-87 (profile: cnsa2-pure).
- **Firmware signing track**: `LMS, XMSS, ML-DSA-87` (NIST SP 800-208 / FIPS 204).
- **Identity continuity**: **PROPAGATED** via `xfcc`.
- **Progression path**: change `mode: gateway_wrap` to `mode: native_pqc` in `qwrap-policy.yaml` once the workload supports native PQC, before sunset `2030-12-31`.


## Explicitly NOT Covered by the Encapsulation Layer (Separate Tracks)
- **Digital signatures & PKI / trust anchors**: migrate certificates and CAs to **ML-DSA-87** (FIPS 204) on the `signatures_pki` track.
- **Firmware signing & hardware roots of trust**: adopt **LMS / XMSS** (SP 800-208) or **ML-DSA-87** (flagged by NSA PP-26-4956); address via procurement and `firmware_hrot` track.
- **Data at rest**: storage, databases, backups, and KMS envelope encryption using **AES-256** (`data_at_rest` track).
- **Application-level crypto**: code-level asymmetric crypto (`code_crypto` track).
- **Traffic inside the wrapper**: east-west traffic behind the gateway remains classical until migrated to `native_pqc`.

## Generated Artifacts (SHA-512)
| Path | Kind | SHA-512 |
|---|---|---|
| `lab-edge.nginx.conf` | `nginx` | `b551d457c05a26cf68ddbe3a70c054efbaaea22fc6bbfaeaf6c8bc189908b7cd5dcc48e7f91cfd2367690c1f102ac45358c597d4b8558d4187e603c2e985119c` |
