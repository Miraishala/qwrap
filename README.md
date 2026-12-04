# QWrap (`qwrap`)

**Deterministic Quantum-Risk Bill of Materials (QBOM) and NSA CNSA 2.0 Post-Quantum Cryptography (PQC) Encapsulation CLI for CI/CD.**

`qwrap` discovers cryptography across TLS endpoints, configs, certificates, IPsec tunnels, Kubernetes, and multi-cloud Terraform IaC; emits a valid **CycloneDX 1.7 CBOM** plus a **QBOM 1.0** quantum-risk layer; scores urgency with **Mosca's inequality**; recommends actions from a **versioned YAML rule set** aligned with the **full NSA CNSA 2.0 trusted algorithm suite** (**ML-KEM-1024** FIPS 203, **ML-DSA-87** FIPS 204, **LMS / XMSS** SP 800-208, **AES-256-GCM** FIPS 197, and **SHA-512 / SHA-384** FIPS 180-4, plus NSA PP-26-4956 & IETF RFC 9370); generates hardened **PQC encapsulation configs and PR-ready diffs**; verifies handshakes, downgrade resistance, MTU fragmentation, and latency; and tracks drift and sunset dates over time.

**Zero LLMs, zero inference APIs, zero guessing.** Same input always yields byte-identical **SHA-512** output.

[![QWrap Demo](docs/demo/qwrap-demo-thumb.png)](docs/demo/qwrap-demo.mp4)

### Full NSA CNSA 2.0 Trusted Algorithm Suite
| Cryptographic Function | NSA CNSA 2.0 Standard | How `qwrap` Enforces It |
|---|---|---|
| **Key Establishment (KEM)** | **ML-KEM-1024** (NIST FIPS 203) | `SecP384r1MLKEM1024` (`cnsa2-hybrid`) / `MLKEM1024` (`cnsa2-pure`) & RFC 9370 `ke1_mlkem1024` |
| **Digital Signatures (TLS / PKI)** | **ML-DSA-87** (NIST FIPS 204) | `ssl_conf_command SignatureAlgorithms mldsa87...` in NGINX/K8s + OID recognition in `certs` scanner |
| **Software & Firmware Signing** | **LMS** & **XMSS** (NIST SP 800-208) | Cataloged as `cnsa2_approved: true` and tracked on the explicit `firmware_hrot` track |
| **Symmetric Encryption** | **AES-256** (NIST FIPS 197) | Strict `TLS_AES_256_GCM_SHA384` (no ChaCha20/SHA-256 in CNSA 2.0 profiles) & `aes256gcm16` in IPsec |
| **Cryptographic Hashing** | **SHA-512** / **SHA-384** (NIST FIPS 180-4) | All `qwrap` fingerprints, content/catalog/ruleset/artifact/verdict digests use **SHA-512**; `QBOM-HASH-001` flags MD5, SHA-1, and SHA-256 |

---

## Architecture

```mermaid
flowchart LR
  subgraph Inputs
    R["Repos / IaC / Configs"]
    H["host:port TLS"]
    C["X.509 Certs"]
    Y["qwrap.yaml + qwrap-policy.yaml"]
  end
  subgraph Data["Versioned Data Packs (Zero Hardcoding)"]
    CAT["catalogs/algorithms + providers/*"]
    RUL["rules/*.yaml + sources.yaml"]
    TPL["templates/*.j2"]
  end
  R & H & C --> D["discover"]
  D --> N["normalize: CycloneDX 1.7 CBOM"]
  N --> E["enrich: QBOM 1.0 Layer"]
  CAT & Y --> E
  E --> S["score: Mosca (X + Y - Z)"]
  S --> RC["recommend: Rules Engine"]
  RUL --> RC
  RC --> G["gate (thresholds, baseline, sunsets)"]
  RC --> GEN["generate (files + diffs only)"]
  TPL --> GEN
  GEN --> V["verify (handshake, downgrade, MTU, latency)"]
  RC --> T["track: diff & drift flags"]
  T --> G
  G --> O["json | cbom | sarif | junit | markdown | table"]
```

### Encapsulation Model (6in4 Analogue)
Internal workloads keep their existing classical algorithms and remain stable while PQC key exchange is applied at trust boundaries:
- **Managed cloud edge (`wrap_via: managed_edge_policy`)**: flips the cloud load balancer / CDN TLS policy via a one-line Terraform diff. Edge-to-origin legs are tracked as separate assets so a PQ edge never hides a classical WAN link.
- **Self-hosted gateway (`wrap_via: self_hosted_gateway`)**: hardened HA NGINX (OpenSSL 3.5+) or Envoy gateway terminating hybrid/pure ML-KEM-1024 + ML-DSA-87 + AES-256-GCM-SHA384 and propagating client identity via XFCC or SPIFFE/mTLS.
- **IPsec tunnel (`wrap_via: ipsec_tunnel`)**: strongSwan IKEv2 with RFC 9370 multiple key exchanges (`aes256gcm16-prfsha512-ecp384-ke1_mlkem1024`, ESP `aes256gcm16-sha512`) and RFC 7383 fragmentation.
- **Progression**: moving any workload from `gateway_wrap` to `native_pqc` is a single-line change in `qwrap-policy.yaml`, enforced by per-workload sunset dates in `qwrap gate`.

### Explicitly Out of Scope / Separate Tracks
`qwrap` never marks wrapper gaps as covered. Every QBOM output and `CHANGE.md` explicitly lists separate tracks:
- `signatures_pki`: certificates, CAs, trust anchors (NSA CNSA 2.0 **ML-DSA-87** track)
- `firmware_hrot`: firmware signing and hardware roots of trust (**LMS / XMSS** SP 800-208, flagged in NSA PP-26-4956)
- `data_at_rest`: storage, backups, and KMS envelope encryption (**AES-256**)
- `code_crypto`: application-level crypto (extension point for CBOMkit)
- `inside_wrapper`: east-west traffic inside the encapsulation boundary

---

## CLI Reference

| Command | Purpose |
|---|---|
| `qwrap scan <target...>` | Discover crypto in repos, config dirs, `host:port`, cert files -> CycloneDX 1.7 CBOM |
| `qwrap enrich` | Add QBOM quantum-risk layer on top of a CBOM (idempotent, SHA-512 fingerprints) |
| `qwrap score` | Score assets with Mosca's inequality (`Decimal` arithmetic) and priority banding |
| `qwrap recommend` | Match assets against versioned YAML rules (`--format markdown` for design suggestions) |
| `qwrap gate` | CI policy gate: thresholds, `--baseline`, `max_unclassified`, and sunset enforcement |
| `qwrap run [target...]` | Default CI entrypoint: `scan -> enrich -> score -> recommend -> gate` |
| `qwrap generate --policy <file>` | Render gateway/IPsec/K8s configs, Terraform `.diff` files, and `CHANGE.md` (never applies) |
| `qwrap verify [host:port \| --ipsec-config]` | Handshake, downgrade, MTU/fragmentation, and latency verification (SHA-512 verdict) |
| `qwrap diff <old> <new>` | Compute QBOM drift (`added`, `removed`, `worsened`, `improved`, `driftFlags`) |
| `qwrap rules validate \| list` | Validate and inspect the versioned rule set |
| `qwrap version` | Print tool, rule-set (SHA-512), catalog, and scanner versions |

Global flags (accepted before or after subcommands): `--config`, `--format json|cbom|sarif|junit|markdown|table`, `--output`, `--offline`, `--baseline`, `--fail-on critical|high|medium|any`, `--rules`, `--quiet`, `--no-color`.

### Exit Codes (Precedence: `2 > 3 > 4 > 1 > 0`)

| Code | Meaning |
|---|---|
| `0` | Pass |
| `1` | Gate failed (threshold exceeded, new/worsened vs baseline, expired sunset, or unclassified cap) |
| `2` | Usage or configuration error (nothing evaluated) |
| `3` | Scan error, partial scan (including network targets under `--offline` or OpenSSL < 3.5), or internal error |
| `4` | Verify failed |

---

## Cloud-Agnostic Design

`qwrap/` Python code contains **zero cloud provider names** (enforced by `tests/test_architecture.py`). Cloud resource definitions, default TLS policies, edge-to-origin rules, and recommended PQ policies live purely as versioned YAML data packs under `qwrap/data/catalogs/providers/` (`aws.yaml`, `azure.yaml`, `gcp.yaml`). Adding another provider (OCI, Cloudflare, Akamai, Alibaba) requires dropping in a single YAML pack with zero code changes.

---

## Enterprise Adoption Guide

| Persona | Primary Workflow | Output |
|---|---|---|
| Platform / SRE / DevOps | `qwrap generate` + `qwrap verify` + CI gate | PR diffs, hardened HA manifests, lab checks |
| AppSec | `qwrap run --baseline ... --format sarif` | GitHub / GitLab Code Scanning alerts |
| Cloud CoE | Scan shared Terraform modules / plans | `managed_edge_policy` `.tf.diff` |
| Network / Edge | IPsec & WAN gateway checks | RFC 9370 `swanctl.conf` (`SHA-512` PRF), 1280B MTU checks |
| PKI / IAM | Filter `track == signatures_pki` | Separate ML-DSA-87 / LMS / XMSS inventory |
| CISO / GRC / Procurement | `qwrap diff` + `qwrap run --format markdown` | Cited rule IDs, Mosca ranking, vendor blockers, audit JSONL |

---

## Threat Model & Security Architecture

This threat model covers **both** attack surfaces:
1. **Surface A — The PQC Encapsulation Layer**: gateways, cloud managed edges, and IPsec tunnels generated from `qbom-policy.yaml`.
2. **Surface B — The `qbom` CLI & CI/CD Pipeline**: untrusted repositories, configs, live endpoint probes, rule sets, baselines, and generated diffs.

### Trust Boundaries & Data Flow

```mermaid
flowchart LR
  subgraph TB1["TB1: Untrusted PR / Repo Input"]
    REPO["IaC, NGINX/Envoy/K8s/IPsec, Certs"]
  end
  subgraph TB2["TB2: Isolated CI Runner (non-root, read-only FS)"]
    QBOM["qwrap CLI (--offline in PR CI)"]
    RULES["Versioned Rules & Catalogs (SHA-512)"]
    DIFFS["Generated Configs + Diffs + CHANGE.md"]
  end
  subgraph TB3["TB3: Human Approval Gate"]
    REV["Security + Platform Review"]
  end
  subgraph TB4["TB4: Untrusted WAN / Internet / Partner Link"]
    EXT["External Client / Peer"]
    ADV["Passive HNDL Collector / Active MitM"]
  end
  subgraph TB5["TB5: Boundary Gateway (High-Value Target)"]
    GW["PQC Gateway / Managed Cloud Edge\n(HA, KMS/CSI keys, XFCC/SPIFFE)"]
  end
  subgraph TB6["TB6: Trusted Internal Segment"]
    SVC["Legacy Classical Service\n(until native_pqc sunset)"]
  end

  REPO -- "read-only mount, safe parsers" --> QBOM
  RULES --> QBOM
  QBOM --> DIFFS
  DIFFS -- "never auto-applied" --> REV
  REV -- "approved deploy" --> GW
  EXT -- "TLS 1.3 ML-KEM / IKEv2 RFC 9370" --> GW
  ADV -. "observes / attempts downgrade" .-> EXT
  GW -- "classical TLS + sanitized XFCC/SPIFFE" --> SVC
```

### Assets at Risk & Threat Actors

| Category | Details |
|---|---|
| **Assets at Risk** | Long-lived confidentiality of data in transit (HNDL); gateway TLS/IKE private keys; end-to-end client identity assertions (mTLS/SPIFFE/XFCC); availability of boundary gateways (SPOF); integrity of QBOM baselines, rule sets, and generated crypto configs; repository secrets/private keys accidentally committed alongside certificates. |
| **Threat Actors** | **Nation-state / HNDL collector** (passive capture across WAN/internet/inter-DC links for future CRQC decryption); **Active network MitM** (downgrade attacks, IKE/TLS spoofing, DoS); **Malicious or compromised contributor** (crafting PR inputs to exploit CI parsers, leak secrets into SARIF, or bypass the gate); **Compromised gateway host** (lateral movement to plaintext traffic behind the boundary); **Organizational inertia** (leaving temporary gateways permanent while ignoring PKI/firmware/at-rest tracks). |

### Surface A: Encapsulation Layer & Cloud Boundaries (STRIDE)

| ID | STRIDE | Threat | Built-in Controls in `qbom` | Residual Risk & Operational Requirement |
|---|---|---|---|---|
| **T1** | Information Disclosure | **Harvest-Now, Decrypt-Later (HNDL)** on untrusted links, including the **cloud origin-leg trap** (PQ client-to-edge hiding classical edge-to-origin WAN traffic). | Mosca scoring (`X + Y - Z`) prioritizes long-lived untrusted flows; Terraform provider packs emit `edge -> origin` legs as separate assets; `cnsa2-hybrid` (`SecP384r1MLKEM1024`) default. | Traffic inside the wrapper remains classical until `native_pqc` migration; organizations must classify `boundaries` accurately in `qbom.yaml`. |
| **T2** | Tampering / Info Disclosure | **Protocol or group downgrade** (active MitM strips ML-KEM key shares or forces TLS 1.2 / X25519 fallback). | Generated gateways enforce TLS 1.3 only and PQC groups when `pqc_required: true`; `qbom verify` actively tests classical-only and TLS 1.2 downgrade rejection (exit `4`). | When `pqc_required: false` is set for legacy client compatibility, downgrade fallback remains possible and is flagged as a warning. |
| **T3** | Elevation of Privilege / Info Disclosure / DoS | **Gateway compromise (high-value target & SPOF)** exposes decrypted traffic for all wrapped services and gateway private keys. | Gateways recommended **only** at untrusted boundaries (not trusted segments, `QBOM-TLS-003`); K8s templates enforce `replicas >= 2`, `PodDisruptionBudget`, `podAntiAffinity`, `runAsNonRoot`, `readOnlyRootFilesystem`, `drop: ["ALL"]`, `RuntimeDefault` seccomp, `NetworkPolicy`, admin endpoints disabled, redacted access logs, and isolated KMS/CSI/cert-manager key references (never inlined). | Gateway nodes still terminate plaintext in memory; patch gateway OS/OpenSSL aggressively and isolate gateway network/IAM blast radius. |
| **T4** | Spoofing | **Identity loss or header spoofing (confused deputy)** when a gateway terminates mTLS and re-originates upstream connections. | Each asset tracks `identityContinuity` (`preserved`, `propagated`, `lost`, `unknown`); Envoy templates enforce `forward_client_cert_details: SANITIZE_SET` (stripping untrusted client headers); NGINX sets `X-Forwarded-Client-Cert` / `X-SPIFFE-ID`; `identity: none` is explicitly flagged as **LOST** in `CHANGE.md` and reports. | Backends MUST only accept `XFCC`/`X-SPIFFE-ID` headers from the gateway (enforced via `NetworkPolicy` + gateway-to-backend mTLS), never directly from untrusted clients. |
| **T5** | Denial of Service | **PQC handshake amplification, CPU exhaustion, or MTU blackholing** caused by larger ML-KEM-1024 / ML-DSA-87 payloads (~1.6–4+ KB). | strongSwan templates mandate `fragmentation = yes` (RFC 7383) + RFC 9370; `qbom verify` tests handshakes over a 1280-byte MTU network, records `ClientHello`/`ServerHello` sizes, and enforces `--max-p95-ms` latency budgets. | Edge gateways still need DDoS/rate-limiting controls and capacity sizing for higher KEM CPU overhead. |
| **T6** | Repudiation / Governance | **"Permanent crutch" debt** where wrapped legacy services never migrate to native PQC. | Per-workload `sunsetDate` (defaulting to CNSA 2.0 2030/2033 deadlines from `cnsa_timeline.yaml`) enforced as a hard CI failure in `qbom gate`; single-line `mode: gateway_wrap -> native_pqc` progression; `qbom diff` drift tracking. | Requires leadership governance to prohibit rubber-stamping sunset extensions. |
| **T7** | Information Disclosure / Spoofing | **False sense of security on out-of-scope tracks** (PKI/certificate signatures, firmware signing & hardware roots of trust, data at rest, application crypto). | Every QBOM, Markdown report, and `CHANGE.md` explicitly lists `signatures_pki`, `firmware_hrot`, `data_at_rest`, `code_crypto`, and `inside_wrapper` as `out_of_scope_separate_track` (never covered); `QBOM-SIG-001` routes Shor-broken signatures to `signature_track`. | Separate organizational programs are required for ML-DSA-87 PKI, hardware procurement (Jan 1, 2027 CNSA 2.0 gate), and KMS/at-rest encryption. |
| **T8** | Compliance / Integrity | **Compliance regime mismatch** (e.g., deploying `X25519MLKEM768` for CNSA 2.0 NSS, or generating an unsupported Envoy ML-KEM-1024 config). | `profiles.yaml` flags `cnsa2_compliant` per profile with mandatory compliance notes; the data-driven capability matrix rejects unsupported `(target, profile)` pairs with exit `2` instead of emitting broken configs. | Authorizing official must confirm whether the target CNSA 2.0 regime permits `cnsa2-hybrid` or mandates `cnsa2-pure`. |

### Surface B: `qbom` CLI & CI/CD Pipeline (STRIDE)

| ID | STRIDE | Threat | Built-in Controls in `qbom` | Residual Risk & Operational Requirement |
|---|---|---|---|---|
| **T9** | Tampering / DoS / EoP | **Malicious scanned input** (YAML object deserialization `!!python/object`, symlink traversal to host secrets, file bombs, Jinja template injection). | `YAML(typ="safe", pure=True)` (unit-tested); `followlinks=False`; `max_file_bytes` & `max_files` limits; pure parsers (`crossplane`, `hcl2`, `cryptography.x509`); zero code execution/imports from scanned files; Jinja2 `SandboxedEnvironment` + `StrictUndefined`. | Keep parser dependencies (`cryptography`, `ruamel.yaml`, `crossplane`, `python-hcl2`) patched and run CI containers with `--read-only` root FS and `:ro` repo mounts. |
| **T10** | Information Disclosure | **Private key or secret leakage** from scanned repos into stdout, QBOM JSON, SARIF code scanning, or PR comments. | `extract_cert_pems` skips every non-`CERTIFICATE` PEM block *before* decoding; `redact()` scrubs private-key blocks, Bearer tokens, and secret assignments from all evidence strings. | Audit custom regexes/templates if extended; never mount production private-key directories into `qbom` scan paths. |
| **T11** | Elevation of Privilege / Info Disclosure | **Command injection or SSRF** via untrusted `host:port` targets (e.g., probing `169.254.169.254` cloud metadata or injecting shell args into `openssl`). | `subprocess.run` uses explicit argument lists (never `shell=True`), minimal scrubbed env (`_clean_env()`), strict `host:port` validation, timeouts, and 256 KiB output caps; `--offline` skips all network targets (exit `3`). | Always pass `--offline` in untrusted PR CI pipelines; restrict runtime sweep CronJobs (`docs/ci/runtime-sweep-cronjob.yaml`) with egress `NetworkPolicy` blocking link-local/metadata CIDRs. |
| **T12** | Tampering / Repudiation | **CI gate bypass or rule/baseline tampering** (PR weakens `qwrap.yaml`, alters `.qwrap-baseline.json`, or edits `rules/` to silence findings). | Every QBOM embeds NSA CNSA 2.0 **SHA-512** digests of `ruleset`, `catalogs`, and `contentSha512`; `qwrap diff` raises `ruleset_changed` and `parameters_changed` drift flags; append-only JSONL `AuditLog` records every scan, rule match + losing candidates, and generated file SHA-512; `generate` never auto-applies. | Protect `qwrap.yaml`, `.qwrap-baseline.json`, `qwrap-policy.yaml`, and `rules/` with repository `CODEOWNERS` requiring Security team approval. |
| **T13** | Tampering (Supply Chain) | **Compromised `qbom` container image or Python dependencies**. | Multi-stage `Dockerfile` runs as non-root UID `10001`, compatible with `--read-only` root FS; deterministic golden tests verify exact output hashes. | For production CI, pin the `qbom` Docker image by immutable `@sha256:...` digest, generate a tool SBOM, and verify image signatures (cosign/SLSA in v1 release pipeline). |

### Production Hardening Checklist
- [ ] Enforce `CODEOWNERS` on `qbom.yaml`, `.qbom-baseline.json`, `qbom-policy.yaml`, and `rules/`.
- [ ] Run PR CI jobs with `--offline`, `--read-only`, `--tmpfs /tmp`, and a read-only (`:ro`) workspace mount.
- [ ] Pin the `qbom` container image by `@sha256` digest in CI workflows and CronJobs.
- [ ] Block cloud metadata (`169.254.169.254/32`, `fd00:ec2::254/128`) via egress `NetworkPolicy` on runtime-sweep CronJobs.
- [ ] Enforce gateway-to-backend mTLS / `NetworkPolicy` wherever `XFCC` or `X-SPIFFE-ID` headers are trusted.
- [ ] Confirm with your compliance team whether CNSA 2.0 workloads require `cnsa2-pure` or allow `cnsa2-hybrid`.

---

## Deliverables & Quick Links
- **Schemas**: [schemas/qbom-1.0.schema.json](schemas/qbom-1.0.schema.json), [schemas/cyclonedx-1.7-cbom.schema.json](schemas/cyclonedx-1.7-cbom.schema.json), [schemas/rules-1.0.schema.json](schemas/rules-1.0.schema.json)
- **Rule Set**: [rules/starter-pack.yaml](rules/starter-pack.yaml), [rules/sources.yaml](rules/sources.yaml), [rules/CHANGELOG.md](rules/CHANGELOG.md)
- **Examples**: [docs/qbom.example.yaml](docs/qbom.example.yaml), [docs/qbom-policy.example.yaml](docs/qbom-policy.example.yaml), [docs/examples/example.qbom.json](docs/examples/example.qbom.json), [docs/examples/example-report.md](docs/examples/example-report.md), [docs/examples/generated/](docs/examples/generated/)
- **Test Lab**: [lab/docker-compose.yml](lab/docker-compose.yml), [lab/run-lab.sh](lab/run-lab.sh)
- **CI Snippets**: [docs/ci/github-actions.yml](docs/ci/github-actions.yml), [docs/ci/gitlab-ci.yml](docs/ci/gitlab-ci.yml), [docs/ci/Jenkinsfile](docs/ci/Jenkinsfile), [docs/ci/runtime-sweep-cronjob.yaml](docs/ci/runtime-sweep-cronjob.yaml)
- **POC Walkthrough**: [docs/poc-demo.md](docs/poc-demo.md)

## Development & Tests

```bash
python -m venv .venv
.venv/Scripts/pip install -e ".[dev]"   # Windows (.venv/bin/pip on Linux/macOS)
ruff check .
mypy
pytest
```
