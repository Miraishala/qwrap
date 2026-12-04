# QWrap (`qwrap`) POC Demo Walkthrough (Proving H1–H5)

This walkthrough demonstrates all five POC hypotheses offline on the bundled enterprise fixture (`tests/fixtures/enterprise/`) and Docker Compose lab (`lab/`).

## H1 — Deterministic Discovery, Valid CycloneDX 1.7 CBOM & QBOM 1.0 (SHA-512)
```bash
export SOURCE_DATE_EPOCH=1796400000
qwrap run tests/fixtures/enterprise --config tests/fixtures/enterprise/qbom.yaml --output /tmp/run1.json || true
qwrap run tests/fixtures/enterprise --config tests/fixtures/enterprise/qbom.yaml --output /tmp/run2.json || true
sha512sum /tmp/run1.json /tmp/run2.json   # Byte-identical NSA CNSA 2.0 SHA-512 hashes
```

## H2 — Cited Recommendations & Explicit Unclassified Metric (No Guessing)
```bash
qwrap rules validate
qwrap rules list --format table
qwrap run tests/fixtures/enterprise --config tests/fixtures/enterprise/qbom.yaml --format markdown || true
```
Every finding cites a rule ID (`QBOM-EDGE-001`, `QBOM-TLS-001`, `QBOM-IPSEC-001`, `QBOM-SIG-001`, `QBOM-HASH-001`) and authoritative source (NSA PP-26-4956, CNSA 2.0, NIST FIPS 180-4/197/203/204, NIST SP 800-208, IETF RFC 9370). Assets whose exposure cannot be proven remain `unclassified` and are never guessed.

## H3 — Full NSA CNSA 2.0 Encapsulation Gateway Without Touching Legacy Services
```bash
qwrap generate --policy lab/qbom-policy.yaml --output lab/generated
docker compose -f lab/docker-compose.yml up --build --abort-on-container-exit --exit-code-from client
```
`legacy-svc` continues running classical RSA-2048 TLS unchanged while `pqc-gw` terminates `SecP384r1MLKEM1024` + `ML-DSA-87` + `TLS_AES_256_GCM_SHA384` over a 1280-byte MTU `wan` network, rejects classical/TLS 1.2 downgrades, and propagates identity via XFCC.

## H4 — Cloud Managed Edge: One-Line IaC Policy Diff (Cloud-Agnostic)
The enterprise fixture contains AWS, Azure, and GCP Terraform resources discovered purely via data packs under `qwrap/data/catalogs/providers/`. Running `qwrap generate` against a Terraform workload produces a PR-ready `.tf.diff` without mutating the source `.tf` file, while keeping `edge -> origin` legs visible as separate assets.

## H5 — Drop-in CI Gate with Baseline Adoption & SARIF/JUnit
```bash
# Existing debt does not block CI once baselined (exits 0):
qwrap run tests/fixtures/enterprise --config tests/fixtures/enterprise/qbom.yaml --baseline /tmp/run1.json

# Export SARIF 2.1.0 for GitHub/GitLab Code Scanning:
qwrap run tests/fixtures/enterprise --config tests/fixtures/enterprise/qbom.yaml --format sarif --output qwrap.sarif || true
```
See `docs/ci/` for copy-ready GitHub Actions, GitLab CI, Jenkins, and Kubernetes CronJob manifests.
