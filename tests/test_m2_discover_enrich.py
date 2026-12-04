"""Milestone 2 tests: scanners, CycloneDX 1.7 CBOM, QBOM 1.0 schema, enrich, determinism."""

import datetime
import json
from pathlib import Path

from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from qwrap.cli.app import cli
from qwrap.core.catalogs import load_catalogs
from qwrap.core.exitcodes import ExitCode
from qwrap.core.redact import extract_cert_pems, redact
from qwrap.discover import certs, terraform, tls_endpoint
from qwrap.enrich.models import validate_qbom
from qwrap.normalize.cbom import validate_cbom

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ENTERPRISE = FIXTURES / "enterprise"


def _make_self_signed_pem_with_key() -> tuple[str, str]:
    """Generate an ephemeral in-memory RSA-2048 cert + key PEM for testing private-key skipping."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ephemeral.test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1001)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return cert_pem, key_pem


def test_cert_scanner_never_reads_or_emits_private_keys(tmp_path: Path) -> None:
    cert_pem, key_pem = _make_self_signed_pem_with_key()
    bundle = tmp_path / "bundle.pem"
    bundle.write_text(key_pem + "\n" + cert_pem, encoding="utf-8")

    # Guardrail: extract_cert_pems drops PRIVATE KEY blocks before decoding
    pems = extract_cert_pems(bundle.read_text(encoding="utf-8"))
    assert len(pems) == 1
    assert b"PRIVATE KEY" not in pems[0]

    facts = certs.scan_file(bundle, "bundle.pem", max_bytes=100_000)
    assert len(facts) == 1
    assert facts[0].track.value == "signatures_pki"
    assert "PRIVATE KEY" not in facts[0].evidence.raw
    assert redact(key_pem).strip() == "[REDACTED_PRIVATE_KEY]"
    assert redact("password=supersecret") == "password=[REDACTED]"


def test_tls_transcript_parser_classical_and_pqc() -> None:
    classical = (FIXTURES / "tls_transcripts" / "classical.txt").read_text(encoding="utf-8")
    c_facts = tls_endpoint.parse_s_client_output(classical, "legacy.example.com:443")
    by_fn = {f.function.value: f for f in c_facts}
    assert by_fn["key_exchange"].algorithm == "X25519"
    assert by_fn["authentication"].track.value == "signatures_pki"
    assert by_fn["symmetric"].algorithm == "AES-256-GCM"

    pqc = (FIXTURES / "tls_transcripts" / "pqc_hybrid.txt").read_text(encoding="utf-8")
    p_facts = tls_endpoint.parse_s_client_output(pqc, "pqc.example.com:443")
    p_by_fn = {f.function.value: f for f in p_facts}
    assert p_by_fn["key_exchange"].algorithm == "SecP384r1MLKEM1024"
    assert p_by_fn["authentication"].algorithm == "MLDSA87"
    assert p_by_fn["hash"].algorithm == "SHA-384"


def test_full_cnsa2_algorithm_catalog_and_hash_rule(tmp_path: Path) -> None:
    catalogs = load_catalogs()
    for name in (
        "ML-KEM-1024",
        "SecP384r1MLKEM1024",
        "ML-DSA-87",
        "LMS",
        "XMSS",
        "AES-256-GCM",
        "SHA-384",
        "SHA-512",
        "SHA3-384",
        "SHA3-512",
    ):
        info = catalogs.resolve_algorithm(name)
        assert info is not None, name
        assert info.cnsa2_approved is True, name
        assert info.quantum_status == "safe", name

    # SHA-256 is NOT CNSA 2.0 approved and must trigger QBOM-HASH-001
    sha256_info = catalogs.resolve_algorithm("sha256")
    assert sha256_info is not None and sha256_info.cnsa2_approved is False

    swan = tmp_path / "swanctl.conf"
    swan.write_text(
        "connections {\n"
        "  legacy-hash {\n"
        "    version = 2\n"
        "    proposals = aes256gcm16-sha256-ecp384-ke1_mlkem1024\n"
        "    fragmentation = yes\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    cfg = tmp_path / "qwrap.yaml"
    cfg.write_text("risk:\n  crqc_estimate_date: 2033-01-01\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["run", str(tmp_path), "--config", str(cfg), "--quiet"],
        env={"SOURCE_DATE_EPOCH": "1796400000"},
    )
    doc = json.loads(res.stdout)
    validate_qbom(doc)
    assert len(doc["metadata"]["contentSha512"]) == 128
    hash_assets = [a for a in doc["assets"] if a["function"] == "hash"]
    assert len(hash_assets) == 1
    assert hash_assets[0]["algorithm"] == "SHA-256"
    assert hash_assets[0]["cnsa2Approved"] is False
    assert hash_assets[0]["recommendation"]["ruleId"] == "QBOM-HASH-001"
    assert hash_assets[0]["recommendation"]["action"] == "library_upgrade"


def test_terraform_plan_json_is_cloud_agnostic(tmp_path: Path) -> None:
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "type": "aws_lb_listener",
                        "address": "aws_lb_listener.api",
                        "values": {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"},
                    }
                ]
            }
        }
    }
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    facts = terraform.scan_file(plan_file, "plan.json", 100_000, load_catalogs())
    assert any(f.policy_name == "ELBSecurityPolicy-2016-08" and f.provider == "aws" for f in facts)


def test_scan_and_enrich_enterprise_fixture_deterministic_and_valid() -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}

    r1 = runner.invoke(
        cli,
        ["scan", str(ENTERPRISE), "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        env=env,
    )
    r2 = runner.invoke(
        cli,
        ["scan", str(ENTERPRISE), "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        env=env,
    )
    assert r1.exit_code == ExitCode.PASS, r1.stderr
    assert r1.stdout == r2.stdout  # byte-identical CBOM
    cbom = json.loads(r1.stdout)
    validate_cbom(cbom)
    assert cbom["specVersion"] == "1.7"

    e1 = runner.invoke(
        cli,
        ["enrich", "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        input=r1.stdout,
        env=env,
    )
    e2 = runner.invoke(
        cli,
        ["enrich", "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        input=e1.stdout,  # idempotence: enrich on already-enriched QBOM
        env=env,
    )
    assert e1.exit_code == ExitCode.PASS, e1.stderr
    assert e1.stdout == e2.stdout  # byte-identical & idempotent!

    qbom = json.loads(e1.stdout)
    validate_qbom(qbom)

    # All 3 cloud providers discovered via data packs + CloudFront origin leg separated
    providers = {a["provider"] for a in qbom["assets"] if a["provider"]}
    assert providers == {"aws", "azure", "gcp"}
    assert any(a["attributes"].get("leg") == "edge_to_origin" for a in qbom["assets"])

    # IPsec RFC 9370 hybrid recognized as quantum-safe while legacy ecp384 is shor_broken
    ipsec_assets = [a for a in qbom["assets"] if a["protocol"] == "ikev2"]
    assert any(
        a["algorithm"] == "SecP384r1MLKEM1024" and a["quantumStatus"] == "safe"
        for a in ipsec_assets
    )
    assert any(
        a["algorithm"] == "P-384" and a["quantumStatus"] == "shor_broken" for a in ipsec_assets
    )

    # Envoy XFCC identity continuity propagated
    envoy_assets = [a for a in qbom["assets"] if a["file"] == "envoy/gateway.yaml"]
    assert envoy_assets and all(a["identityContinuity"] == "propagated" for a in envoy_assets)

    # Out-of-scope tracks ALWAYS explicitly present as separate tracks, never covered
    track_status = {t["id"]: t["status"] for t in qbom["tracks"]}
    for oos in ("signatures_pki", "firmware_hrot", "data_at_rest", "code_crypto", "inside_wrapper"):
        assert track_status[oos] == "out_of_scope_separate_track"

    # CBOM export stays valid CycloneDX 1.7
    cbom_export = runner.invoke(
        cli,
        ["enrich", "--config", str(ENTERPRISE / "qbom.yaml"), "--format", "cbom", "--quiet"],
        input=e1.stdout,
        env=env,
    )
    assert cbom_export.exit_code == ExitCode.PASS
    validate_cbom(json.loads(cbom_export.stdout))


def test_offline_mode_skips_network_target_with_exit_3(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["scan", "api.example.com:443", "--offline", "--quiet"],
        env={"SOURCE_DATE_EPOCH": "1796400000"},
    )
    assert res.exit_code == ExitCode.SCAN
    cbom = json.loads(res.stdout)
    validate_cbom(cbom)
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert props["qbom:partial"] == "true"


def test_unresolved_exposure_is_never_guessed(tmp_path: Path) -> None:
    # A standalone nginx config with no boundary rule in config must remain exposure=unknown
    conf = tmp_path / "nginx.conf"
    conf.write_text(
        "http { server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519; } }\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    scan_res = runner.invoke(cli, ["scan", str(tmp_path), "--quiet"])
    assert scan_res.exit_code == ExitCode.PASS
    enrich_res = runner.invoke(cli, ["enrich", "--quiet"], input=scan_res.stdout)
    assert enrich_res.exit_code == ExitCode.PASS
    qbom = json.loads(enrich_res.stdout)
    assert all(a["exposure"]["value"] == "unknown" for a in qbom["assets"])
    assert all(a["exposure"]["provenance"] == "unresolved" for a in qbom["assets"])
