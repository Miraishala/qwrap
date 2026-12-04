"""Milestone 6 tests: PQC config generation, capability matrix, Terraform diffs, determinism."""

import json
from pathlib import Path

from click.testing import CliRunner

from qwrap.cli.app import cli
from qwrap.core.exitcodes import ExitCode

REPO_ROOT = Path(__file__).resolve().parents[1]
ENTERPRISE = Path(__file__).resolve().parent / "fixtures" / "enterprise"


def test_generate_example_policy_is_deterministic_and_hardened(tmp_path: Path) -> None:
    runner = CliRunner()
    policy = REPO_ROOT / "docs" / "qbom-policy.example.yaml"
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"

    r1 = runner.invoke(cli, ["generate", "--policy", str(policy), "--output", str(out1), "--quiet"])
    r2 = runner.invoke(cli, ["generate", "--policy", str(policy), "--output", str(out2), "--quiet"])
    assert r1.exit_code == ExitCode.PASS, r1.stderr
    assert r2.exit_code == ExitCode.PASS, r2.stderr

    m1 = json.loads(r1.stdout)
    m2 = json.loads(r2.stdout)
    assert m1["applied"] is False
    assert m1["artifacts"] == m2["artifacts"]  # identical SHA-512 across runs
    assert all(len(a["sha512"]) == 128 for a in m1["artifacts"])

    # NGINX uses full CNSA 2.0 hybrid suite: ML-KEM-1024 + ML-DSA-87 + AES-256-GCM-SHA384
    nginx_cfg = (out1 / "payments-edge.nginx.conf").read_text(encoding="utf-8")
    assert "SecP384r1MLKEM1024" in nginx_cfg
    assert "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;" in nginx_cfg
    assert "ssl_conf_command SignatureAlgorithms mldsa87:ecdsa_secp384r1_sha384;" in nginx_cfg
    assert "CHACHA20" not in nginx_cfg
    assert "X-Forwarded-Client-Cert" in nginx_cfg
    assert "NOT COVERED BY THIS WRAPPER" in nginx_cfg

    # Envoy uses commercial-hybrid X25519MLKEM768 + SANITIZE_SET
    envoy_cfg = (out1 / "public-envoy.envoy.yaml").read_text(encoding="utf-8")
    assert "X25519MLKEM768" in envoy_cfg
    assert "forward_client_cert_details: SANITIZE_SET" in envoy_cfg

    # strongSwan uses RFC 9370 ke1_mlkem1024 + SHA-512 PRF/integrity + fragmentation = yes
    ipsec_cfg = (out1 / "inter-dc-vpn.swanctl.conf").read_text(encoding="utf-8")
    assert "aes256gcm16-prfsha512-ecp384-ke1_mlkem1024" in ipsec_cfg
    assert "esp_proposals = aes256gcm16-sha512" in ipsec_cfg
    assert "fragmentation = yes" in ipsec_cfg

    # K8s manifest has HA replicas >= 2, PDB, NetworkPolicy, readOnlyRootFilesystem, runAsNonRoot
    k8s_cfg = (out1 / "payments-k8s-gw.k8s.yaml").read_text(encoding="utf-8")
    assert "replicas: 2" in k8s_cfg
    assert "PodDisruptionBudget" in k8s_cfg
    assert "NetworkPolicy" in k8s_cfg
    assert "readOnlyRootFilesystem: true" in k8s_cfg
    assert "runAsNonRoot: true" in k8s_cfg

    # CHANGE.md lists approvals and NOT-covered separate tracks
    change_md = (out1 / "CHANGE.md").read_text(encoding="utf-8")
    assert "Required Human Approvals" in change_md
    assert "Explicitly NOT Covered" in change_md


def test_capability_matrix_rejects_unsupported_envoy_cnsa2_pure(tmp_path: Path) -> None:
    pol = tmp_path / "bad-policy.yaml"
    pol.write_text(
        "version: '1.0.0'\n"
        "workloads:\n"
        "  - name: bad-envoy\n"
        "    target: envoy\n"
        "    profile: cnsa2-pure\n"
        "    sunset: 2030-01-01\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(
        cli, ["generate", "--policy", str(pol), "--output", str(tmp_path / "out"), "--quiet"]
    )
    assert res.exit_code == ExitCode.USAGE
    assert "does not support profile" in res.stderr


def test_terraform_managed_edge_diff_does_not_mutate_source(tmp_path: Path) -> None:
    src_tf = tmp_path / "edge.tf"
    original = (ENTERPRISE / "terraform" / "edge.tf").read_text(encoding="utf-8")
    src_tf.write_text(original, encoding="utf-8")

    pol = tmp_path / "tf-policy.yaml"
    pol.write_text(
        "version: '1.0.0'\n"
        "workloads:\n"
        "  - name: aws-alb-pq\n"
        "    target: terraform\n"
        "    profile: cnsa2-hybrid\n"
        "    sunset: 2030-12-31\n"
        "    provider: aws\n"
        "    resource_type: aws_lb_listener\n"
        "    resource_name: payments_https\n"
        "    source_file: edge.tf\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    runner = CliRunner()
    res = runner.invoke(cli, ["generate", "--policy", str(pol), "--output", str(out), "--quiet"])
    assert res.exit_code == ExitCode.PASS, res.stderr

    # Source file is NEVER mutated
    assert src_tf.read_text(encoding="utf-8") == original

    diff_text = (out / "aws-alb-pq.tf.diff").read_text(encoding="utf-8")
    assert '+  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"' in diff_text


def test_mode_progression_gateway_wrap_to_native_pqc(tmp_path: Path) -> None:
    pol = tmp_path / "native.yaml"
    pol.write_text(
        "version: '1.0.0'\n"
        "workloads:\n"
        "  - name: pay\n"
        "    target: nginx\n"
        "    mode: native_pqc\n"
        "    profile: cnsa2-pure\n"
        "    sunset: 2030-12-31\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    runner = CliRunner()
    res = runner.invoke(cli, ["generate", "--policy", str(pol), "--output", str(out), "--quiet"])
    assert res.exit_code == ExitCode.PASS, res.stderr
    cfg = (out / "pay.nginx.conf").read_text(encoding="utf-8")
    assert "proxy_ssl_conf_command Groups MLKEM1024;" in cfg
    assert "ssl_conf_command SignatureAlgorithms mldsa87;" in cfg
    assert "proxy_ssl_conf_command SignatureAlgorithms mldsa87;" in cfg
