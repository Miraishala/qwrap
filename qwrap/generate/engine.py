"""Template-based generator (Jinja2 SandboxedEnvironment) + unified PR-ready diffs."""

import difflib
import hashlib
import re
from importlib.resources import files
from pathlib import Path
from typing import Any

from jinja2 import FileSystemLoader, StrictUndefined
from jinja2.sandbox import SandboxedEnvironment
from pydantic import ValidationError
from ruamel.yaml.error import YAMLError

from qwrap import __version__
from qwrap.core.audit import AuditLog
from qwrap.core.catalogs import Catalogs
from qwrap.core.errors import ConfigError, UnsafeInput
from qwrap.core.resources import resource_dir
from qwrap.core.safeio import load_yaml, read_text
from qwrap.generate.models import (
    CapabilityEntry,
    GeneratedArtifact,
    GenerationPolicy,
    ProfileSpec,
    TargetKind,
)

_TEMPLATE_BY_TARGET: dict[TargetKind, tuple[str, str]] = {
    TargetKind.NGINX: ("nginx-gateway.conf.j2", ".nginx.conf"),
    TargetKind.ENVOY: ("envoy-gateway.yaml.j2", ".envoy.yaml"),
    TargetKind.STRONGSWAN: ("strongswan-swanctl.conf.j2", ".swanctl.conf"),
    TargetKind.KUBERNETES: ("k8s-gateway.yaml.j2", ".k8s.yaml"),
}


def load_profiles() -> tuple[dict[str, ProfileSpec], dict[str, dict[str, CapabilityEntry]]]:
    raw = load_yaml(
        files("qwrap.data").joinpath("catalogs", "profiles.yaml").read_text(encoding="utf-8")
    )
    profiles = {k: ProfileSpec.model_validate(v) for k, v in raw["profiles"].items()}
    caps = {
        target: {prof: CapabilityEntry.model_validate(entry) for prof, entry in entries.items()}
        for target, entries in raw["capabilities"].items()
    }
    return profiles, caps


def load_policy(path: Path, max_bytes: int) -> GenerationPolicy:
    try:
        text = read_text(path, max_bytes)
        data = load_yaml(text)
    except (OSError, UnsafeInput, YAMLError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: policy file must be a YAML mapping")
    try:
        return GenerationPolicy.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def _patch_terraform_resource(
    source_text: str, resource_type: str, resource_name: str, attr: str, new_value: str
) -> str:
    """Cloud-agnostic HCL attribute updater for managed-edge TLS policy diffs."""
    header_re = re.compile(
        rf'resource\s+"{re.escape(resource_type)}"\s+"{re.escape(resource_name)}"\s*\{{'
    )
    match = header_re.search(source_text)
    if not match:
        raise ConfigError(
            f'resource "{resource_type}" "{resource_name}" not found in source Terraform file'
        )
    # Find matching closing brace for the resource block
    depth = 0
    end_idx = len(source_text)
    for idx in range(match.end() - 1, len(source_text)):
        ch = source_text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end_idx = idx
                break

    block = source_text[match.start() : end_idx + 1]
    leaf_attr = attr.rsplit(".", 1)[-1]
    attr_re = re.compile(rf'(^\s*{re.escape(leaf_attr)}\s*=\s*)"[^"]*"', re.MULTILINE)
    if attr_re.search(block):
        patched_block = attr_re.sub(rf'\1"{new_value}"', block, count=1)
    else:
        insert = f'  {leaf_attr} = "{new_value}"\n}}'
        patched_block = block[:-1].rstrip() + "\n" + insert
    return source_text[: match.start()] + patched_block + source_text[end_idx + 1 :]


def _write_artifact(
    out_dir: Path, rel_name: str, content: str, kind: str, workload: str, audit: AuditLog
) -> GeneratedArtifact:
    normalized = content.replace("\r\n", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    dest = out_dir / rel_name
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = normalized.encode("utf-8")
    dest.write_bytes(raw_bytes)
    digest = hashlib.sha512(raw_bytes).hexdigest()
    audit.record("generated_file", path=rel_name, kind=kind, workload=workload, sha512=digest)
    return GeneratedArtifact(path=rel_name, kind=kind, workload=workload, sha512=digest)


def _unified_diff(old: str, new: str, filename: str) -> str:
    lines = difflib.unified_diff(
        old.splitlines(keepends=True),
        new.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    )
    return "".join(lines)


def generate_configs(
    policy: GenerationPolicy,
    policy_path: Path,
    out_dir: Path,
    catalogs: Catalogs,
    audit: AuditLog,
    max_bytes: int,
    templates_dir: Path | None = None,
) -> list[GeneratedArtifact]:
    profiles, caps = load_profiles()
    tpl_root = resource_dir("templates", templates_dir)
    env = SandboxedEnvironment(
        loader=FileSystemLoader(str(tpl_root)),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )

    artifacts: list[GeneratedArtifact] = []
    change_items: list[dict[str, Any]] = []

    for w in policy.workloads:
        if w.profile not in profiles:
            raise ConfigError(f"workload '{w.name}': unknown crypto profile '{w.profile}'")
        prof = profiles[w.profile]
        change_items.append({"workload": w, "profile": prof})

        if w.target is TargetKind.TERRAFORM:
            if not (w.provider and w.resource_type and w.resource_name and w.source_file):
                raise ConfigError(
                    f"workload '{w.name}': terraform target requires provider, "
                    "resource_type, resource_name and source_file"
                )
            pack = catalogs.providers.get(w.provider)
            if pack is None:
                raise ConfigError(f"workload '{w.name}': unknown provider pack '{w.provider}'")
            target_policy = pack.recommended_policies.get(w.profile)
            if not target_policy:
                raise ConfigError(
                    f"workload '{w.name}': provider '{w.provider}' does not support profile "
                    f"'{w.profile}' on managed edges; use a self_hosted_gateway target instead"
                )
            res_match = catalogs.resource_spec(w.resource_type)
            if res_match is None:
                raise ConfigError(
                    f"workload '{w.name}': resource type '{w.resource_type}' not in catalog"
                )
            _, res_spec = res_match
            src_path = (
                w.source_file
                if w.source_file.is_absolute()
                else (policy_path.parent / w.source_file)
            )
            old_text = read_text(src_path, max_bytes)
            new_text = _patch_terraform_resource(
                old_text, w.resource_type, w.resource_name, res_spec.tls_policy_attr, target_policy
            )
            diff_text = _unified_diff(old_text, new_text, src_path.name)
            artifacts.append(
                _write_artifact(
                    out_dir, f"{w.name}.tf.diff", diff_text, "terraform_diff", w.name, audit
                )
            )
            continue

        # Validate capability matrix from data (never emit broken configs!)
        cap_entry = caps.get(w.target.value, {}).get(w.profile)
        if cap_entry is not None and not cap_entry.supported:
            raise ConfigError(
                f"workload '{w.name}': target '{w.target.value}' does not support profile "
                f"'{w.profile}': {cap_entry.note}"
            )

        tpl_name, ext = _TEMPLATE_BY_TARGET[w.target]
        rendered = env.get_template(tpl_name).render(
            tool_version=__version__,
            w=w,
            profile=prof,
        )
        artifacts.append(
            _write_artifact(out_dir, f"{w.name}{ext}", rendered, w.target.value, w.name, audit)
        )
        if w.source_file is not None:
            src_path = (
                w.source_file
                if w.source_file.is_absolute()
                else (policy_path.parent / w.source_file)
            )
            old_text = read_text(src_path, max_bytes)
            diff_text = _unified_diff(old_text, rendered, src_path.name)
            artifacts.append(
                _write_artifact(
                    out_dir, f"{w.name}{ext}.diff", diff_text, "config_diff", w.name, audit
                )
            )

    # Always emit CHANGE.md with human approvals, compliance notes, and NOT-covered list
    change_md = env.get_template("CHANGE.md.j2").render(
        tool_version=__version__,
        policy_path=policy_path.name,
        items=change_items,
        artifacts=artifacts,
    )
    artifacts.append(
        _write_artifact(out_dir, "CHANGE.md", change_md, "change_proposal", "_all", audit)
    )
    return artifacts
