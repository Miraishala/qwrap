"""Load and validate versioned YAML rule sets against schemas/rules-1.0.schema.json."""

import json
from pathlib import Path
from typing import Any

import jsonschema
from ruamel.yaml.error import YAMLError

from qwrap.core.errors import ConfigError, UnsafeInput
from qwrap.core.jsonio import canonical_sha512
from qwrap.core.resources import resource_dir
from qwrap.core.safeio import load_yaml, read_text
from qwrap.recommend.models import Rule, RuleSet, SourceRef


def _count_conditions(clause: dict[str, Any]) -> int:
    if "field" in clause:
        return 1
    total = 0
    for key in ("all", "any"):
        for item in clause.get(key) or []:
            if isinstance(item, dict):
                total += _count_conditions(item)
    if isinstance(clause.get("not"), dict):
        total += _count_conditions(clause["not"])
    return total


def _read_yaml_file(path: Path, max_bytes: int) -> dict[str, Any]:
    try:
        text = read_text(path, max_bytes)
        data = load_yaml(text)
    except (OSError, UnsafeInput, YAMLError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def load_ruleset(rules_dir: Path | None = None, max_bytes: int = 5_242_880) -> RuleSet:
    base = resource_dir("rules", rules_dir)
    if not base.is_dir():
        raise ConfigError(f"rules directory not found: {base}")

    schema_path = resource_dir("schemas") / "rules-1.0.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    sources_path = base / "sources.yaml"
    if not sources_path.is_file():
        raise ConfigError(f"missing sources.yaml in {base}")
    sources_raw = _read_yaml_file(sources_path, max_bytes)
    sources = {
        sid: SourceRef(id=sid, **fields)
        for sid, fields in sorted((sources_raw.get("sources") or {}).items())
    }

    rule_files = sorted(p for p in base.glob("*.yaml") if p.name != "sources.yaml")
    if not rule_files:
        raise ConfigError(f"no rule files found in {base}")

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    versions: list[str] = []
    canonical_payload: list[dict[str, Any]] = [sources_raw]

    for rfile in rule_files:
        raw = _read_yaml_file(rfile, max_bytes)
        try:
            jsonschema.validate(instance=raw, schema=schema)
        except jsonschema.ValidationError as exc:
            raise ConfigError(f"{rfile.name}: schema error: {exc.message}") from exc
        versions.append(str(raw["ruleset"]["version"]))
        canonical_payload.append(raw)

        for item in raw["rules"]:
            rid = item["id"]
            if rid in seen_ids:
                raise ConfigError(f"{rfile.name}: duplicate rule id {rid}")
            seen_ids.add(rid)
            for src_id in item["sources"]:
                if src_id not in sources:
                    raise ConfigError(
                        f"{rfile.name}: rule {rid} references unknown source {src_id}"
                    )
            rules.append(
                Rule(
                    id=rid,
                    title=item["title"],
                    when=item["when"],
                    action=item["action"],
                    wrap_via=item.get("wrap_via"),
                    priority=item["priority"],
                    rationale=item["rationale"],
                    alternatives=item.get("alternatives") or {},
                    sources=tuple(item["sources"]),
                    specificity=_count_conditions(item["when"]),
                )
            )

    rules.sort(key=lambda r: (-r.priority, -r.specificity, r.id))
    return RuleSet(
        version="+".join(sorted(set(versions))),
        sha512=canonical_sha512(canonical_payload),
        sources=sources,
        rules=tuple(rules),
    )
