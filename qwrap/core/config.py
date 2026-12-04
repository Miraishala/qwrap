"""qbom.yaml schema and loading. Precedence: packaged defaults < qbom.yaml < CLI flags."""

from collections.abc import Mapping
from datetime import date
from decimal import Decimal
from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from ruamel.yaml.error import YAMLError

from qwrap.core.errors import ConfigError, UnsafeInput
from qwrap.core.safeio import load_yaml, read_text

DEFAULT_CONFIG_FILE = Path("qwrap.yaml")
_LEGACY_CONFIG_FILE = Path("qbom.yaml")
_PACKAGED_DEFAULTS = files("qwrap.data").joinpath("defaults.yaml")


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    ANY = "any"


class Blocker(StrEnum):
    HARDWARE = "hardware"
    VENDOR = "vendor"
    PROTOCOL = "protocol"
    NON_UPDATABLE = "non_updatable"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class GateConfig(_Model):
    fail_on: FailOn
    max_unclassified: int | None = Field(default=None, ge=0)
    enforce_sunset: bool = True


class BoundaryConfig(_Model):
    untrusted_hosts: tuple[str, ...] = ()
    untrusted_paths: tuple[str, ...] = ()
    trusted_hosts: tuple[str, ...] = ()
    trusted_paths: tuple[str, ...] = ()


class PriorityBand(_Model):
    priority: str
    min_margin_years: Decimal | None = None
    exposures: tuple[str, ...] = ()
    quantum_statuses: tuple[str, ...] = ()


class ScoringConfig(_Model):
    bands: tuple[PriorityBand, ...] = ()


class RiskConfig(_Model):
    """Mosca inputs. Organisation-specific, so never defaulted by the tool."""

    crqc_estimate_date: date | None = None
    shelf_life_years: Decimal | None = Field(default=None, ge=0)
    migration_years: Decimal | None = Field(default=None, ge=0)
    blocker_migration_years: dict[Blocker, Decimal] = Field(default_factory=dict)


class OwnerRule(_Model):
    match: tuple[str, ...] = Field(min_length=1)
    """Glob patterns over scan-root-relative paths or ``host:port`` targets."""
    team: str = Field(min_length=1)
    shelf_life_years: Decimal | None = Field(default=None, ge=0)


class Limits(_Model):
    max_file_bytes: int = Field(gt=0)
    max_files: int = Field(gt=0)
    timeout_seconds: Decimal = Field(gt=0)


class AuditConfig(_Model):
    path: Path | None = None


class Config(_Model):
    targets: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    boundaries: BoundaryConfig = BoundaryConfig()
    gate: GateConfig
    risk: RiskConfig = RiskConfig()
    scoring: ScoringConfig = ScoringConfig()
    owners: tuple[OwnerRule, ...] = ()
    limits: Limits
    audit: AuditConfig = AuditConfig()


def _merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _mapping(text: str, source: str) -> dict[str, Any]:
    try:
        data = load_yaml(text)
    except YAMLError as exc:
        raise ConfigError(f"{source}: invalid YAML: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: top level must be a mapping")
    return data


def load_config(path: Path | None, overrides: Mapping[str, Any]) -> Config:
    data = _mapping(_PACKAGED_DEFAULTS.read_text(encoding="utf-8"), "packaged defaults")
    source = path or (
        DEFAULT_CONFIG_FILE if DEFAULT_CONFIG_FILE.is_file() else _LEGACY_CONFIG_FILE
    )
    if source.is_file():
        try:
            text = read_text(source, data["limits"]["max_file_bytes"])
        except (OSError, UnsafeInput) as exc:
            raise ConfigError(str(exc)) from exc
        data = _merge(data, _mapping(text, str(source)))
    elif path is not None:
        raise ConfigError(f"config file not found: {path}")
    try:
        return Config.model_validate(_merge(data, overrides))
    except ValidationError as exc:
        raise ConfigError(f"{source}: {exc}") from exc
