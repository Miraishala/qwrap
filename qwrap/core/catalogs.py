"""Versioned data catalogs (algorithms, CNSA timelines, cloud provider packs)."""

from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from qwrap.core.errors import ConfigError
from qwrap.core.jsonio import canonical_sha512
from qwrap.core.safeio import load_yaml


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AlgorithmInfo(_Model):
    name: str
    aliases: tuple[str, ...] = ()
    family: str
    function: str
    quantum_status: str
    classical_bits: int | None = None
    nist_category: int | None = None
    cnsa2_approved: bool = False
    hybrid: bool = False
    cyclonedx_primitive: str = "other"


class OriginLegSpec(_Model):
    block: str
    protocol_attr: str
    tls_protocols: tuple[str, ...]
    tls_policy_attr: str
    default_policy: str
    exposure_default: str = "unknown"
    wrap_via: str = "self_hosted_gateway"


class ProviderResourceSpec(_Model):
    type: str
    category: str = "web_cloud"
    protocol_attr: str | None = None
    tls_protocols: tuple[str, ...] = ()
    tls_policy_attr: str
    min_tls_attr: str | None = None
    default_policy: str
    exposure_default: str = "unknown"
    wrap_via: str = "managed_edge_policy"
    origin_leg: OriginLegSpec | None = None


class TlsPolicySpec(_Model):
    min_protocol: str
    max_protocol: str
    key_exchange: tuple[str, ...]
    pqc_supported: bool
    cnsa2_compliant: bool


class ProviderPack(_Model):
    provider: str
    version: str
    sha512: str
    resources: tuple[ProviderResourceSpec, ...]
    tls_policies: dict[str, TlsPolicySpec]
    recommended_policies: dict[str, str | None] = Field(default_factory=dict)


class CatalogMeta(_Model):
    name: str
    version: str
    sha512: str


class Catalogs:
    """Immutable view over all loaded versioned data catalogs."""

    def __init__(
        self,
        algorithms: dict[str, AlgorithmInfo],
        cnsa_deadlines: dict[str, str],
        providers: dict[str, ProviderPack],
        meta: tuple[CatalogMeta, ...],
    ) -> None:
        self.algorithms = algorithms
        self._alias_map: dict[str, AlgorithmInfo] = {}
        for info in algorithms.values():
            self._alias_map[info.name.lower()] = info
            for alias in info.aliases:
                self._alias_map[alias.lower()] = info
        self.cnsa_deadlines = cnsa_deadlines
        self.providers = providers
        self._resource_index: dict[str, tuple[ProviderPack, ProviderResourceSpec]] = {
            res.type: (pack, res) for pack in providers.values() for res in pack.resources
        }
        self.meta = meta

    def resolve_algorithm(self, name: str) -> AlgorithmInfo | None:
        return self._alias_map.get(name.strip().lower())

    def resource_spec(self, resource_type: str) -> tuple[ProviderPack, ProviderResourceSpec] | None:
        return self._resource_index.get(resource_type)

    def cnsa_deadline(self, category: str) -> str:
        return self.cnsa_deadlines.get(category, self.cnsa_deadlines["default"])


def _load_yaml_node(node: Traversable | Path) -> dict[str, Any]:
    data = load_yaml(node.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ConfigError(f"catalog {node}: top level must be a mapping")
    return data


def load_catalogs(extra_dir: Path | None = None) -> Catalogs:
    root = files("qwrap.data").joinpath("catalogs")
    meta: list[CatalogMeta] = []

    algo_raw = _load_yaml_node(root.joinpath("algorithms.yaml"))
    algos: dict[str, AlgorithmInfo] = {
        name: AlgorithmInfo(name=name, **fields)
        for name, fields in sorted(algo_raw["algorithms"].items())
    }
    meta.append(
        CatalogMeta(
            name="algorithms",
            version=str(algo_raw["version"]),
            sha512=canonical_sha512(algo_raw),
        )
    )

    timeline_raw = _load_yaml_node(root.joinpath("cnsa_timeline.yaml"))
    deadlines = {k: str(v) for k, v in timeline_raw["deadlines"].items()}
    meta.append(
        CatalogMeta(
            name="cnsa_timeline",
            version=str(timeline_raw["version"]),
            sha512=canonical_sha512(timeline_raw),
        )
    )

    providers: dict[str, ProviderPack] = {}
    provider_sources: list[Traversable | Path] = sorted(
        (p for p in root.joinpath("providers").iterdir() if p.name.endswith(".yaml")),
        key=lambda p: p.name,
    )
    if extra_dir is not None and extra_dir.is_dir():
        provider_sources.extend(sorted(extra_dir.glob("*.yaml")))

    for src in provider_sources:
        raw = _load_yaml_node(src)
        digest = canonical_sha512(raw)
        pack = ProviderPack(
            provider=raw["provider"],
            version=str(raw["version"]),
            sha512=digest,
            resources=tuple(ProviderResourceSpec.model_validate(r) for r in raw["resources"]),
            tls_policies={
                k: TlsPolicySpec.model_validate(v) for k, v in raw["tls_policies"].items()
            },
            recommended_policies=raw.get("recommended_policies", {}),
        )
        providers[pack.provider] = pack
        meta.append(
            CatalogMeta(name=f"provider:{pack.provider}", version=pack.version, sha512=digest)
        )

    meta.sort(key=lambda m: m.name)
    return Catalogs(algos, deadlines, providers, tuple(meta))
