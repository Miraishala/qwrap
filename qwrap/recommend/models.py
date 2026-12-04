"""Rule set data models and schema-backed validation."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from qwrap.enrich.models import Action


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceRef(_Model):
    id: str
    title: str
    publisher: str
    url: str


class Rule(_Model):
    id: str
    title: str
    when: dict[str, Any]
    action: Action
    wrap_via: str | None = None
    priority: int
    rationale: str
    alternatives: dict[str, str] = Field(default_factory=dict)
    sources: tuple[str, ...]
    specificity: int = 0


class RuleSet(_Model):
    version: str
    sha512: str
    sources: dict[str, SourceRef]
    rules: tuple[Rule, ...]
