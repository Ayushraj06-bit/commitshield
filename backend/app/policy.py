"""Policy documents: YAML templates in /policies, validated, hashed over canonical JSON."""

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.normalize.schema import Severity, Tool

POLICIES_DIR = Path(__file__).resolve().parents[2] / "policies"  # /policies in Docker, repo/policies locally
DEFAULT_TEMPLATE = "strict"
MAX_POLICY_BYTES = 64 * 1024

Effect = Literal["BLOCK", "WARN", "PASS"]
RuleName = Literal["secret", "critical", "high", "medium", "low", "info"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Action(_Strict):
    protected: Effect
    other: Effect


class Actions(_Strict):
    secret: Action
    critical: Action
    high: Action
    medium: Action
    low: Action
    info: Action


class PolicyDocument(_Strict):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,49}$")
    description: str = Field(default="", max_length=1000)
    protected_branches: list[Annotated[str, Field(min_length=1, max_length=255)]] = Field(max_length=100)
    required_scanners: list[Tool]
    fail_open: bool = False
    unknown_severity_as: Severity
    exceptions_can_waive: list[RuleName] = []
    actions: Actions
    risk_weights: dict[Severity, Annotated[int, Field(ge=0, le=1000)]] = {}

    @field_validator("unknown_severity_as")
    @classmethod
    def _real_severity(cls, v: Severity) -> Severity:
        if v == Severity.UNKNOWN:
            raise ValueError("unknown_severity_as must be a real severity")
        return v

    def canonical_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))

    def sha256(self) -> str:
        """Hash of the meaning, not the text: comments, key order and YAML style don't change it."""
        return hashlib.sha256(self.canonical_json().encode()).hexdigest()

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.model_dump(mode="json"), sort_keys=False)


class _NoAliasLoader(yaml.SafeLoader):
    """safe_load without anchors/aliases, so a tiny document can't expand into a huge one."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not allowed in policies")
        return super().compose_node(parent, index)


def parse_yaml(text: str | bytes) -> object:
    return yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - SafeLoader subclass


@cache
def templates() -> dict[str, PolicyDocument]:
    docs = [PolicyDocument.model_validate(parse_yaml(p.read_bytes())) for p in sorted(POLICIES_DIR.glob("*.yml"))]
    return {d.name: d for d in docs}
