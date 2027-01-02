"""Per-repository scan configuration.

An organization pins one scanning policy across many repositories by
committing it next to the code, instead of copy-pasting CLI flags into every
pipeline. Configuration is read from the scan target, first match wins:

1. ``aibom.toml`` at the target root (the whole file is the config table);
2. ``[tool.aibom]`` in the target's ``pyproject.toml``.

CLI flags always override config values. Unknown keys are rejected so a typo
(``ignore_rule`` vs ``ignore_rules``) fails loudly instead of silently
scanning with the wrong policy.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from aibom.export.cyclonedx import LIFECYCLE_PHASES
from aibom.models.findings import Severity

CONFIG_FILE = "aibom.toml"


class ConfigError(ValueError):
    """Raised when a config file exists but cannot be used."""


class ScanConfig(BaseModel):
    """Validated scan defaults; every field also exists as a CLI flag."""

    model_config = ConfigDict(extra="forbid")

    fail_on: Severity | None = Field(
        default=None, description="Exit non-zero if any finding is at/above this severity."
    )
    min_confidence: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Drop entities whose best evidence is below this."
    )
    disable_detectors: list[str] = Field(
        default_factory=list, description="Stable detector IDs to disable."
    )
    ignore_rules: list[str] = Field(
        default_factory=list,
        description="Finding rule IDs to suppress; 'PREFIX-*' matches a family (e.g. 'OSV-*').",
    )
    lockfiles: bool = Field(
        default=True,
        description="Resolve lockfiles for transitive components and artifact digests.",
    )
    fail_on_incomplete: bool = Field(
        default=False,
        description="Exit non-zero if a production source file could not be analyzed.",
    )
    policy: dict[str, Any] | None = Field(
        default=None,
        description="Rules of the repository's own for `aibom policy-check`; they can only "
        "add to the policy of the organization. See aibom.org_policy.",
    )
    # -- SBOM authorship (CISA 2026 minimum elements about the document) -------
    sbom_author: str | None = Field(
        default=None, description="Entity that authors the SBOM data ('SBOM Author')."
    )
    sbom_author_email: str | None = Field(
        default=None, description="Contact address for the SBOM author."
    )
    sbom_supplier: str | None = Field(
        default=None,
        description="Entity that produces the scanned software ('Component Producer').",
    )
    sbom_lifecycle: str | None = Field(
        default=None,
        description=(
            "Lifecycle phase the SBOM is generated in ('SBOM Generation Context'): "
            "design | pre-build | build | post-build | operations | discovery | decommission."
        ),
    )

    @field_validator("policy")
    @classmethod
    def _valid_policy(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None:
            from aibom.org_policy import parse_policy

            parse_policy(value, "[policy]")
        return value

    @field_validator("sbom_lifecycle")
    @classmethod
    def _known_lifecycle(cls, value: str | None) -> str | None:
        if value is not None and value not in LIFECYCLE_PHASES:
            raise ValueError(f"must be one of: {', '.join(LIFECYCLE_PHASES)}")
        return value


def load_config(target: str | Path) -> ScanConfig:
    """Load the scan config for ``target``, or defaults if none is present."""
    root = Path(target)
    raw = _read_config_table(root)
    if raw is None:
        return ScanConfig()
    try:
        return ScanConfig.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(loc) for loc in first["loc"]) or "config"
        raise ConfigError(f"invalid aibom config: {where}: {first['msg']}") from exc


def _read_config_table(root: Path) -> dict[str, Any] | None:
    dedicated = root / CONFIG_FILE
    if dedicated.is_file():
        table = _parse_toml(dedicated)
        if table is None:
            raise ConfigError(f"cannot parse {dedicated.name}: not valid TOML")
        return table

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        table = _parse_toml(pyproject)
        if table is not None:
            tool = table.get("tool")
            if isinstance(tool, dict):
                section = tool.get("aibom")
                if isinstance(section, dict):
                    return section
    return None


def _parse_toml(path: Path) -> dict[str, Any] | None:
    try:
        return parse_toml(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None


def parse_toml(text: str) -> dict[str, Any] | None:
    """The table of a TOML document, or None if it is not one."""
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10
        try:
            import tomli as tomllib
        except ModuleNotFoundError:
            return None
    try:
        result = tomllib.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None
    return result if isinstance(result, dict) else None


def ignored(rule_id: str, patterns: list[str]) -> bool:
    """True if ``rule_id`` matches an ignore pattern (exact, or 'PREFIX-*')."""
    for pattern in patterns:
        if pattern.endswith("*"):
            if rule_id.startswith(pattern[:-1]):
                return True
        elif rule_id == pattern:
            return True
    return False
