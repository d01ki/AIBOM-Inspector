"""``aibom-data.yaml``: what data is sensitive, where it may go, and what controls that.

Code does not say that a bucket holds customer data or that a provider was approved, so
the project states it here.  A statement counts only with its evidence: the manifest
names a file of the repository, or the report says that nothing confirms it.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from aibom.agent_security.manifest import _reject_secret_keys
from aibom.agent_security.safeio import (
    MAX_MANIFEST_BYTES,
    InputError,
    load_structured,
    read_bounded,
    safe_path,
)
from aibom.redaction import redact_secrets

DEFAULT_DATA_MANIFEST = "aibom-data.yaml"
MAX_ENTRIES = 200

Classification = Literal["public", "internal", "confidential", "restricted"]
#: Judged from the code and from ``approved_for``, so a ``controls`` entry cannot set them.
HUMAN_APPROVAL, DESTINATION_APPROVAL = "human_approval", "destination_approval"

_TOOL = re.compile(r"[^:]+:[A-Za-z_$][\w$]*")
_KIND = re.compile(r"[a-z][a-z0-9_]{0,59}")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DataSet(_Strict):
    """Data with a classification, and where an agent gets it."""

    id: str = Field(min_length=1, max_length=100)
    classification: Classification
    resources: list[str] = Field(
        default_factory=list, max_length=50, description="Cloud resources, * as a wildcard."
    )
    tools: list[str] = Field(
        default_factory=list, max_length=50, description="<file>:<function> that returns it."
    )
    mcp_servers: list[str] = Field(
        default_factory=list, max_length=50, description="MCP servers, by the name in the code."
    )
    prompts: list[str] = Field(
        default_factory=list, max_length=50, description="Files whose prompts contain it."
    )

    @field_validator("tools")
    @classmethod
    def _tools(cls, value: list[str]) -> list[str]:
        for tool in value:
            if not _TOOL.fullmatch(tool):
                raise ValueError("a tool must look like 'path/to/file.py:function'")
        return value

    @model_validator(mode="after")
    def _somewhere(self) -> DataSet:
        if not (self.resources or self.tools or self.mcp_servers or self.prompts):
            raise ValueError("needs resources, tools, mcp_servers or prompts")
        return self


class DestinationDefinition(_Strict):
    """A place that data can be sent to; one of the first five says which."""

    id: str = Field(min_length=1, max_length=100)
    provider: str | None = Field(default=None, max_length=100)
    host: str | None = Field(default=None, pattern=r"^(\*\.)?[A-Za-z0-9.-]+(:\d+)?$")
    mcp_server: str | None = Field(default=None, max_length=200)
    operation: str | None = Field(default=None, max_length=200)
    resource: str | None = Field(default=None, max_length=300)
    external: bool | None = Field(default=None, description="Outside of the organization.")
    approved_for: list[Classification] | None = Field(
        default=None, description="Empty: for nothing. Absent: nothing is stated."
    )
    approval_evidence: str | None = Field(default=None, max_length=300)
    approval_reference: str | None = Field(default=None, max_length=200)
    approval_expires: date | None = None

    @model_validator(mode="after")
    def _one_place(self) -> DestinationDefinition:
        places = (self.provider, self.host, self.mcp_server, self.operation, self.resource)
        if sum(place is not None for place in places) != 1:
            raise ValueError("needs one of provider, host, mcp_server, operation or resource")
        return self


class ControlRequirement(_Strict):
    classification: Classification
    controls: list[str] = Field(min_length=1, max_length=20)

    @field_validator("controls")
    @classmethod
    def _kinds(cls, value: list[str]) -> list[str]:
        if not all(_KIND.fullmatch(kind) for kind in value):
            raise ValueError("a control is a lower-case name such as 'redaction'")
        return value


class ControlStatement(_Strict):
    """That a control is in place, or that it is not."""

    kind: str = Field(pattern=f"^{_KIND.pattern}$")
    destination: str
    data: str | None = Field(default=None, description="Absent: for all data.")
    state: Literal["in_place", "absent"]
    evidence: str | None = Field(default=None, max_length=300)
    reference: str | None = Field(default=None, max_length=200)

    @field_validator("kind")
    @classmethod
    def _not_judged_elsewhere(cls, value: str) -> str:
        if value == HUMAN_APPROVAL:
            raise ValueError("human_approval is read from the code")
        if value == DESTINATION_APPROVAL:
            raise ValueError("destination_approval is stated by approved_for")
        return value


class Observation(_Strict):
    """A transmission that was seen while running, with the record that shows it."""

    data: str
    destination: str
    evidence: str = Field(min_length=1, max_length=300)
    last_seen: date | None = None


class DataManifest(_Strict):
    schema_version: Literal[1]
    data: list[DataSet] = Field(default_factory=list, max_length=MAX_ENTRIES)
    destinations: list[DestinationDefinition] = Field(
        default_factory=list, max_length=MAX_ENTRIES
    )
    required_controls: list[ControlRequirement] = Field(default_factory=list, max_length=20)
    controls: list[ControlStatement] = Field(default_factory=list, max_length=MAX_ENTRIES)
    observations: list[Observation] = Field(default_factory=list, max_length=MAX_ENTRIES)

    @model_validator(mode="after")
    def _references(self) -> DataManifest:
        data = [item.id for item in self.data]
        places = [item.id for item in self.destinations]
        for name, ids in (("data", data), ("destination", places)):
            if len(ids) != len(set(ids)):
                raise ValueError(f"two {name} entries have the same id")
        named = [(item.destination, item.data) for item in self.controls]
        named += [(item.destination, item.data) for item in self.observations]
        for place, what in named:
            if place not in places:
                raise ValueError("a control or observation names an unknown destination")
            if what is not None and what not in data:
                raise ValueError("a control or observation names unknown data")
        return self


def load_data_manifest(root: Path, reference: str) -> DataManifest | None:
    """The manifest at ``reference`` inside ``root``, or None if there is none."""
    path = safe_path(root, reference, label="data manifest")
    display = reference.replace("\\", "/")
    if not path.is_file():
        return None
    try:
        text = read_bounded(path, MAX_MANIFEST_BYTES, label="data manifest")
        raw = load_structured(text, label=display)
    except UnicodeDecodeError:
        raise InputError(f"{display}: not UTF-8 text") from None
    except RecursionError:
        raise InputError(f"{display}: nesting too deep") from None
    if not isinstance(raw, dict):
        raise InputError(f"{display}: top level must be a mapping")
    if redact_secrets(text) != text:
        raise InputError(f"{display}: holds something that looks like a credential")
    _reject_secret_keys(raw, display, "")
    try:
        manifest = DataManifest.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_context=False)[0]
        where = ".".join(str(item) for item in first["loc"])
        raise InputError(f"{display}: {where or 'top level'}: {first['msg']}") from None
    for cited in [
        *(item.approval_evidence for item in manifest.destinations),
        *(item.evidence for item in manifest.controls),
        *(item.evidence for item in manifest.observations),
    ]:
        if cited is not None:
            safe_path(root, cited, label=f"{display}: evidence")
    return manifest
