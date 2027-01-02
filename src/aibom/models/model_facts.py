"""Types for what is known about a model, from where, or why it is not known."""

from __future__ import annotations

import re
from enum import Enum

from pydantic import BaseModel, Field

_RE_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# gpt-4o-2024-08-06, claude-3-5-sonnet-20241022, ...-20240620-v1:0 (Bedrock)
_RE_DATED = re.compile(r"[-@](20\d\d-\d\d-\d\d|20\d{6})(?:-v\d+(?::\d+)?)?")
# gpt-4-0613: month and day, in OpenAI names only
_RE_MONTH_DAY = re.compile(r"(?:^|/)gpt-.*-((?:0[1-9]|1[0-2])[0-3]\d)$")


class VersionKind(str, Enum):
    """How firmly a reference names one version, weakest first."""

    UNRESOLVED = "unresolved"  # a version is given by an expression we cannot read
    UNSPECIFIED = "unspecified"  # the provider decides
    MUTABLE = "mutable"  # branch, tag, short hash, "latest", deployment
    PROVIDER_SNAPSHOT = "provider_snapshot"  # dated name: the provider's promise
    COMMIT = "commit"  # full hash of the content


class FactStatus(str, Enum):
    DECLARED = "declared"  # written in the scanned repository
    REPORTED = "reported"  # claimed by the publisher, e.g. on a model card
    CONFIRMED = "confirmed"  # returned by the hub for a commit, or computed from the file
    UNAVAILABLE = "unavailable"


class UnavailableReason(str, Enum):
    NOT_DECLARED = "not_declared"
    EXPRESSION_UNRESOLVED = "expression_unresolved"
    MODEL_UNRESOLVED = "model_unresolved"
    NOT_EXPOSED = "not_exposed_by_provider"
    DEPLOYMENT_ALIAS = "deployment_alias"
    NOT_APPLICABLE = "not_applicable"
    NOT_REQUESTED = "not_requested"  # the scan ran without --resolve
    UNSUPPORTED_NAME = "unsupported_name"
    INVALID_VERSION = "invalid_version"
    NOT_CACHED = "not_cached"
    NOT_FOUND = "not_found"
    ACCESS_DENIED = "access_denied"
    RATE_LIMITED = "rate_limited"
    NETWORK_ERROR = "network_error"
    INVALID_RESPONSE = "invalid_response"
    NOT_REPORTED = "not_reported"
    MISMATCH = "mismatch"
    MULTIPLE_VERSIONS = "multiple_versions"
    NOT_DOWNLOADED = "not_downloaded"
    FILE_TOO_LARGE = "file_too_large"
    UNREADABLE = "unreadable"
    LOCAL_PATH = "local_path"  # named by a path, which is not recorded


class ModelFact(BaseModel):
    """Where one field of a model comes from, or why it is empty."""

    status: FactStatus
    source: str | None = None
    reason: UnavailableReason | None = None


class ModelReference(BaseModel):
    """One call that names the model, with the version that call asks for."""

    file: str
    line: int = Field(ge=1)
    requested_version: str | None = None
    kind: VersionKind
    deployment_id: str | None = None


def is_commit(version: str | None) -> bool:
    """A full hash.  A short one may also be the name of a branch."""
    return version is not None and _RE_COMMIT.fullmatch(version) is not None


def revision_kind(revision: str | None) -> VersionKind:
    if revision is None:
        return VersionKind.UNSPECIFIED
    return VersionKind.COMMIT if is_commit(revision) else VersionKind.MUTABLE


def version_in_name(name: str) -> tuple[str | None, VersionKind]:
    """The version an API model id carries in its name."""
    dated = re.search(_RE_DATED.pattern + "$", name) or _RE_MONTH_DAY.search(name)
    if dated:
        return dated.group(1), VersionKind.PROVIDER_SNAPSHOT
    if name.endswith("-latest"):
        return "latest", VersionKind.MUTABLE
    return None, VersionKind.UNSPECIFIED


def model_reference(
    file: str,
    line: int,
    name: str,
    provider: str | None,
    *,
    revision: str | None = None,
    revision_unresolved: bool = False,
    deployment_id: str | None = None,
) -> ModelReference:
    if provider in {"huggingface", "local"}:
        requested, kind = revision, revision_kind(revision)
    elif deployment_id == name:
        requested, kind = None, VersionKind.UNSPECIFIED
    else:
        requested, kind = version_in_name(name)
    if revision_unresolved:
        kind = VersionKind.UNRESOLVED
    elif deployment_id is not None:
        kind = VersionKind.MUTABLE  # an operator can point it to another model
    return ModelReference(
        file=file, line=line, requested_version=requested, kind=kind, deployment_id=deployment_id
    )
