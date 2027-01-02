"""Core entities of the unified AIBOM Inspector schema.

Every entity carries ``source_evidence`` — see :mod:`aibom.models.evidence`.
Entity identities are deterministic (derived from type + natural key) so that
repeated scans and merges are stable and content-addressable.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, computed_field, field_validator

from aibom.models.analysis import (
    ConfidenceFactors,
    ResolutionStep,
    SourceContext,
    UsageState,
    ValueResolution,
)
from aibom.models.evidence import Evidence
from aibom.models.model_facts import ModelFact, ModelReference, VersionKind
from aibom.redaction import redact_urls

_RE_HF_REPO_ID = re.compile(r"[A-Za-z0-9][\w\-.]*/[\w\-.]+", re.ASCII)


def is_hf_repo_id(name: str) -> bool:
    """Whether ``name`` is shaped like a Hugging Face ``org/name`` repo id.

    The name comes from scanned code and ends up in a hub URL and a purl, so
    the whole string must match (ASCII only, nothing after the name), and a
    dots-only name such as ``org/..`` is not an id.
    """
    return bool(_RE_HF_REPO_ID.fullmatch(name)) and not name.endswith(("/.", "/.."))


class EntityType(str, Enum):
    """Discriminator for the kind of AI supply-chain component."""

    MODEL = "model"
    DATASET = "dataset"
    PROMPT = "prompt"
    AGENT = "agent"
    SERVICE = "service"
    PACKAGE = "package"
    LICENSE = "license"
    TOOL = "tool"


class RelationshipType(str, Enum):
    """Typed edges between entities in the dependency graph."""

    DEPENDS_ON = "depends_on"
    FINE_TUNED_FROM = "fine_tuned_from"
    TRAINED_ON = "trained_on"
    SERVED_BY = "served_by"
    INVOKES = "invokes"
    USES_PROMPT = "uses_prompt"
    FLOWS_TO = "flows_to"
    LICENSED_UNDER = "licensed_under"


def _slug(*parts: str) -> str:
    """Build a short, stable identity hash from natural-key parts."""
    raw = "\x1f".join(p.strip().lower() for p in parts if p)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return digest


class Entity(BaseModel):
    """Base class for every inventory component."""

    type: EntityType
    name: str = Field(description="Human-readable natural key for the component.")
    source_evidence: list[Evidence] = Field(
        default_factory=list,
        description="Where this entity was observed. Must be non-empty for real findings.",
    )
    detector_ids: list[str] = Field(
        default_factory=list, description="Stable detectors that contributed to this entity."
    )
    usage: UsageState = Field(
        default_factory=UsageState,
        description="Declared/imported/instantiated/invoked/reachable usage states.",
    )
    confidence_factors: ConfidenceFactors = Field(default_factory=ConfidenceFactors)
    resolution_path: list[ResolutionStep] = Field(default_factory=list)
    reachability_path: list[str] = Field(default_factory=list)
    source_contexts: list[SourceContext] = Field(default_factory=list)
    value_resolution: ValueResolution = ValueResolution.NOT_APPLICABLE
    asset_id: str | None = Field(
        default=None,
        description="The logical component, without line numbers; see aibom.identity.",
    )
    version_id: str | None = Field(
        default=None,
        description="The asset with this declared content; null when the content is unknown.",
    )
    provider_scope: str | None = Field(
        default=None,
        description="Set when another provider's component of the same name was seen first; "
        "part of `id` then, so that the two do not share one.",
    )

    @field_validator("*", mode="before")
    @classmethod
    def _without_url_credentials(cls, value: Any) -> Any:
        """A version, a registry or a name may be a URL that carries a login."""
        return redact_urls(value) if isinstance(value, str) else value

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        """Deterministic identity: ``<type>:<hash(name)>``."""
        return f"{self.type.value}:{_slug(self.type.value, self.name, self.provider_scope or '')}"

    def natural_key(self) -> tuple[str, str]:
        """Key used to deduplicate entities across collectors."""
        name = self.name.strip().lower()
        return (
            self.type.value,
            f"{name}\x1f{self.provider_scope}" if self.provider_scope else name,
        )

    def provider_key(self) -> str | None:
        """Who supplies it, where two suppliers can use the same name."""
        return None


class Model(Entity):
    """A machine-learning model reference (e.g. a Hugging Face repo)."""

    type: EntityType = EntityType.MODEL
    provider: str | None = Field(default=None, description="e.g. 'huggingface', 'openai'.")
    revision: str | None = Field(
        default=None, description="First revision a call asks for: a commit, or a branch or tag."
    )
    revision_pinned: bool = Field(
        default=False, description="Every call asks for a full commit hash."
    )
    references: list[ModelReference] = Field(
        default_factory=list, description="The calls that name the model, each with its version."
    )
    version_kind: VersionKind | None = Field(
        default=None, description="The weakest version kind over all calls."
    )
    resolved_revision: str | None = Field(
        default=None,
        description="Commit the hub returned for the requested version at lookup time.",
    )
    digest: str | None = Field(default=None, description="SHA-256 of a local weight file.")
    base_models: list[str] = Field(default_factory=list, description="Models it is derived from.")
    datasets: list[str] = Field(
        default_factory=list, description="Training datasets, by the publisher's account."
    )
    facts: dict[str, ModelFact] = Field(
        default_factory=dict,
        description="Per field: where the value comes from, or why there is none.",
    )
    formats: list[str] = Field(
        default_factory=list, description="Serialization formats seen (safetensors, gguf, pickle…)."
    )
    license: str | None = None
    author: str | None = None
    has_model_card: bool | None = None
    # -- resolution (populated by a resolver, e.g. Hugging Face) ---------------
    downloads: int | None = Field(default=None, description="Downloads reported by the hub.")
    gated: bool | None = Field(default=None, description="Whether the hub gates access.")
    last_modified: str | None = Field(default=None, description="ISO timestamp of last change.")
    resolved: bool = Field(
        default=False, description="True once a resolver has enriched this entity."
    )
    environment_variable: str | None = Field(
        default=None,
        description="Environment variable supplying the model when statically identifiable.",
    )

    @property
    def deployment_ids(self) -> list[str]:
        """Names of provider deployments; which model one serves is not in the code."""
        return sorted({r.deployment_id for r in self.references if r.deployment_id})

    def provider_key(self) -> str | None:
        return self.provider


class Dataset(Entity):
    """A dataset reference."""

    type: EntityType = EntityType.DATASET
    source: str | None = Field(default=None, description="e.g. 'huggingface', local path, URL.")
    license: str | None = None
    provenance: str | None = None
    author: str | None = None
    downloads: int | None = Field(default=None, description="Downloads reported by the hub.")
    gated: bool | None = Field(default=None, description="Whether the hub gates access.")
    last_modified: str | None = Field(default=None, description="ISO timestamp of last change.")
    resolved: bool = Field(
        default=False, description="True once a resolver has enriched this entity."
    )

    def provider_key(self) -> str | None:
        return self.source


class ToolCapability(BaseModel):
    """A security-relevant operation inside a directly bound agent tool.

    The scanner records the operation category and its source location, never
    argument values.  ``direct_binding`` means the containing tool was present
    in the analyzed agent constructor's explicit ``tools=[...]`` list.
    """

    tool_name: str
    kind: str = Field(
        description=(
            "command_execution | destructive_filesystem | filesystem_write | "
            "external_action | network_egress"
        )
    )
    operation: str = Field(description="Sanitized qualified call name.")
    impact: str = Field(description="Concise consequence if the tool is steered.")
    severity: str = Field(description="Impact severity: medium | high | critical.")
    direct_binding: bool = True
    controlled_parameters: list[str] = Field(
        default_factory=list,
        description="Tool parameters proven to influence the operation call.",
    )
    approval_required: bool = Field(
        default=False,
        description="The code requires a person to approve every call of the tool. False also "
        "when approval is decided at run time.",
    )
    approval: str | None = Field(
        default=None,
        description="required (every call) | conditional (decided at run time) | not_required; "
        "null when the setting could not be read or the framework's is not known.",
    )
    source_evidence: list[Evidence] = Field(default_factory=list)


class ToolIngestion(BaseModel):
    """Content from outside the project that a bound tool hands to the model.

    Recorded only when the page is chosen by a tool parameter and returned, or
    when the tool is a web search built into the SDK.  A tool that reads from a
    fixed host is not listed: who can write there is not visible in the code.
    """

    tool_name: str
    kind: str = Field(description="web_page | web_search")
    operation: str = Field(description="Sanitized qualified call name.")
    source_evidence: list[Evidence] = Field(default_factory=list)


class Prompt(Entity):
    """A prompt: a template file or a hardcoded system/user prompt."""

    type: EntityType = EntityType.PROMPT
    kind: str = Field(default="template", description="'system' | 'template' | 'user'.")
    content_hash: str | None = Field(default=None, description="Hash of the prompt text.")
    source_kind: str | None = Field(
        default=None,
        description="Statically identified origin, e.g. http_request or environment.",
    )
    sink_kind: str | None = Field(
        default=None,
        description="Provider API argument that consumes the prompt.",
    )
    trust_boundary: str | None = Field(
        default=None,
        description="Boundary crossed by the prompt input, when identifiable.",
    )
    user_controlled: bool | None = Field(
        default=None,
        description="True only when a bounded static path reaches an untrusted source.",
    )
    model_refs: list[str] = Field(
        default_factory=list,
        description="Model names resolved from the consuming API call.",
    )
    tool_refs: list[str] = Field(
        default_factory=list,
        description="Tools directly bound by the same agent constructor.",
    )
    capabilities: list[ToolCapability] = Field(
        default_factory=list,
        description="Security-relevant operations proven inside directly bound tools.",
    )
    tool_approvals: dict[str, str | None] = Field(
        default_factory=dict,
        description="Approval setting per tool name; values as in ToolCapability.approval.",
    )
    tools_unresolved: bool = Field(
        default=False,
        description="The call has tools that could not be read, so tool_refs may be incomplete.",
    )
    ingestions: list[ToolIngestion] = Field(
        default_factory=list,
        description="External content that directly bound tools return to the model.",
    )
    agent_site: str | None = Field(
        default=None,
        description="Location of the call that binds the tools: prompts with the same value "
        "steer the same agent.",
    )
    data_flow_path: list[ResolutionStep] = Field(
        default_factory=list,
        description="Sanitized source-to-sink steps; prompt content is never retained.",
    )


class Agent(Entity):
    """An agent construction (framework + bound tools + model refs)."""

    type: EntityType = EntityType.AGENT
    framework: str | None = Field(default=None, description="e.g. 'langchain', 'langgraph'.")
    tools: list[str] = Field(default_factory=list)
    model_refs: list[str] = Field(default_factory=list)


TOOL_STATES = ("unknown", "declared", "registered", "bound", "potentially_reachable")


class Tool(Entity):
    """A function exposed to a model: an agent tool or an MCP server tool.

    ``state`` is a reachability ladder, each step a separate static fact:

    * ``declared`` - decorated/constructed as a tool (``@function_tool``,
      ``tool({...})``) but not bound by any analyzed agent;
    * ``registered`` - registered on an MCP server, so any connected client
      (and the model behind it) chooses the arguments;
    * ``bound`` - listed in an analyzed agent constructor's ``tools``;
    * ``potentially_reachable`` - untrusted input can steer it: an MCP tool
      whose parameter reaches a recognized operation, or a bound tool whose
      agent takes proven user-controlled instructions or a remote user's
      message (the latter not when every call needs approval);
    * ``unknown`` - registered, but the handler could not be resolved.

    ``state`` is behavior, not identity: it is excluded from the component
    BOM comparison and compared as drift instead.
    """

    type: EntityType = EntityType.TOOL
    tool_name: str = ""
    framework: str | None = Field(
        default=None, description="mcp | openai-agents | langchain | vercel-ai"
    )
    state: str = Field(default="declared", description=" | ".join(TOOL_STATES))
    trust_boundary: str | None = Field(
        default=None, description="Who supplies the arguments when reachable."
    )
    bound_by: list[str] = Field(
        default_factory=list, description="Prompt sinks whose agent binds this tool."
    )
    capabilities: list[ToolCapability] = Field(
        default_factory=list,
        description="Operations a tool parameter is proven to reach.",
    )


class Service(Entity):
    """An external tool/service dependency (MCP server, API endpoint)."""

    type: EntityType = EntityType.SERVICE
    endpoint: str | None = None
    kind: str = Field(default="api", description="'api' | 'mcp' | 'other'.")


# Ecosystem name (as OSV spells it) -> purl type. Keeping OSV's spelling means
# the same string can be sent to the advisory API and rendered into a purl.
_PURL_TYPES = {
    "pypi": "pypi",
    "npm": "npm",
    "conda": "conda",
    "go": "golang",
    "crates.io": "cargo",
    "maven": "maven",
    "rubygems": "gem",
    "packagist": "composer",
    "nuget": "nuget",
}


class DependencyScope(str, Enum):
    """Whether a package was declared by the project or pulled in by another one."""

    DIRECT = "direct"
    TRANSITIVE = "transitive"


class Package(Entity):
    """A software dependency declared in a manifest or resolved in a lockfile.

    *All* dependencies are inventoried (a complete BOM); ``ai`` marks the ones
    that belong to the AI/ML ecosystem — the layer this tool adds on top of a
    conventional SBOM.

    Lockfile-sourced packages additionally carry the exact resolved version, the
    artifact digest, and the distributing registry — the CISA 2026 minimum
    elements ``Component Hash``, ``Component Hash Algorithm`` and
    ``Component Producer``.
    """

    type: EntityType = EntityType.PACKAGE
    ecosystem: str | None = Field(
        default=None,
        description=(
            "OSV ecosystem name: PyPI | npm | conda | Go | crates.io | Maven | "
            "RubyGems | Packagist | NuGet."
        ),
    )
    version: str | None = Field(default=None, description="Declared version, if any.")
    version_pinned: bool = Field(default=False, description="True for an exact (==) pin.")
    ai: bool = Field(default=False, description="True if this is an AI/ML-ecosystem package.")
    dependency_scope: DependencyScope = Field(
        default=DependencyScope.DIRECT,
        description="Direct (declared in a manifest) or transitive (resolved in a lockfile).",
    )
    license: str | None = Field(
        default=None, description="License declared by the lockfile, when it records one."
    )
    producer: str | None = Field(
        default=None,
        description="Entity that supplied the artifact — usually the distributing registry.",
    )
    producer_url: str | None = Field(default=None, description="URL of the supplying registry.")
    content_hash: str | None = Field(
        default=None, description="Lowercase hex digest of the resolved artifact."
    )
    hash_algorithm: str | None = Field(
        default=None, description="CycloneDX hash algorithm name, e.g. 'SHA-256'."
    )
    hash_artifact: str | None = Field(
        default=None, description="File the digest belongs to (a package may ship several)."
    )

    def provider_key(self) -> str | None:
        return self.ecosystem

    def natural_key(self) -> tuple[str, str]:
        """Packages dedupe per ecosystem — 'openai' on PyPI and npm are distinct."""
        eco = (self.provider_key() or "").lower()
        return (self.type.value, f"{eco}:{self.name.strip().lower()}")

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        """Identity per ecosystem, like :meth:`natural_key`.

        The base id hashed the name only, so `dotenv` on npm and on RubyGems
        shared one id: one CycloneDX bom-ref for two components, and edges that
        could land on the wrong one.
        """
        return f"{self.type.value}:{_slug(*self.natural_key())}"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def purl(self) -> str | None:
        """Package URL (purl), e.g. ``pkg:pypi/transformers@4.40`` — enables
        ecosystem vulnerability correlation (OSV, Dependency-Track)."""
        eco = _PURL_TYPES.get((self.ecosystem or "").lower())
        if not eco:
            return None
        # Maven coordinates are group:artifact; purl separates them with '/'.
        name = self.name.replace(":", "/", 1) if eco == "maven" else self.name
        base = f"pkg:{eco}/{name}"
        return f"{base}@{self.version}" if self.version else base


class License(Entity):
    """A license, keyed by SPDX id where possible."""

    type: EntityType = EntityType.LICENSE
    spdx_id: str | None = None
    compatibility_class: str | None = None


class Relationship(BaseModel):
    """A typed, evidence-backed edge between two entities."""

    source_id: str
    target_id: str
    relationship: RelationshipType
    source_evidence: list[Evidence] = Field(default_factory=list)
    relationship_id: str | None = Field(
        default=None, description="The same edge between the same two assets in any scan."
    )


#: Concrete class per ``type``, to read an inventory JSON back.
ENTITY_CLASSES: dict[str, type[Entity]] = {
    EntityType.MODEL.value: Model,
    EntityType.DATASET.value: Dataset,
    EntityType.PROMPT.value: Prompt,
    EntityType.AGENT.value: Agent,
    EntityType.SERVICE.value: Service,
    EntityType.PACKAGE.value: Package,
    EntityType.LICENSE.value: License,
    EntityType.TOOL.value: Tool,
}
