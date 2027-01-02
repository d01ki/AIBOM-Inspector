"""Static-analysis metadata shared by detectors and inventory entities.

The scanner deliberately keeps these models small and serializable.  They
describe what was observed without claiming that unresolved or dynamically
dispatched code is safe.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Reachability(str, Enum):
    """Whether a component can be reached from a known production entrypoint."""

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class SourceContext(str, Enum):
    """Repository area in which evidence was observed."""

    PRODUCTION = "production"
    TEST = "test"
    EXAMPLE = "example"
    DOCS = "docs"


class ValueResolution(str, Enum):
    """How confidently a detector resolved a referenced value."""

    NOT_APPLICABLE = "not_applicable"
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"


class IncompleteReason(str, Enum):
    """Why no path was looked for in a source file."""

    SYNTAX_ERROR = "syntax_error"
    TOO_COMPLEX = "too_complex"  # the parser hit its recursion limit
    FILE_TOO_LARGE = "file_too_large"
    UNREADABLE = "unreadable"
    UNSPECIFIED = "unspecified"  # recorded by a version that kept no reason


class AnalysisStatus(str, Enum):
    """Whether every file in the analysis scope was analyzed."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class AnalysisIssue(BaseModel):
    """One source file that was not analyzed."""

    path: str = Field(description="Relative to the scan root.")
    reason: IncompleteReason


class AnalysisQuality(BaseModel):
    """Completion state of one scan; says nothing about what the scan found.

    ``complete`` means no in-scope file failed to parse or to be read.  It is
    not a claim that every construct in those files is supported.
    """

    status: AnalysisStatus = AnalysisStatus.COMPLETE
    incomplete_files: int = Field(default=0, description="Number of distinct files.")
    issues: list[AnalysisIssue] = Field(
        default_factory=list, description="One entry per file, ordered by path."
    )


class AnalysisFeature(str, Enum):
    """What a scan looks for; languages are covered differently by each."""

    COMPONENT_DETECTION = "component_detection"
    PATH_ANALYSIS = "path_analysis"


class CoverageMethod(str, Enum):
    """How the files of one language are read for one feature."""

    SYNTAX_TREE = "syntax_tree"
    BOUNDED_PARSER = "bounded_parser"  # a subset of the language is modeled
    PATTERNS = "patterns"
    NONE = "none"  # the language is not supported
    DISABLED = "disabled"  # a required detector was turned off


class CoverageCounts(BaseModel):
    """Source files by what was done with them; each file is in one count."""

    files: int = Field(default=0, description="Sum of the five counts below.")
    analyzed: int = 0
    partial: int = Field(default=0, description="Read with limited support for the language.")
    unsupported: int = Field(default=0, description="The feature does not cover the language.")
    failed: int = Field(default=0, description="Not parsed or not read.")
    excluded: int = Field(
        default=0, description="Out of scope (test, example, docs, generated) or disabled."
    )
    eligible: int = Field(default=0, description="analyzed + partial + failed")
    ratio: float | None = Field(
        default=None,
        description="(analyzed + partial) / eligible; null (N/A) when nothing is eligible. "
        "Not a detection rate.",
    )


class LanguageCoverage(CoverageCounts):
    language: str
    feature: AnalysisFeature
    method: CoverageMethod


class FeatureCoverage(CoverageCounts):
    feature: AnalysisFeature


class AnalysisCoverage(BaseModel):
    """Files covered per language and feature, and per feature over all languages."""

    rows: list[LanguageCoverage] = Field(default_factory=list)
    totals: list[FeatureCoverage] = Field(default_factory=list)
    note: str = ""


class UsageState(BaseModel):
    """Lifecycle states kept separate to avoid treating an import as execution."""

    declared: bool = False
    imported: bool = False
    instantiated: bool = False
    invoked: bool = False
    reachable: Reachability = Reachability.UNKNOWN
    runtime_observed: bool = False


class ConfidenceFactors(BaseModel):
    """Auditable factors behind a detector's confidence score."""

    syntax_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    value_resolution_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    framework_identification_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    reachability_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    runtime_confirmation: float = Field(default=0.0, ge=0.0, le=1.0)


class ResolutionStep(BaseModel):
    """One non-executing step used to resolve a value from source code."""

    file: str
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)
    symbol: str | None = None
    value: str | None = None
    operation: str
