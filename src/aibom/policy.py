"""Default analysis scope for risk, graphs, and behavioral paths.

The complete inventory retains test, fixture, example, and documentation
components. Security scoring and attack-path claims focus on production
evidence so deliberately vulnerable regression fixtures do not make their host
repository appear vulnerable.
"""

from __future__ import annotations

from aibom.detectors.python.parser import classify_source_context, is_test_beside_source
from aibom.inventory import Inventory
from aibom.models.analysis import (
    AnalysisIssue,
    AnalysisQuality,
    AnalysisStatus,
    IncompleteReason,
    SourceContext,
)
from aibom.models.entities import Entity, EntityType, Package
from aibom.models.signals import RiskSignal


def entity_in_production_scope(entity: Entity) -> bool:
    """Treat unclassified legacy entities as production for compatibility."""
    return (
        not entity.source_contexts
        or SourceContext.PRODUCTION in entity.source_contexts
    )


#: Files the path analysis covers, so failing to read one can hide a path.
_ANALYZED_SUFFIXES = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")


def in_path_analysis_scope(file: str) -> bool:
    """Production code somebody edits; generated bundles are not where a fix is made."""
    return (
        not file.lower().endswith((".min.js", ".d.ts"))
        and classify_source_context(file) is SourceContext.PRODUCTION
    )


def analysis_quality(inventory: Inventory) -> AnalysisQuality:
    """Which production Python and JS/TS files no path was looked for in, and why.

    The one judgment behind ``--fail-on-incomplete`` for both ``scan`` and
    ``diff``.  A clean result says nothing about these files.  Generated
    bundles and large data files are left out: they are not where a fix would
    be made.  A value that could not be resolved in a file that was analyzed
    is ``unknown``, not incomplete.
    """
    stats = inventory.stats
    files = sorted(
        file
        for file in {*stats.unparsed_files, *stats.skipped_files}
        if file.lower().endswith(_ANALYZED_SUFFIXES) and in_path_analysis_scope(file)
    )
    return AnalysisQuality(
        status=AnalysisStatus.INCOMPLETE if files else AnalysisStatus.COMPLETE,
        incomplete_files=len(files),
        issues=[
            AnalysisIssue(
                path=file,
                reason=stats.incomplete_reasons.get(file, IncompleteReason.UNSPECIFIED),
            )
            for file in files
        ],
    )


def unanalyzed_code(inventory: Inventory) -> list[str]:
    """The paths in :func:`analysis_quality`, in the same order."""
    return [issue.path for issue in analysis_quality(inventory).issues]


def signal_in_production_scope(signal: RiskSignal) -> bool:
    """Production evidence, and a provider's key written into a test beside the code.

    A made-up value is normal in ``client.test.ts``; a string in the exact format
    of a provider's key is as exposed there as anywhere else.
    """
    return signal.source_context is SourceContext.PRODUCTION or any(
        item.matched_pattern == "provider-key-literal" and is_test_beside_source(item.file)
        for item in signal.source_evidence
    )


def production_view(inventory: Inventory) -> Inventory:
    """Return a shallow, non-mutating view containing production evidence."""
    view = inventory.model_copy(deep=False)
    view.entities = [
        entity for entity in inventory.entities if entity_in_production_scope(entity)
    ]
    entity_ids = {entity.id for entity in view.entities}
    view.relationships = [
        relationship
        for relationship in inventory.relationships
        if relationship.source_id in entity_ids and relationship.target_id in entity_ids
    ]
    view.signals = [
        signal
        for signal in inventory.signals
        if signal_in_production_scope(signal)
    ]
    return view


def production_ai_component_count(inventory: Inventory) -> int:
    """Count AI-relevant entities in the production policy view."""
    return sum(
        1
        for entity in production_view(inventory).entities
        if entity.type is not EntityType.PACKAGE
        or (isinstance(entity, Package) and entity.ai)
    )
