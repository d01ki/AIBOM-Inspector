"""The order of prompts in a file, which identifies them without line numbers."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from aibom.models.entities import Prompt


def ordered_prompts(prompts: Iterable[Prompt]) -> dict[tuple[str, str, str], list[Prompt]]:
    """Prompts by (file, kind, sink), each group in source order, groups sorted."""
    groups: dict[tuple[str, str, str], list[Prompt]] = defaultdict(list)
    for prompt in prompts:
        groups[(_sink_file(prompt), prompt.kind, prompt.sink_kind or "")].append(prompt)
    return {key: sorted(groups[key], key=_sink_position) for key in sorted(groups)}


def _sink_file(prompt: Prompt) -> str:
    for evidence in prompt.source_evidence:
        if evidence.kind == "sink":
            return evidence.file
    if prompt.source_evidence:
        return prompt.source_evidence[0].file
    return "<unknown>"


def _sink_position(prompt: Prompt) -> tuple[int, int, str]:
    for evidence in prompt.source_evidence:
        if evidence.kind == "sink":
            return (
                evidence.line_start,
                evidence.column_start or 0,
                prompt.name,
            )
    if prompt.source_evidence:
        evidence = prompt.source_evidence[0]
        return (evidence.line_start, evidence.column_start or 0, prompt.name)
    return (0, 0, prompt.name)
