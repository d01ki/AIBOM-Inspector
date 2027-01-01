"""References inside a CycloneDX document that lead nowhere.

The JSON schema checks the shape of a ``ref``, not whether the component it
names is in the document, so a schema-valid BOM can still have a broken graph.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from typing import Any

from pydantic import BaseModel

#: Lists whose string items are references.
_REF_LISTS = {"dependsOn", "provides", "assemblies", "dependencies", "subjects"}
#: Points into another document, which is not here to look at.
_BOM_LINK = "urn:cdx:"


class ReferenceProblem(BaseModel):
    kind: str  # "dangling" | "duplicate"
    ref: str
    location: str


def reference_problems(doc: dict[str, Any]) -> list[ReferenceProblem]:
    """Dangling references and ``bom-ref`` values used twice, in document order."""
    defined: list[tuple[str, str]] = []
    used: list[tuple[str, str]] = []
    for key, value, location in _walk(doc):
        if key == "bom-ref":
            defined.append((value, location))
        elif not value.startswith(_BOM_LINK):
            used.append((value, location))
    counts = Counter(ref for ref, _ in defined)
    seen: set[str] = set()
    problems: list[ReferenceProblem] = []
    for ref, location in defined:
        if counts[ref] > 1 and ref in seen:
            problems.append(ReferenceProblem(kind="duplicate", ref=ref, location=location))
        seen.add(ref)
    problems.extend(
        ReferenceProblem(kind="dangling", ref=ref, location=location)
        for ref, location in used
        if ref not in counts
    )
    return problems


def _walk(doc: dict[str, Any]) -> Iterator[tuple[str, str, str]]:
    """(key, value, location) of each definition and reference; no recursion limit."""
    stack: list[tuple[Any, str]] = [(doc, "")]
    while stack:
        node, path = stack.pop()
        children: list[tuple[Any, str]] = []
        if isinstance(node, dict):
            for key, value in node.items():
                where = f"{path}.{key}" if path else str(key)
                if key in {"bom-ref", "ref"} and isinstance(value, str):
                    yield key, value, where
                elif key in _REF_LISTS and isinstance(value, list):
                    for index, item in enumerate(value):
                        if isinstance(item, str):
                            yield "ref", item, f"{where}[{index}]"
                        else:
                            children.append((item, f"{where}[{index}]"))
                else:
                    children.append((value, where))
        elif isinstance(node, list):
            children = [(item, f"{path}[{index}]") for index, item in enumerate(node)]
        stack.extend(reversed(children))
