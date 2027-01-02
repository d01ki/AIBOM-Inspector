"""Which files have to be analyzed again, and with which others.

What the pattern layer finds in a file depends on that file alone.  A data flow
may come from a file it imports, or from one that imports it, and go on from
there.  So a result of the structured detectors holds for as long as no file
changes that is connected to it by imports, in either direction and over any
number of steps.  That is more than a detector looks at, and deliberately so:
too wide a group costs time, too narrow a one gives a wrong result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, SerializeAsAny, ValidationError, field_validator

from aibom.cache import ScanCache, key
from aibom.detectors.javascript.parser import JsModule
from aibom.detectors.project import ProjectIndex
from aibom.detectors.python.parser import PythonModule
from aibom.models.analysis import IncompleteReason
from aibom.models.entities import ENTITY_CLASSES, Entity
from aibom.models.signals import RiskSignal


class FileResult(BaseModel):
    """What one file contributes, before it is merged with other files."""

    entities: list[SerializeAsAny[Entity]] = Field(default_factory=list)
    signals: list[RiskSignal] = Field(default_factory=list)
    parse_error: str | None = None
    incomplete: IncompleteReason | None = None

    @field_validator("entities", mode="before")
    @classmethod
    def _concrete(cls, value: Any) -> Any:
        return [
            ENTITY_CLASSES.get(str(item.get("type")), Entity).model_validate(item)
            if isinstance(item, dict)
            else item
            for item in value
        ]

    def add_signal(self, signal: RiskSignal) -> None:
        self.signals.append(signal)


class Imports(BaseModel):
    """The part of a module that decides which other files it is connected to."""

    #: False if it has no syntax tree
    parsed: bool
    #: Python: dotted name and relative level
    names: list[tuple[str, int]] = Field(default_factory=list)
    #: JavaScript: every specifier, and those of plain imports
    specifiers: list[str] = Field(default_factory=list)
    packages: list[str] = Field(default_factory=list)


@dataclass
class SourceFile:
    """A file that the structured detectors can read."""

    path: Path
    relative: str
    digest: str
    python: bool
    imports: Imports


@dataclass
class ScanPlan:
    """The keys of one scan's results, and which modules are needed for the rest."""

    cache: ScanCache
    settings: list[str]
    flow_keys: dict[str, str] = field(default_factory=dict)
    #: known results of the structured detectors
    flows: dict[str, FileResult] = field(default_factory=dict)
    #: files whose import group has to be parsed, in the order of the scan
    needed: list[SourceFile] = field(default_factory=list)

    def load_imports(self, relative: str, digest: str) -> Imports | None:
        value = self.cache.get(key("imports", relative, digest))
        try:
            return Imports.model_validate(value) if value is not None else None
        except ValidationError:
            return None

    def store_imports(self, relative: str, digest: str, imports: Imports) -> None:
        self.cache.put(key("imports", relative, digest), imports.model_dump(mode="json"))

    def text_key(self, relative: str, digest: str, template: bool) -> str:
        return key("text", self.settings, relative, digest, template)

    def load(self, name: str | None) -> FileResult | None:
        value = self.cache.get(name) if name is not None else None
        if value is None:
            return None
        try:
            return FileResult.model_validate(value)
        except ValidationError:
            return None

    def store(self, name: str | None, result: FileResult) -> None:
        if name is not None:
            self.cache.put(name, result.model_dump(mode="json"))

    def group(self, files: list[SourceFile], index: ProjectIndex, tsconfig: str) -> None:
        """Load what is known for each file, and list the groups with a gap."""
        for file in files:
            if file.python:
                index.add_python_name(file.relative)
        python = index.python_imports({f.relative: f.imports.names for f in files if f.python})
        javascript = index.javascript_imports(
            {f.relative: f.imports.specifiers for f in files if not f.python}
        )
        edges = {name: set(targets.values()) for name, targets in python.items()}
        groups = _connected(files, {**edges, **javascript})
        missing = set()
        for group in groups:
            # A model catalog counts if any file of the project imports an AI SDK.
            context = None if group[0].python else [tsconfig, index.js_uses_ai]
            # A new file elsewhere can make a name ambiguous, which leaves the
            # members as they are but not what they import.
            members = [
                [file.relative, file.digest, sorted(python.get(file.relative, {}).items())]
                for file in group
            ]
            members_key = key("group", context, members)
            for file in group:
                name = key("flow", self.settings, file.relative, members_key)
                self.flow_keys[file.relative] = name
                result = self.load(name)
                if result is None:
                    missing.add(file.relative)
                else:
                    self.flows[file.relative] = result
        self.needed = [
            file
            for group in groups
            if any(member.relative in missing for member in group)
            for file in group
        ]
        order = {file.relative: position for position, file in enumerate(files)}
        self.needed.sort(key=lambda file: order[file.relative])


def imports_of(module: PythonModule | JsModule | Exception) -> Imports:
    if isinstance(module, PythonModule):
        names = set()
        for local, dotted in module.aliases.items():
            # `from .agents import x` is also looked up as the name `agents`.
            names |= {(dotted, module.import_levels.get(local, 0)), (dotted, 0)}
            if dotted.startswith(f"{local}."):
                # After `import a.b`, the name `a` also leads to `a.c`.
                names.add((local, 0))
        return Imports(parsed=True, names=sorted(names))
    if isinstance(module, JsModule):
        specifiers = {source for source, _ in module.aliases.values()}
        specifiers |= {source for source, _ in module.reexports.values() if source}
        specifiers |= {*module.star_exports, *module.imports}
        # A URL is no file of the project, and may contain a password.
        return Imports(
            parsed=True,
            specifiers=sorted(name for name in specifiers if "://" not in name),
            packages=sorted(name for name in module.imports if "://" not in name),
        )
    return Imports(parsed=False)


def _connected(files: list[SourceFile], edges: dict[str, set[str]]) -> list[list[SourceFile]]:
    """Files grouped by imports, followed in both directions."""
    parent = {file.relative: file.relative for file in files}

    def find(name: str) -> str:
        while parent[name] != name:
            parent[name] = parent[parent[name]]
            name = parent[name]
        return name

    for name, targets in edges.items():
        for target in targets:
            parent[find(name)] = find(target)
    groups: dict[str, list[SourceFile]] = {}
    for file in files:
        groups.setdefault(find(file.relative), []).append(file)
    return list(groups.values())
