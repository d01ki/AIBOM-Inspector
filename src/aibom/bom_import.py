"""Read the CycloneDX document of somebody else into an inventory.

What it says are statements of its author, not results of this scanner.  So the inventory
is kept inside of a :class:`BomImport`, next to who said it, whether that is proven, and
everything of the document that an inventory has no place for.  :class:`_Node` notes what
was read, so that a field nobody thought of is reported and not dropped in silence.

The schema comes from ``cyclonedx-python-lib`` (extra ``sbom``); nothing is fetched.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from collections.abc import Iterator
from datetime import datetime, timezone
from importlib.util import find_spec
from itertools import islice
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from aibom import __version__
from aibom.bom_signature import (
    SignatureCheck,
    SignatureError,
    check_detached,
    check_embedded,
    load_key,
)
from aibom.identity import assign_ids
from aibom.inventory import Inventory, ScanMetadata
from aibom.models.entities import (
    _PURL_TYPES,
    Agent,
    Dataset,
    Entity,
    Model,
    Package,
    Prompt,
    Relationship,
    RelationshipType,
    Service,
    Tool,
)
from aibom.models.evidence import Evidence
from aibom.models.model_facts import is_commit, revision_kind
from aibom.redaction import redact_secrets, safe_endpoint, target_label

if TYPE_CHECKING:
    from packageurl import PackageURL

MAX_BOM_BYTES = 20 * 1024 * 1024
MAX_DEPTH = 100
MAX_PROBLEMS = 20
MAX_LOSSES = 300
DETECTOR = "cyclonedx-import"

ImportStatus = Literal["malformed", "unsigned", "not_verified", "failed", "verified"]


class MissingLibrary(RuntimeError):
    """The optional libraries are not installed."""


class Loss(BaseModel):
    """Something in the document that the inventory does not have."""

    what: str = Field(description="Where in the document, without its values.")
    reason: str
    count: int
    examples: list[str] = Field(default_factory=list, description="JSON paths, at most 3.")


class Provenance(BaseModel):
    """Who made the document, and how, in its own words."""

    spec_version: str
    serial_number: str | None = None
    version: int | None = None
    timestamp: str | None = None
    lifecycles: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    authors: list[str] = Field(default_factory=list)
    manufacturer: str | None = None
    supplier: str | None = None
    subject: str | None = Field(default=None, description="What the document is about.")
    proven: bool = Field(
        default=False, description="Whether a verified signature covers these statements."
    )


class BomImport(BaseModel):
    schema_version: int = 1
    kind: Literal["imported_bom"] = "imported_bom"
    status: ImportStatus
    file: str
    sha256: str
    size: int
    imported_at: str
    problems: list[str] = Field(
        default_factory=list, description="For malformed: where it breaks which rule."
    )
    signature: SignatureCheck | None = None
    provenance: Provenance | None = None
    components_read: int = 0
    services_read: int = 0
    losses: list[Loss] = Field(default_factory=list)
    inventory: Inventory | None = Field(
        default=None, description="Null for a malformed document and for a failed signature."
    )


def import_bom(
    data: bytes, name: str, *, key: bytes | None = None, signature: bytes | None = None
) -> BomImport:
    """Read and check a document.  ``key`` is a public key in PEM that the caller trusts.

    Raises :class:`SignatureError` for a key that cannot be used, and
    :class:`MissingLibrary` without the optional libraries.
    """
    _need_libraries()
    if signature is not None and key is None:
        raise SignatureError("a signature file needs the key that it was made with")
    trusted = None if key is None else load_key(key)
    result = BomImport(
        status="malformed", file=target_label(name), size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        imported_at=datetime.now(timezone.utc).isoformat(),
    )
    try:
        text, document = _parse(data)
    except _Malformed as exc:
        result.problems = [str(exc)]
        return result
    result.problems = _schema_problems(text, document)
    if result.problems:
        return result

    if signature is not None and trusted is not None:
        result.signature = check_detached(data, signature, trusted)
    else:
        result.signature = check_embedded(document, trusted)
    result.status = result.signature.status
    reader = _Reader(document, result, _lines(text))
    reader.provenance()
    if result.status != "failed":
        reader.components()
    return result


# -- is it a CycloneDX document? ---------------------------------------------------------


class _Malformed(ValueError):
    pass


def _need_libraries() -> None:
    if not all(map(find_spec, ("cryptography", "cyclonedx", "jsonschema", "rfc8785"))):
        raise MissingLibrary('reading a BOM needs more libraries: pip install "aibom[sbom]"')


def _parse(data: bytes) -> tuple[str, dict[str, Any]]:
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            # Another reader may take the other one, and then checks something else.
            raise _Malformed("an object has the same name twice")
        return found

    def number(text: str) -> Any:
        raise _Malformed(f"{text} is not JSON")

    if len(data) > MAX_BOM_BYTES:
        raise _Malformed(f"the file is over {MAX_BOM_BYTES // 1024 ** 2} MB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _Malformed("the file is not UTF-8") from None
    if text.lstrip().startswith("<"):
        raise _Malformed("only CycloneDX JSON is read, not XML")
    try:
        document = json.loads(text, object_pairs_hook=once, parse_constant=number)
    except json.JSONDecodeError as exc:
        raise _Malformed(f"not valid JSON: line {exc.lineno}, column {exc.colno}") from None
    except RecursionError:
        raise _Malformed("nested too deeply") from None
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        spdx = isinstance(document, dict) and ("spdxVersion" in document or "@graph" in document)
        raise _Malformed("SPDX is not read yet, only CycloneDX" if spdx
                         else "not a CycloneDX document (no bomFormat)")
    if not isinstance(document.get("specVersion"), str):
        raise _Malformed("no specVersion")
    level: list[Any] = [document]
    for _ in range(MAX_DEPTH):
        level = [child for node in level if isinstance(node, dict | list)
                 for child in (node.values() if isinstance(node, dict) else node)]
        if not level:
            return text, document
    raise _Malformed("nested too deeply")


def _unique(validator: Any, wanted: bool, value: Any, schema: Any) -> Iterator[Any]:
    """`uniqueItems` in one pass; jsonschema compares each pair, which takes hours."""
    from jsonschema.exceptions import ValidationError

    if wanted and isinstance(value, list):
        seen = {json.dumps(item, sort_keys=True) for item in value}
        if len(seen) != len(value):
            yield ValidationError("has non-unique elements")


def _schema_errors(checker: Any, text: str, document: dict[str, Any]) -> Iterator[Any]:
    from jsonschema.validators import extend

    try:
        made = checker._validator
        fast = extend(type(made), {"uniqueItems": _unique})(
            made.schema, registry=made._registry, format_checker=made.format_checker)
    except (AttributeError, TypeError):  # another version of the library: slow, but the same
        return (error.data for error in checker.validate_str(text, all_errors=True) or ())
    errors: Iterator[Any] = fast.iter_errors(document)
    return errors


def _schema_problems(text: str, document: dict[str, Any]) -> list[str]:
    """Places and rules; the message of the library would quote the values."""
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    version = document["specVersion"]
    known = {item.to_version(): item for item in SchemaVersion}
    if version not in known or known[version] < SchemaVersion.V1_2:
        return ["specVersion: this version of CycloneDX is not supported"]
    try:
        errors = _schema_errors(JsonStrictValidator(known[version]), text, document)
        return [
            f"{_path(error.absolute_path)}: breaks the rule '{error.validator}'"
            for error in islice(errors, MAX_PROBLEMS)
        ]
    except RecursionError:
        return ["nested too deeply"]


def _path(parts: Any) -> str:
    text = ""
    for part in parts:
        text += f"[{part}]" if isinstance(part, int) else f".{_label(part)}"
    return text.lstrip(".") or "document"


def _label(name: object) -> str:
    """A name out of the document; anything can be in it."""
    text = redact_secrets(str(name)[:80])
    return "".join(c if c.isprintable() else "?" for c in text)


_BOM_REF = re.compile(r'"bom-ref"\s*:\s*("(?:[^"\\]|\\.)*")')


def _lines(text: str) -> dict[str, int]:
    """The line of each bom-ref, so that evidence leads to the component."""
    lines: dict[str, int] = {}
    line, position = 1, 0
    for match in _BOM_REF.finditer(text):
        line += text.count("\n", position, match.start())
        position = match.start()
        lines.setdefault(json.loads(match[1]), line)
    return lines


# -- reading -----------------------------------------------------------------------------


class _Node:
    """An object of the document that remembers which of its fields were read."""

    def __init__(self, value: Any, path: str, kind: str) -> None:
        self.value: dict[str, Any] = value if isinstance(value, dict) else {}
        self.path, self.kind = path, kind
        self.read: set[str] = set()

    def take(self, name: str) -> Any:
        self.read.add(name)
        return self.value.get(name)

    def text(self, name: str) -> str | None:
        value = self.take(name)
        return value if isinstance(value, str) and value else None

    def child(self, name: str) -> _Node:
        return _Node(self.take(name), f"{self.path}.{name}".lstrip("."),
                     f"{self.kind}.{name}".lstrip("."))

    def children(self, name: str) -> Iterator[_Node]:
        value = self.take(name)
        for index, item in enumerate(value if isinstance(value, list) else []):
            yield _Node(item, f"{self.path}.{name}[{index}]".lstrip("."),
                        f"{self.kind}.{name}[]".lstrip("."))


_NO_PLACE = "an inventory has no field for it"
#: Component types that become an entity; the rest is counted as lost.
_MODEL, _DATA, _APPLICATION = "machine-learning-model", "data", "application"
_LIBRARIES = {"library", "framework"}
_ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "conda": "conda", "golang": "Go", "cargo": "crates.io",
    "maven": "Maven", "gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet",
}


class _Reader:
    def __init__(self, document: dict[str, Any], result: BomImport, lines: dict[str, int]) -> None:
        self.root = _Node(document, "", "")
        self.result, self.lines = result, lines
        self.lost: dict[tuple[str, str], Loss] = {}
        self.entities: dict[str, Entity] = {}  # by bom-ref
        self.names: dict[str, str] = {}
        self.subject: str | None = None
        self.metadata = self.root.child("metadata")
        self.inventory = Inventory(metadata=ScanMetadata(
            tool_version=__version__, target=result.file))

    # -- losses --------------------------------------------------------------------------

    def lose(self, what: str, reason: str, path: str) -> None:
        key = (what, reason)
        if key not in self.lost and len(self.lost) >= MAX_LOSSES:
            key = ("other fields", "too many different ones to list")
        loss = self.lost.setdefault(key, Loss(what=key[0], reason=key[1], count=0))
        loss.count += 1
        if len(loss.examples) < 3:
            loss.examples.append(path)

    def rest(self, node: _Node, reason: str = _NO_PLACE) -> None:
        """Whatever of ``node`` was not read."""
        for name in node.value:
            if name not in node.read:
                label = _label(name)
                self.lose(f"{node.kind}.{label}".lstrip("."), reason,
                          f"{node.path}.{label}".lstrip("."))

    def expect(self, node: _Node, name: str, usual: str) -> None:
        """A field that says something only if it is not the usual value."""
        if node.take(name) not in (None, usual):
            self.lose(f"{node.kind}.{name}", _NO_PLACE, f"{node.path}.{name}")

    # -- who made it ---------------------------------------------------------------------

    def provenance(self) -> None:
        root, meta = self.root, self.metadata
        root.take("bomFormat")
        root.take("$schema")
        root.take("signature")  # reported on its own
        version = root.take("version")
        made = Provenance(
            spec_version=str(root.take("specVersion")),
            serial_number=_shown(root.text("serialNumber")),
            version=version if isinstance(version, int) else None,
            timestamp=_shown(meta.text("timestamp")),
            proven=self.result.status == "verified",
        )
        for phase in meta.children("lifecycles"):
            made.lifecycles.append(_shown(phase.text("phase") or phase.text("name")) or "?")
            self.rest(phase)
        for author in meta.children("authors"):
            made.authors.append(_shown(author.text("name")) or "?")
            author.take("bom-ref")
            self.rest(author, "contact data is not kept")
        made.tools = self._tools(meta)
        # `manufacture` is the older name of the field.
        for name in ("manufacturer", "manufacture", "supplier"):
            company = self._company(meta, name)
            if name == "supplier":
                made.supplier = company
            else:
                made.manufacturer = made.manufacturer or company
        subject = meta.child("component")
        if subject.value:
            self.subject = subject.text("bom-ref")
            parts = (subject.text("group"), subject.text("name"))
            made.subject = _shown("/".join(part for part in parts if part))
            number = _shown(subject.text("version"))
            made.subject = f"{made.subject}@{number}" if number else made.subject
            self.nested = list(subject.children("components"))
            self.rest(subject, "only the name and version of the subject are kept")
        else:
            self.nested = []
        self.rest(meta)
        self.result.provenance = made

    def _tools(self, meta: _Node) -> list[str]:
        value = meta.value.get("tools")
        if isinstance(value, dict):
            holder = meta.child("tools")
            found = [*holder.children("components"), *holder.children("services")]
            self.rest(holder)
        else:
            found = list(meta.children("tools"))
        names = []
        for tool in found:
            parts = (tool.text("name") or "?", tool.text("version"))
            names.append(_shown(" ".join(part for part in parts if part)) or "?")
            tool.take("bom-ref")
            self.expect(tool, "type", "application")
            self.rest(tool, "only the name and version of a tool are kept")
        return names

    def _company(self, node: _Node, name: str) -> str | None:
        company = node.child(name)
        found = _shown(company.text("name"))
        company.take("bom-ref")
        self.rest(company, "only the name of an organization is kept")
        return found

    # -- components ----------------------------------------------------------------------

    def components(self) -> None:
        stack = deque([*self.root.children("components"), *self.nested])
        flat: list[_Node] = []
        while stack:
            node = stack.popleft()
            flat.append(node)
            inner = list(node.children("components"))
            if inner:
                self.lose("components[].components", "its parts are kept, but not that they "
                          "belong to it", node.path)
            stack.extendleft(reversed(inner))
        for node in flat:
            node.kind = "components[]"  # a nested one has the same fields
            if (ref := node.text("bom-ref")) is not None:
                self.names[ref] = _full_name(node.value)
        for node in flat:
            self.result.components_read += 1
            self._component(node)
        for node in self.root.children("services"):
            self.result.services_read += 1
            self._service(node)
        self._dependencies()
        self.rest(self.root)
        assign_ids(self.inventory)
        self.result.inventory = self.inventory
        self.result.losses = sorted(
            self.lost.values(), key=lambda loss: (-loss.count, loss.what, loss.reason))

    def _component(self, node: _Node) -> None:
        kind = str(node.take("type"))
        properties, entries = _properties(node)
        purl = self._purl(node)
        made: Entity | None = None
        own = properties.get("aibom:kind")
        evidence = [self._evidence(node)]
        name = _full_name(node.value)
        common: dict[str, Any] = {"source_evidence": evidence, "detector_ids": [DETECTOR]}
        used = {"aibom:kind"} if own else set()
        if kind == _MODEL:
            made, used = self._model(node, name, purl, properties, common)
        elif kind == _DATA and own == "prompt":
            used |= {"aibom:prompt_kind"}
            made = Prompt(name=name, kind=properties.get("aibom:prompt_kind", "template"),
                          content_hash=self._hash(node, "SHA-256")[1], **common)
        elif kind == _DATA:
            hub = purl is not None and purl.type == "huggingface"
            used |= {"aibom:source"}
            made = Dataset(
                name=_purl_name(purl) if purl and hub else name,
                source="huggingface" if hub else properties.get("aibom:source"),
                license=self._license(node), author=self._company(node, "supplier"), **common)
        elif kind == _APPLICATION and own in {"agent", "tool"}:
            used |= {"aibom:framework"}
            framework = properties.get("aibom:framework")
            if own == "agent":
                made = Agent(name=name, framework=framework, **common)
            else:
                used |= {"aibom:tool_name"}
                made = Tool(name=name, framework=framework,
                            tool_name=properties.get("aibom:tool_name", name), **common)
        elif kind in _LIBRARIES:
            made = self._package(node, name, purl, common)
        if made is None:
            self.lose(f"components[type={_label(kind)}]",
                      "an inventory has no such kind of component", node.path)
            return
        node.read |= {"name", "group"}
        self._properties_lost(entries, used)
        if purl is not None and not _same_purl(purl, made):
            self.lose("components[].purl", "the inventory cannot express all of it",
                      f"{node.path}.purl")
        if purl is not None and _plain(name) not in {
            _plain(str(purl.name)), _plain(_purl_name(purl))
        }:
            self.lose("components[].name", "the package URL has another one",
                      f"{node.path}.name")
        self._version_lost(node, made)
        self.rest(node)
        self._add(node, made)

    def _model(
        self, node: _Node, name: str, purl: PackageURL | None, properties: dict[str, str],
        common: dict[str, Any],
    ) -> tuple[Model, set[str]]:
        hub = purl is not None and purl.type == "huggingface"
        version = (purl.version if purl and hub else None) or node.text("version") or \
            properties.get("aibom:revision")
        card = node.child("modelCard")
        parameters = card.child("modelParameters")
        datasets = []
        for item in parameters.children("datasets"):
            ref = item.text("ref")
            known = self.names.get(ref) if ref else item.text("name")
            self.expect(item, "type", "dataset")
            if known:
                datasets.append(known)
            else:
                self.lose(item.kind, "it names nothing in this document", item.path)
            self.rest(item)
        self.rest(parameters)
        card.take("bom-ref")
        own = {"aibom:provider"} if "aibom:provider" in properties else set()
        self._properties_lost(list(card.children("properties")), own)
        self.rest(card)
        pedigree = node.child("pedigree")
        bases = []
        for ancestor in pedigree.children("ancestors"):
            bases.append(_full_name(ancestor.value))
            self.expect(ancestor, "type", _MODEL)
            ancestor.read |= {"name", "group", "bom-ref"}
            self.rest(ancestor)
        self.rest(pedigree)
        model = Model(
            name=_purl_name(purl) if purl and hub else name,
            provider="huggingface" if hub else properties.get("aibom:provider"),
            revision=version, revision_pinned=is_commit(version),
            version_kind=revision_kind(version), digest=self._hash(node, "SHA-256")[1],
            license=self._license(node), author=self._company(node, "supplier"),
            datasets=datasets, base_models=bases, **common)
        return model, {"aibom:provider", "aibom:revision"}

    def _package(
        self, node: _Node, name: str, purl: PackageURL | None, common: dict[str, Any]
    ) -> Package:
        version = (purl.version if purl else None) or node.text("version")
        algorithm, digest = self._hash(node, None)
        return Package(
            name=_purl_name(purl) if purl else name,
            ecosystem=_ECOSYSTEMS.get(purl.type, purl.type) if purl else None,
            version=version, version_pinned=version is not None,
            license=self._license(node), producer=self._company(node, "supplier"),
            content_hash=digest, hash_algorithm=algorithm, **common)

    def _service(self, node: _Node) -> None:
        properties, entries = _properties(node)
        endpoints = node.take("endpoints") or []
        for index, _ in enumerate(endpoints[1:], start=1):
            self.lose("services[].endpoints", "only the first one is kept",
                      f"{node.path}.endpoints[{index}]")
        self._properties_lost(entries, {"aibom:service_kind"})
        endpoint = safe_endpoint(endpoints[0]) if endpoints else None
        if endpoints and endpoint != endpoints[0]:
            self.lose("services[].endpoints", "kept without login, query and fragment, and "
                      "only if it is an http address", f"{node.path}.endpoints[0]")
        made = Service(
            name=_full_name(node.value), endpoint=endpoint,
            kind=properties.get("aibom:service_kind", "other"),
            source_evidence=[self._evidence(node)], detector_ids=[DETECTOR])
        node.read |= {"name", "group", "bom-ref"}
        self.rest(node)
        self._add(node, made)

    def _add(self, node: _Node, made: Entity) -> None:
        kept = self.inventory.add_entity(made)
        if kept is not made:
            one, two = (str(getattr(e, "version", None) or getattr(e, "revision", None))
                        for e in (kept, made))
            self.lose(node.kind, "the inventory has one entry for each name; another version "
                      "of it is not kept" if one != two
                      else "listed more than once; kept as one", node.path)
        ref = node.value.get("bom-ref")
        if isinstance(ref, str):
            self.entities[ref] = kept

    # -- fields --------------------------------------------------------------------------

    def _evidence(self, node: _Node) -> Evidence:
        line = self.lines.get(str(node.value.get("bom-ref")), 1)
        return Evidence(
            file=self.result.file, line_start=line, line_end=line, snippet=node.path,
            matched_pattern=DETECTOR, detector_id=DETECTOR, kind="imported-bom")

    def _purl(self, node: _Node) -> PackageURL | None:
        from packageurl import PackageURL

        text = node.text("purl")
        if text is None:
            return None
        try:
            return PackageURL.from_string(text)
        except ValueError:
            self.lose("components[].purl", "not a valid package URL", f"{node.path}.purl")
            return None

    def _properties_lost(self, entries: list[_Node], used: set[str]) -> None:
        kept: set[str] = set()
        for entry in entries:
            name = str(entry.value.get("name"))
            if name not in used or name in kept:
                self.lose(f"{entry.kind[:-2]}[{_label(name)}]",
                          "one value is kept" if name in kept
                          else "an extra property, whose meaning is up to its author",
                          entry.path)
            kept.add(name)

    def _version_lost(self, node: _Node, made: Entity) -> None:
        """A version that the entity does not have, or that its purl contradicts."""
        stated = node.text("version")
        kept = getattr(made, "version", None) or getattr(made, "revision", None)
        if stated is not None and stated != kept:
            self.lose("components[].version", "the package URL has another one" if kept
                      else _NO_PLACE, f"{node.path}.version")

    def _hash(self, node: _Node, wanted: str | None) -> tuple[str | None, str | None]:
        """One digest: ``wanted``, or the strongest."""
        hashes = [(str(item.take("alg")), str(item.take("content")).lower(), item.path)
                  for item in node.children("hashes")]
        order = {name: rank for rank, name in enumerate(
            ("SHA-512", "SHA-384", "SHA-256", "SHA3-512", "SHA3-384", "SHA3-256"))}
        usable = sorted((h for h in hashes if wanted in (None, h[0])),
                        key=lambda h: order.get(h[0], 99))
        for algorithm, _, path in hashes:
            if not usable or path != usable[0][2]:
                self.lose(f"components[].hashes[{_label(algorithm)}]",
                          "one digest is kept for each component", path)
        return (usable[0][0], usable[0][1]) if usable else (None, None)

    def _license(self, node: _Node) -> str | None:
        """Of several, none is kept: whether all or one of them apply is not said."""
        found = []
        for item in node.children("licenses"):
            holder = item.child("license")
            found.append(item.text("expression") or holder.text("id") or holder.text("name"))
            for part in (item, holder):
                part.take("bom-ref")
                self.rest(part)
        if len(found) > 1:
            self.lose("components[].licenses", "how several licenses relate is not stated",
                      f"{node.path}.licenses")
            return None
        return found[0] if found else None

    # -- edges ---------------------------------------------------------------------------

    def _dependencies(self) -> None:
        known = {*self.names, *self.entities, self.subject}
        for node in self.root.children("dependencies"):
            ref = str(node.take("ref"))
            targets = node.take("dependsOn")
            source = self.entities.get(ref)
            if not targets and (targets is not None or "provides" not in node.value):
                self.lose("dependencies[] without entries",
                          "that a component depends on nothing is not kept", node.path)
            for index, target in enumerate(targets or []):
                other, path = self.entities.get(target), f"{node.path}.dependsOn[{index}]"
                if source is not None and other is not None and source is not other:
                    self.inventory.add_relationship(Relationship(
                        source_id=source.id, target_id=other.id,
                        relationship=RelationshipType.DEPENDS_ON,
                        source_evidence=[Evidence(
                            file=self.result.file, line_start=1, line_end=1, snippet=path,
                            matched_pattern=DETECTOR, detector_id=DETECTOR,
                            kind="imported-bom")]))
                    continue
                self.lose("dependencies[].dependsOn",
                          "it names a component that is not in the document"
                          if target not in known or ref not in known
                          else "what the subject itself uses" if ref == self.subject
                          else "one end of it was not kept", path)
            self.rest(node)


def _properties(node: _Node) -> tuple[dict[str, str], list[_Node]]:
    """Name to first value, and all of them."""
    entries = list(node.children("properties"))
    found: dict[str, str] = {}
    for item in entries:
        found.setdefault(str(item.value.get("name")), str(item.value.get("value", "")))
    return found, entries


def _full_name(value: dict[str, Any]) -> str:
    group, name = value.get("group"), str(value.get("name") or "?")
    return f"{group}/{name}" if group else name


def _purl_name(purl: PackageURL) -> str:
    separator = ":" if purl.type == "maven" else "/"
    return f"{purl.namespace}{separator}{purl.name}" if purl.namespace else str(purl.name)


def _plain(name: str) -> str:
    """Spellings of one name: case, and - _ . in Python packages."""
    return re.sub(r"[-_.:/]+", "-", name.lower())


def _same_purl(purl: PackageURL, made: Entity) -> bool:
    """Whether the entity still says everything that the package URL said."""
    if purl.qualifiers or purl.subpath:
        known = {"repository_type": "dataset"} if isinstance(made, Dataset) else {}
        if purl.subpath or purl.qualifiers != known:
            return False
    if purl.type == "huggingface":
        return isinstance(made, Model | Dataset)
    return isinstance(made, Package) and purl.type in _PURL_TYPES.values()


def _shown(value: str | None) -> str | None:
    return None if value is None else _label(value)
