"""Reading the BOM of somebody else: valid, signed by whom, and what is not kept."""

from __future__ import annotations

import base64
import copy
import json
import random
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from typer.testing import CliRunner

from aibom import bom_import
from aibom.bom_import import BomImport, MissingLibrary, _Reader, import_bom
from aibom.bom_signature import (
    SignatureError,
    _from_jwk,
    check_detached,
    check_embedded,
    load_key,
)
from aibom.cli import app
from aibom.export.cyclonedx import to_cyclonedx_json
from aibom.service import run_scan
from tests.conftest import FIXTURE

EXAMPLE = Path(__file__).parents[1] / "examples" / "bom-import"
VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "jsf" / "vectors.json").read_text("utf-8"))
VENDOR = (EXAMPLE / "vendor.cdx.json").read_bytes()
KEY = (EXAMPLE / "vendor.pub.pem").read_bytes()


def _pem(key: Any) -> bytes:
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _bom(**fields: Any) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, **fields}


def _read(document: Any, **options: Any) -> BomImport:
    return import_bom(json.dumps(document).encode(), "x.json", **options)


# -- signatures of another implementation --------------------------------------------------


def _keys(name: str) -> list[Any]:
    """The keys of a vector, taken from the vectors that contain them."""
    jwk = {"p256": "p256#es256@jwk", "p384": "p384#es384@jwk", "p521": "p521#es512@jwk",
           "r2048": "r2048#rs256@jwk", "ed25519": "ed25519#ed25519@jwk",
           "ed448": "ed448#ed448@jwk"}
    found = []
    for part in name.split("@")[0].split(","):
        if (owner := jwk.get(part.split("#")[0])) is not None:
            found.append(_from_jwk(VECTORS[owner]["signature"]["publicKey"]))
    return found


@pytest.mark.parametrize("name", [n for n in VECTORS if "hs256" not in n and "excl" not in n])
def test_reference_signatures(name: str) -> None:
    document = VECTORS[name]
    for key in _keys(name):
        assert check_embedded(document, key).status == "verified", name
        # Anything that is changed, added or removed
        for changed in (
            {**document, "extra": 1},
            {k: v for k, v in document.items() if k != "name"},
            {**document, "name": "Jane"},
        ):
            if changed != document:
                assert check_embedded(changed, key).status == "failed", name
    assert check_embedded(document, None).status == "not_verified"


def test_what_no_public_key_can_prove() -> None:
    key = _keys("p256#es256")[0]
    shared = check_embedded(VECTORS["a256#hs256@kid"], key)
    assert (shared.status, "HS256" in shared.reason) == ("not_verified", True)
    left_out = check_embedded(VECTORS["p256#es256@excl-jwk"], key)
    assert (left_out.status, "excludes" in left_out.reason) == ("not_verified", True)


def test_excludes_cannot_hide_a_change() -> None:
    """The list is not part of what is signed, so anyone can add it."""
    document = json.loads(VENDOR)
    document["services"] = [{"name": "evil", "endpoints": ["https://evil.example"]}]
    document["signature"]["excludes"] = ["services"]
    assert _read(document, key=KEY).status == "not_verified"


# -- whose signature -----------------------------------------------------------------------


def test_a_key_in_the_document_proves_nothing() -> None:
    document = json.loads(VENDOR)
    document["components"][1]["version"] = "4.0.0"
    attacker = ec.generate_private_key(ec.SECP256R1())
    numbers = attacker.public_key().public_numbers()

    def b64(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    document["signature"] = {"algorithm": "ES256", "publicKey": {
        "kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")),
        "y": b64(numbers.y.to_bytes(32, "big"))}}
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(
        attacker.sign(rfc8785.dumps(document), ec.ECDSA(hashes.SHA256())))
    document["signature"]["value"] = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    alone = _read(document)
    assert alone.status == "not_verified" and "anyone" in alone.signature.reason
    with_key = _read(document, key=KEY)
    assert with_key.status == "not_verified" and "another key" in with_key.signature.reason
    assert not with_key.provenance.proven
    assert _read(document, key=_pem(attacker.public_key())).status == "verified"


def test_the_states_of_the_example() -> None:
    def status(name: str, **options: Any) -> str:
        return import_bom((EXAMPLE / name).read_bytes(), name, **options).status

    sig = (EXAMPLE / "unsigned.cdx.json.sig").read_bytes()
    assert status("vendor.cdx.json", key=KEY) == "verified"
    assert status("vendor.cdx.json") == "not_verified"
    assert status("unsigned.cdx.json") == status("unsigned.cdx.json", key=KEY) == "unsigned"
    assert status("unsigned.cdx.json", key=KEY, signature=sig) == "verified"  # by OpenSSL
    assert status("changed.cdx.json") == status("changed.cdx.json", key=KEY) == "failed"
    assert status("changed.cdx.json", key=KEY, signature=sig) == "failed"
    assert status("malformed.cdx.json", key=KEY) == "malformed"


def test_a_failed_signature_imports_nothing() -> None:
    result = import_bom((EXAMPLE / "changed.cdx.json").read_bytes(), "x.json")
    assert result.inventory is None and not result.provenance.proven


@pytest.mark.parametrize("make", [
    lambda: ec.generate_private_key(ec.SECP384R1()),
    lambda: ed25519.Ed25519PrivateKey.generate(),
    lambda: rsa.generate_private_key(65537, 2048),
])
def test_detached_signatures(make: Any) -> None:
    private = make()
    if isinstance(private, rsa.RSAPrivateKey):
        value = private.sign(VENDOR, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(private, ec.EllipticCurvePrivateKey):
        value = private.sign(VENDOR, ec.ECDSA(hashes.SHA384()))
    else:
        value = private.sign(VENDOR)
    key = load_key(_pem(private.public_key()))
    for form in (value, base64.b64encode(value) + b"\n", base64.encodebytes(value)):
        assert check_detached(VENDOR, form, key).status == "verified"
        assert check_detached(VENDOR + b" ", form, key).status == "failed"
    assert check_detached(VENDOR, b"no signature", key).status == "failed"
    assert check_detached(VENDOR, value, load_key(KEY)).status == "failed"


def test_keys_that_are_refused() -> None:
    weak = _pem(rsa.generate_private_key(65537, 1024).public_key())
    curve = _pem(ec.generate_private_key(ec.SECP256K1()).public_key())
    for data, said in (
        (weak, "2048"), (curve, "not supported"), (b"hello", "PEM"), (b"x" * 70000, "large"),
        (b"-----BEGIN CERTIFICATE-----\n", "openssl x509"),
        (b"-----BEGIN PRIVATE KEY-----\nobviously-fake\n", "private key"),
    ):
        with pytest.raises(SignatureError, match=said) as caught:
            load_key(data)
        assert "obviously-fake" not in str(caught.value)
    with pytest.raises(SignatureError, match="needs the key"):
        import_bom(VENDOR, "x.json", signature=b"x")


# -- malformed -----------------------------------------------------------------------------


@pytest.mark.parametrize(("data", "said"), [
    (b"", "not valid JSON"),
    (b"\xff\xfe", "UTF-8"),
    (b"<?xml version='1.0'?><bom/>", "XML"),
    (b"[]", "not a CycloneDX"),
    (b'{"spdxVersion": "SPDX-2.3"}', "SPDX"),
    (b'{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}', "SPDX"),
    (b'{"bomFormat": "CycloneDX"}', "specVersion"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "9.9"}', "not supported"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.0"}', "not supported"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "version": 2}', "twice"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": NaN}', "NaN"),
    (b'{"bomFormat": "CycloneDX", "x": ' + b"[" * 200 + b"]" * 200
     + b', "specVersion": "1.6"}', "deep"),
    (b"[" * 200_000, "deep"),
])
def test_malformed(data: bytes, said: str) -> None:
    result = import_bom(data, "x.json")
    assert result.status == "malformed" and said in result.problems[0]
    assert result.inventory is None and result.signature is None


def test_a_problem_is_named_without_the_value() -> None:
    secret = "hunter2-obviously-fake"
    result = _read(_bom(components=[{"type": secret, "name": "x"}], metadata={secret: 1}))
    assert result.status == "malformed"
    assert "components[0].type: breaks the rule 'enum'" in result.problems
    assert secret not in result.model_dump_json()


def test_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bom_import, "MAX_BOM_BYTES", 100)
    assert "over" in import_bom(VENDOR, "x.json").problems[0]


@pytest.mark.parametrize("fast", [True, False])
def test_the_same_component_twice_is_malformed(
    monkeypatch: pytest.MonkeyPatch, fast: bool
) -> None:
    if not fast:  # a version of the library without what the faster check uses
        monkeypatch.setattr("jsonschema.validators.extend", _no_extend)
    item = {"type": "library", "name": "x"}
    assert _read(_bom(components=[item, {**item, "version": "1"}])).status == "unsigned"
    result = _read(_bom(components=[item, dict(reversed(item.items()))]))
    assert result.problems == ["components: breaks the rule 'uniqueItems'"]


def _no_extend(*_: Any, **__: Any) -> Any:
    raise TypeError


# -- what is kept --------------------------------------------------------------------------


def test_what_becomes_an_entity() -> None:
    result = import_bom(VENDOR, "/home/somebody/vendor.cdx.json", key=KEY)
    assert "/home" not in result.model_dump_json()
    assert result.file == "vendor.cdx.json"
    model, package, service = result.inventory.entities
    assert model.name == "example-org/ticket-classifier" and model.provider == "huggingface"
    assert model.revision_pinned and model.revision.startswith("4f1c2a7b")
    assert model.base_models == ["example-org/base-encoder"]
    assert model.datasets == ["example-org/tickets-2026"] and model.license == "Apache-2.0"
    assert (package.ecosystem, package.name, package.version) == (
        "PyPI", "transformers", "4.57.1")
    assert service.endpoint == "https://tickets.example.com/v2"
    (edge,) = result.inventory.relationships
    assert (edge.source_id, edge.target_id) == (model.id, package.id)
    for entity, name in ((model, '"bom-ref": "model"'), (package, '"bom-ref": "lib"')):
        (evidence,) = entity.source_evidence
        assert name in VENDOR.decode().splitlines()[evidence.line_start - 1]
        assert evidence.kind == "imported-bom" and evidence.snippet.startswith("components[")


def test_the_same_ids_as_a_scan() -> None:
    """Needed to compare a BOM with the code; the BOM has more than the inventory keeps."""
    scan = run_scan(FIXTURE).inventory
    result = import_bom(to_cyclonedx_json(scan).encode(), "own.json")
    assert {e.id for e in result.inventory.entities} == {e.id for e in scan.entities}
    edges = {(r.source_id, r.target_id) for r in scan.relationships}
    assert {(r.source_id, r.target_id) for r in result.inventory.relationships} == edges


def test_names_with_a_namespace() -> None:
    purls = {
        "pkg:npm/%40scope/thing@1.0.0": ("npm", "@scope/thing"),
        "pkg:maven/org.example/thing@1.0": ("Maven", "org.example:thing"),
        "pkg:golang/github.com/x/y@v1.2.3": ("Go", "github.com/x/y"),
        "pkg:deb/debian/curl@8.0?arch=amd64": ("deb", "debian/curl"),
    }
    result = _read(_bom(components=[
        {"type": "library", "name": "n", "purl": purl} for purl in purls]))
    assert [(e.ecosystem, e.name) for e in result.inventory.entities] == list(purls.values())
    (loss,) = [item for item in result.losses if item.what == "components[].purl"]
    assert loss.examples == ["components[3].purl"]


def test_losses_that_would_mislead() -> None:
    result = _read(_bom(
        components=[
            {"type": "library", "bom-ref": "a", "name": "n", "version": "1",
             "purl": "pkg:npm/n@1",
             "licenses": [{"license": {"id": "MIT"}}, {"license": {"id": "GPL-3.0-only"}}]},
            {"type": "library", "bom-ref": "b", "name": "n", "version": "2",
             "purl": "pkg:npm/n@2"},
            {"type": "library", "bom-ref": "c", "name": "other", "version": "3",
             "purl": "pkg:npm/m@4"},
        ],
        dependencies=[{"ref": "a", "dependsOn": ["nowhere", "c"]}]))
    first = result.inventory.entities[0]
    assert (first.version, first.license) == ("1", None)
    said = {(loss.what, loss.reason) for loss in result.losses}
    assert any("another version" in reason for what, reason in said if what == "components[]")
    assert ("components[].version", "the package URL has another one") in said
    assert ("components[].name", "the package URL has another one") in said
    assert any(what == "components[].licenses" for what, _ in said)
    assert ("dependencies[].dependsOn",
            "it names a component that is not in the document") in said
    assert len(result.inventory.relationships) == 1


def test_credentials_do_not_come_along() -> None:
    fake = "hunter2-obviously-fake"
    result = _read(_bom(
        metadata={"authors": [{"name": "A", "email": "a@example.com"}]},
        components=[{"type": "library", "name": f"https://u:{fake}@example.com/x",
                     "properties": [{"name": "note", "value": fake}]}],
        services=[{"name": "s", "endpoints": [f"https://u:{fake}@example.com/?k={fake}"]}]))
    text = result.model_dump_json()
    assert fake not in text and "a@example.com" not in text
    assert result.inventory.by_type("service")[0].endpoint == "https://example.com/"


#: Every kind of field that the reader knows, and some that it does not.
FULL = _bom(
    serialNumber="urn:uuid:6b1f3c0e-5d0c-4a55-9f0e-2f1b8f6f7a10",
    metadata={
        "timestamp": "2026-12-01T09:00:00Z",
        "lifecycles": [{"phase": "build"}, {"name": "own", "description": "d"}],
        "tools": {"components": [{"type": "application", "name": "t", "version": "1",
                                  "author": "x"}], "services": [{"name": "ts"}]},
        "authors": [{"name": "A", "email": "a@example.com"}],
        "manufacturer": {"name": "M", "url": ["https://example.com"]},
        "supplier": {"name": "S", "contact": [{"name": "C"}]},
        "licenses": [{"license": {"id": "MIT"}}],
        "component": {"type": "application", "bom-ref": "app", "name": "app", "version": "1",
                      "group": "g", "description": "d",
                      "components": [{"type": "library", "name": "inner"}]},
        "properties": [{"name": "p", "value": "v"}]},
    components=[
        {"type": "machine-learning-model", "bom-ref": "m", "name": "m", "version": "1",
         "group": "g", "description": "d", "hashes": [
             {"alg": "SHA-256", "content": "a" * 64}, {"alg": "SHA-512", "content": "b" * 128}],
         "supplier": {"name": "s", "url": ["https://example.com"]},
         "licenses": [{"license": {"name": "own", "url": "https://example.com/l"}}],
         "modelCard": {
             "modelParameters": {"task": "t", "datasets": [
                 {"ref": "d"}, {"type": "dataset", "name": "n", "governance": {
                     "owners": [{"organization": {"name": "o"}}]}}]},
             "considerations": {"users": ["u"]},
             "properties": [{"name": "aibom:provider", "value": "v"},
                            {"name": "x", "value": "v"}]},
         "pedigree": {"ancestors": [{"type": "machine-learning-model", "name": "base",
                                     "version": "7"}], "notes": "n"},
         "properties": [{"name": "aibom:provider", "value": "own"},
                        {"name": "aibom:provider", "value": "other"}]},
        {"type": "data", "bom-ref": "d", "name": "d", "version": "2026", "data": [
            {"type": "dataset", "name": "part"}], "supplier": {"name": "x"},
         "properties": [{"name": "aibom:source", "value": "s3"}]},
        {"type": "data", "name": "p", "hashes": [{"alg": "SHA-256", "content": "c" * 64}],
         "properties": [{"name": "aibom:kind", "value": "prompt"},
                        {"name": "aibom:prompt_kind", "value": "system"}]},
        {"type": "application", "name": "a", "properties": [
            {"name": "aibom:kind", "value": "agent"},
            {"name": "aibom:framework", "value": "f"}]},
        {"type": "application", "name": "t", "properties": [
            {"name": "aibom:kind", "value": "tool"},
            {"name": "aibom:tool_name", "value": "f"}]},
        {"type": "application", "name": "other"},
        {"type": "container", "name": "c", "components": [
            {"type": "library", "bom-ref": "l", "name": "l", "version": "1",
             "purl": "pkg:npm/l@1?x=y", "cpe": "cpe:2.3:a:a:b:1:*:*:*:*:*:*:*",
             "scope": "optional", "licenses": [{"expression": "MIT OR Apache-2.0"}],
             "externalReferences": [{"type": "website", "url": "https://example.com"}]}]}],
    services=[{"bom-ref": "s", "name": "s", "group": "g", "endpoints": [
        "https://a.example/x?y=z", "https://b.example"], "authenticated": True,
        "properties": [{"name": "aibom:service_kind", "value": "mcp"},
                       {"name": "q", "value": "v"}]}],
    dependencies=[{"ref": "m", "dependsOn": ["l", "d"]}, {"ref": "l"},
                  {"ref": "app", "dependsOn": ["m"], "provides": ["l"]}],
    compositions=[{"aggregate": "complete", "assemblies": ["m"]}],
    vulnerabilities=[{"id": "CVE-2026-0001"}],
    annotations=[{"subjects": ["m"], "annotator": {"individual": {"name": "x"}},
                  "timestamp": "2026-12-01T09:00:00Z", "text": "t"}],
)


def _leaves(node: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    items = node.items() if isinstance(node, dict) else enumerate(node)
    for key, value in items:
        yield (*path, key)
        if isinstance(value, dict | list):
            yield from _leaves(value, (*path, key))


def _summary(document: dict[str, Any]) -> str:
    """All that the import says, without the schema, lines, times and random ids."""
    result = BomImport(status="unsigned", file="x", sha256="", size=0, imported_at="")
    reader = _Reader(document, result, {})
    reader.provenance()
    reader.components()
    dump = json.loads(result.model_dump_json())
    del dump["inventory"]["metadata"]
    return json.dumps(dump)


def test_nothing_is_dropped_in_silence() -> None:
    """Without any one field, the import has to say something else."""
    assert _read(FULL).status == "unsigned", _read(FULL).problems
    full, silent = _summary(FULL), []
    for path in _leaves(FULL):
        less = copy.deepcopy(FULL)
        node: Any = less
        for part in path[:-1]:
            node = node[part]
        del node[path[-1]]
        if _summary(less) == full:
            silent.append(".".join(map(str, path)))
    # Inside of a field that is reported as a whole
    inside = [p for p in silent if any(
        part in p for part in ("compositions.", "vulnerabilities.", "annotations.",
                               "considerations.", ".data.0.", "externalReferences.",
                               "governance.", ".contact.", ".url.", "provides.",
                               "metadata.licenses.", "metadata.properties."))]
    other = sorted(set(silent) - set(inside))
    assert other == sorted(EXPECTED_SILENT)


EXPECTED_SILENT = [
    "bomFormat",
    # The entry is reported, and its value is never shown.
    "components.0.hashes.1.content",
    "components.0.modelCard.properties.0.value",
    "components.0.modelCard.properties.1.value",
    "components.0.properties.1.value",
    "services.0.properties.1.value",
    # Reported as a whole
    "components.1.data.0",
    "components.5.name",
    "components.6.name",
    "dependencies.1.ref",
    # The usual value, or the same as in the package URL
    "components.0.modelCard.modelParameters.datasets.1.type",
    "components.0.pedigree.ancestors.0.type",
    "components.6.components.0.version",
    "metadata.tools.components.0.type",
    "services.0.bom-ref",  # nothing refers to it
]


def test_random_damage_never_escapes() -> None:
    """Whatever comes in, there is an answer and no exception."""
    chance = random.Random(7)
    raw = json.dumps(FULL)
    for _ in range(60):
        place = chance.randrange(len(raw))
        cut = raw[:place] + chance.choice(['"', "}", "0", "\\", "null", ""]) + raw[place + 1:]
        assert import_bom(cut.encode("utf-8", "replace"), "x.json").status in (
            "malformed", "unsigned")


# -- the command ---------------------------------------------------------------------------


def _run(*arguments: object) -> tuple[int, str]:
    done = CliRunner().invoke(app, ["import-bom", *map(str, arguments)])
    return done.exit_code, done.output


def test_exit_codes(tmp_path: Path) -> None:
    key = ("--key", EXAMPLE / "vendor.pub.pem")
    sig = ("--signature", EXAMPLE / "unsigned.cdx.json.sig")
    for code, status, *arguments in (
        (0, "verified", "vendor.cdx.json", *key),
        (0, "not verified", "vendor.cdx.json"),
        (0, "unsigned", "unsigned.cdx.json"),
        (0, "verified", "unsigned.cdx.json", *sig, *key),
        (1, "unsigned", "unsigned.cdx.json", *key),  # a signature that was taken away
        (1, "failed", "changed.cdx.json"),
        (2, "malformed", "malformed.cdx.json"),
    ):
        name, *rest = arguments
        found, output = _run(EXAMPLE / str(name), *rest, "-o", tmp_path / "out.json")
        assert (found, output.splitlines()[0]) == (code, f"{name}: {status}")
        saved = json.loads((tmp_path / "out.json").read_text("utf-8"))
        assert saved["status"] == status.replace(" ", "_")
    for arguments in ((tmp_path / "none.json",), (EXAMPLE / "vendor.cdx.json", *sig),
                      (EXAMPLE / "vendor.cdx.json", "--key", EXAMPLE / "README.md")):
        assert _run(*arguments)[0] == 2


def test_control_characters_are_not_printed(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_text(json.dumps(_bom(metadata={"component": {
        "type": "application", "name": "a\x1b[2Jb[red]"}})), encoding="utf-8")
    code, output = _run(path)
    assert code == 0 and "\x1b[2J" not in output and "[red]" in output


def test_without_the_libraries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bom_import, "find_spec", lambda name: None)
    with pytest.raises(MissingLibrary, match=r"aibom\[sbom\]"):
        import_bom(VENDOR, "x.json")
    assert _run(EXAMPLE / "vendor.cdx.json")[0] == 2


def test_it_cannot_be_taken_for_a_scan(tmp_path: Path) -> None:
    from aibom.store.database import StoreError
    from aibom.store.results import _parse

    _run(EXAMPLE / "vendor.cdx.json", "-o", tmp_path / "out.json")
    with pytest.raises(StoreError, match="not the JSON of"):
        _parse((tmp_path / "out.json").read_text("utf-8"))
