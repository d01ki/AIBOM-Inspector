# The BOM of somebody else

`aibom import-bom` reads a CycloneDX document (JSON, 1.2 to 1.7) that somebody else made. It
says whether the document is valid, whether a signature proves who made it, what it states,
and what an inventory has no place for. Nothing is fetched, and nothing in it is executed.

```bash
pip install "aibom[sbom]"
aibom import-bom vendor.cdx.json --key vendor.pub.pem -o imported.json
```

[An example](../examples/bom-import/README.md) has the same content in each of these states.

## Valid, and signed by whom

| Status | Meaning | Exit code |
|---|---|---|
| `malformed` | not JSON, or it breaks the CycloneDX schema; each place and rule is listed | 2 |
| `unsigned` | valid, without a signature | 0 |
| `not_verified` | signed, but nothing was proven; the reason is given | 0 |
| `failed` | the signature does not match the content, so nothing is imported | 1 |
| `verified` | made with the key that you gave, over the whole document | 0 |

With `--key`, everything but `verified` exits with 1, so a signature that somebody removed is
noticed.

- **Get the key from the publisher, not from the document.** A key inside of a document fits
  whoever wrote it last. Without `--key` the result is `not_verified` at best.
- Signatures in the document (JSF): RSA, ECDSA and EdDSA, also several and chains. One that
  the given key made is enough, and `signatures` has their number.
- `--signature FILE` takes one of its own over the exact file, as `cosign sign-blob --key` and
  `openssl dgst -sha256 -sign` make it: RSA (PKCS #1 v1.5), ECDSA or Ed25519, as base64 or plain.
- `excludes` names parts that are not signed, and is not signed itself. Such a document is
  `not_verified`.
- Not checked: certificates and their validity, signatures of single components, shared
  secrets (`HS256`), Sigstore bundles and transparency logs, in-toto and SLSA attestations.

A signature proves who made the statements. It does not prove that they are true.

## What is kept

| In the document | In the inventory |
|---|---|
| `machine-learning-model`, `data` | model with version, license, datasets and base models; dataset |
| `library`, `framework` | package with version, license, supplier and one digest |
| `services` | service with its first endpoint |
| `dependencies` | `depends_on` |
| who, when, with which tool, lifecycle | `provenance`, apart from the inventory |

The ids are those of a scan, so that the same component has the same id in both. Each entity
leads to its place: `snippet` is the path in the document, and the line is that of its
`bom-ref` (line 1 if it has none).

Everything else is listed under `losses`, with a reason, a count and up to three places, but
without its values. Look at it before you rely on the import. Examples: containers and other
kinds of components, `vulnerabilities`, a second version of a package (an inventory has one
entry for each name), several licenses whose relation is not stated, digests after the first
one, mail addresses, and properties that only their author can interpret.

The output is not the JSON of `aibom scan -o`, and `aibom store push` refuses it: a statement
of a vendor must not pass for a scan.

## Limits

20 MB. XML and SPDX are not read; convert them to CycloneDX JSON first.
