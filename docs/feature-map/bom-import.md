# BOM import

## Overview

Reads a CycloneDX document of somebody else, checks its signature, and reports what is lost.

## Entry points

- `aibom import-bom FILE [--key PEM] [--signature FILE] [-o FILE]`

## Source

`src/aibom/bom_import.py` (schema, entities, losses), `src/aibom/bom_signature.py`.

## Depends on

The inventory and its ids. The `sbom` extra: `cyclonedx-python-lib`, `cryptography`, `rfc8785`.

## Normal paths

`verified` with the key of the publisher; `unsigned` or `not_verified` without: exit code 0.

## Error paths

- Malformed, unusable key, missing extra: 2. Problems name the place, never the value.
- A wrong signature, or `--key` without `verified`: 1, and a wrong one imports nothing.

## Boundaries

- A key inside of the document is never trust. `excludes` is never `verified`.
- The key decides which algorithms are possible, not the document.
- An object with the same name twice is refused, as readers differ in which one they take.
- A field that is neither kept nor listed under `losses` is a bug.

## How to verify

`pytest tests/test_bom_import.py`; the smoke checks below.

## Expected results

All pass.

## Evidence

pytest output, and the JSON of the smoke check.

## Known gaps / what usually breaks

A new field that the reader takes must be kept or lost:
`test_nothing_is_dropped_in_silence`. `tests/fixtures/jsf` has signatures of the reference
implementation; do not make them again with our own code.

```json verify
{
  "id": "bom-import",
  "paths": ["src/aibom/bom_import.py", "src/aibom/bom_signature.py", "examples/bom-import/**",
            "tests/fixtures/jsf/**"],
  "tests": ["tests/test_bom_import.py"],
  "smoke": [
    {
      "name": "a signed BOM is verified with the key of its publisher",
      "cmd": ["{py}", "-m", "aibom.cli", "import-bom", "examples/bom-import/vendor.cdx.json",
              "--key", "examples/bom-import/vendor.pub.pem", "-o", "{out}/imported.json"],
      "expect_exit": 0,
      "expect_output": "verified",
      "expect_files": ["{out}/imported.json"]
    },
    {
      "name": "a changed BOM fails",
      "cmd": ["{py}", "-m", "aibom.cli", "import-bom", "examples/bom-import/changed.cdx.json"],
      "expect_exit": 1,
      "expect_output": "failed"
    }
  ],
  "ui": [],
  "manual": ["A signature made by cosign or cyclonedx-cli."]
}
```
