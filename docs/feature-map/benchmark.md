# Benchmark

## Overview

Ground-truth labeled repositories (`benchmark/ground_truth*`) score detection
precision and recall, agent-security verdicts, and comparisons with other
tools. Published numbers in `benchmark/reports/` come from these evaluators.
`benchmark/paths/` scores impact paths and the changes between two revisions.
See [benchmark-methodology.md](../benchmark-methodology.md).

## Entry points

`python -m benchmark.evaluate`, `python -m benchmark.agent_security.evaluate`,
and `python -m benchmark.competitors.compare` (they need `benchmark/checkouts/`,
cloned per `benchmark/repos.yaml`). `python -m benchmark.paths.evaluate` and
`python -m benchmark.performance.measure` need nothing but checked-in files.

## Source

`benchmark/**`.

## Depends on

The scan pipeline and agent security. External checkouts (network) for full
runs.

## Normal paths

The evaluators load ground truth, scan the checkouts, and write
`benchmark/reports/*.json|md`.

## Error paths

A missing checkout is skipped and reported. Ground truth must validate against
`benchmark/schemas/ground-truth.schema.json`.

## Boundaries

The held-out set (`*_heldout`) must never be used to tune detectors.
A frozen report (`*-first-run.json`, `"frozen": true`) is never overwritten, and
a label in `benchmark/paths/` is not edited to agree with the scanner.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_benchmark.py tests/test_competitor_compare.py` | the evaluator logic and schema on bundled fixtures |
| `pytest tests/test_path_benchmark.py` | path scoring rules, labels that fit the code, and no step back from the frozen first run |
| a full benchmark run over `benchmark/checkouts` | the published numbers are reproducible. **Manual**: slow, and needs the clones |

## Expected results

The unit tests pass. A full run is NOT RUN unless a human ran it. Changing a
published report needs a human review.

## Evidence

pytest output. For a full run, the regenerated report diff.

## Known gaps / what usually breaks

Detector changes (including new relationships) can move the published numbers.
Rerun the benchmark before quoting them.

```json verify
{
  "id": "benchmark",
  "paths": [
    "benchmark/**"
  ],
  "tests": [
    "tests/test_benchmark.py",
    "tests/test_competitor_compare.py",
    "tests/test_path_benchmark.py"
  ],
  "smoke": [
    {
      "name": "path and change accuracy on the labeled cases",
      "cmd": ["{py}", "-m", "benchmark.paths.evaluate", "--out", "{out}/paths"],
      "expect_exit": 0,
      "expect_files": ["{out}/paths.json", "{out}/paths.md"]
    },
    {
      "name": "time and memory of a small project, and equal results with a cache",
      "cmd": ["{py}", "-m", "benchmark.performance.measure", "--units", "2", "--repeat", "1",
              "--out", "{out}/performance"],
      "expect_exit": 0,
      "expect_files": ["{out}/performance.json", "{out}/performance.md"]
    },
    {
      "name": "a frozen first run is not overwritten",
      "cmd": ["{py}", "-m", "benchmark.paths.evaluate", "--out", "benchmark/reports/paths-first-run"],
      "expect_exit": 2
    }
  ],
  "ui": [],
  "manual": [
    "Full benchmark run over benchmark/checkouts and review of the report diff (slow; needs the cloned repositories)."
  ]
}
```
