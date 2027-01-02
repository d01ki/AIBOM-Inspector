# Scan pipeline

## Overview

`run_scan` (`src/aibom/service.py`) is the one pipeline the CLI, the API, and
the UI share. It collects files, parses Python and JS/TS once into a
`ProjectIndex`, runs the detectors, then the manifest, lockfile, and component
linkers, normalizes the inventory, applies the production policy view, and
evaluates the deterministic risk rules and score. It reads the scanned code but
**never imports or executes it**.

## Entry points

- CLI: `aibom scan <path|url> [-o inv.json] [--fail-on SEV] [--min-confidence F]
  [--disable-detector ID] [--ignore-rule RULE] [--fail-on-incomplete]
  [--no-config]`; with no target on
  a TTY it shows a guided menu.
- API: `POST /api/scan` (via the cloner), `POST /api/demo`.
- Library: `aibom.service.run_scan(path, ...)`.

## Source

`src/aibom/service.py`, `cli.py`, `config.py`, `coverage.py`, `identity.py`,
`model_facts.py`, `prompts.py`, `policy.py`, `inventory.py`,
`tools.py`, `exposure.py`, `impact.py`, `spdx.py`, `collectors/repo.py`,
`collectors/walk.py` (the one repository walk every collector shares),
`cache.py` and `collectors/incremental.py` (results kept for `--cache-dir`),
`collectors/base.py`, `detectors/**`, `models/**`, `risk/**`.

## Depends on

Nothing upstream. Every other feature consumes its `ScanResult`.

## Normal paths

- Python and TS fixtures produce models, prompts, agents, tools, and services,
  each with `file:line` evidence.
- An untrusted source that reaches a system prompt produces an exposure path.
  A bound tool that reaches an operation produces an impact path when untrusted
  text gets to its agent: in the instructions (AIBOM-IMPACT-001), as a remote
  user's message (002), or as external content (003).
- `aibom.toml` / `[tool.aibom]` in a *local* target supplies defaults, and
  explicit flags override them.

## Error paths

- Missing target: exit 2 with `error: target does not exist`.
- A file that fails to parse falls back to the legacy regex detector and is
  counted in `stats.parse_errors`. The CLI, the HTML report and the API name
  it, and `--fail-on-incomplete` exits 1 for a production file.
- A URL target never contributes config, so a scanned third-party repo
  cannot silence its own findings.

## Boundaries

- `--cache-dir` must not change a result. What a cached result depends on is in
  its key (`collectors/incremental.py`); a detector that looks at anything else,
  such as another file it does not import, needs that added there.
- Files over the size cap are skipped and listed in `stats.skipped_files`.
  Ignored directories (`node_modules`,
  `.venv`, …) are not walked.
- `--min-confidence 1.0` drops nearly everything, along with the dangling
  edges.
- `stats.coverage` counts each source file once per feature (component
  detection, path analysis) and language. A language with no path analysis is
  `unsupported` with a null ratio, shown as N/A; its failed count equals the
  incomplete gate's.
- Test, example, and docs contexts stay in the inventory but are excluded
  from findings and the graph.

## How to verify

| Check | Proves |
|---|---|
| detector, collector, and risk tests (listed below) | detection precision and recall on the fixtures, the rule mapping, and the score |
| `aibom scan tests/fixtures/vulnerable-ai-app -q -o …` | the end-to-end CLI writes an inventory (exit 0) |
| `aibom scan … --fail-on high` | the CI gate exits 1 on high findings |
| `pytest tests/test_scan_cache.py` | a cached scan equals a full one after each kind of change |
| `aibom scan tests/fixtures/does-not-exist` | a clean error and exit 2, not a traceback |

## Expected results

Exit codes 0 / 1 / 2 as above. `inv.json` lists entities with
`source_evidence`, and `stats.files_scanned > 0`.

## Evidence

Command lines, exit codes, stdout and stderr logs, and `inv.json`.

## Known gaps / what usually breaks

- Precision regressions show up in `tests/test_precision.py` and
  `tests/test_corpus_regressions.py` before anywhere else.
- `tests/test_silent_misses.py` holds programs that used to be reported clean
  because the scanner had not understood them, each with a negative twin. Add
  the next one there.
- "Has a `revision=`" taken for "is fixed": `revision="main"` passed TDR-002, and
  one pinned call hid an unpinned one of the same model. The verdict is the
  weakest over `Model.references` (`test_one_pinned_call_does_not_pin_the_other`).
- An id with a line number in it used for matching: moving an agent by two lines
  was one component added and one removed, and the BOM "changed". Match by
  `identity.logical_keys` (`test_moving_an_agent_is_not_drift`).
- One model name at two providers was merged into one component, under the
  provider seen first (`test_same_name_from_two_providers_is_two_assets`).
- A new language or detector: add it to `coverage.py`, or its files are missing
  from the coverage table.
- Reachability is bounded. `unknown` does not mean unreachable.
- What is "in the repository". The code, manifest and lockfile collectors
  each walked the tree with their own ignore list, so a `package.json` under
  `.next/` or `.vscode/` became a dependency while the code walk skipped it;
  and only the code walk refused links out of the root, while all three
  followed a *directory* link (a symlink, or a Windows junction, which
  `Path.is_symlink()` does not report): a local scan of an untrusted checkout
  read files outside it. `collectors/walk.py` is now the only walk: it prunes
  ignored directories instead of filtering after descending into them, never
  follows a directory link, and drops file links that resolve outside the
  root (`tests/test_walk.py`; the junction case runs on Windows, the symlink
  cases on Linux CI). Server clones were never exposed: git runs with
  `core.symlinks=false`.
- A cached scan that knows less than a full one. With only the changed files in
  the `ProjectIndex`, a name that two files share looked unique, and an import
  was followed that a full scan leaves alone
  (`test_a_partial_analysis_still_knows_that_a_name_is_ambiguous`).
- A damaged cache entry `{}` read as "nothing found in this file". Entries have a
  checksum (`test_a_damaged_entry_is_analyzed_again`).
- Scan time. A repository of generated JSX (gemini-chatbot's 30 KB
  `icons.tsx`) took 16 s, and doubled per component: every `(` was tried as an
  arrow parameter list that ran past its `)`. The parser now tries only a `(`
  whose matching `)` is followed by `=>` or `:`
  (`test_repeated_jsx_components_parse_in_linear_work`).
  A performance change must leave the scan output identical: compare a full
  offline scan of the benchmark checkouts before and after.
- A package's id ignored its ecosystem although packages dedupe per ecosystem,
  so `dotenv` on npm and on RubyGems (quickstart-resources) or `openai` on npm
  and PyPI (openai-cua-sample-app) shared one id: one CycloneDX bom-ref for
  two components, a schema-invalid `dependsOn`, and edges that could land on
  the wrong package. `Package.id` hashes the natural key
  (`test_same_name_in_two_ecosystems_gets_two_ids_and_a_valid_bom`). Every
  package id changed with it; ids of other components did not.

```json verify
{
  "id": "scan-pipeline",
  "paths": [
    "src/aibom/__init__.py",
    "src/aibom/py.typed",
    "src/aibom/service.py",
    "src/aibom/cache.py",
    "src/aibom/cli.py",
    "src/aibom/config.py",
    "src/aibom/coverage.py",
    "src/aibom/identity.py",
    "src/aibom/model_facts.py",
    "src/aibom/prompts.py",
    "src/aibom/policy.py",
    "src/aibom/inventory.py",
    "src/aibom/tools.py",
    "src/aibom/exposure.py",
    "src/aibom/impact.py",
    "src/aibom/spdx.py",
    "src/aibom/provenance.py",
    "src/aibom/collectors/__init__.py",
    "src/aibom/collectors/base.py",
    "src/aibom/collectors/incremental.py",
    "src/aibom/collectors/repo.py",
    "src/aibom/collectors/walk.py",
    "src/aibom/detectors/**",
    "src/aibom/models/**",
    "src/aibom/risk/**",
    "tests/conftest.py",
    "tests/fixtures/vulnerable-ai-app/**",
    "tests/fixtures/vulnerable-ts-agent/**",
    "tests/fixtures/multi-language-agent/**"
  ],
  "tests": [
    "tests/test_cli.py",
    "tests/test_config.py",
    "tests/test_entities.py",
    "tests/test_repo_collector.py",
    "tests/test_walk.py",
    "tests/test_python_ast_detectors.py",
    "tests/test_javascript_parser.py",
    "tests/test_javascript_prompt_flow.py",
    "tests/test_js_mcp_detection.py",
    "tests/test_js_model_catalog.py",
    "tests/test_prompt_flow.py",
    "tests/test_project_index.py",
    "tests/test_cross_file_python.py",
    "tests/test_cross_file_typescript.py",
    "tests/test_multi_language.py",
    "tests/test_tool_capabilities.py",
    "tests/test_exposure.py",
    "tests/test_impact.py",
    "tests/test_risk_rules.py",
    "tests/test_surface_rules.py",
    "tests/test_scoring_report.py",
    "tests/test_scan_stats.py",
    "tests/test_scan_cache.py",
    "tests/test_analysis_coverage.py",
    "tests/test_identity.py",
    "tests/test_model_facts.py",
    "tests/test_provenance.py",
    "tests/test_analysis_scope.py",
    "tests/test_precision.py",
    "tests/test_corpus_regressions.py",
    "tests/test_silent_misses.py",
    "tests/test_injection_paths.py",
    "tests/test_sdk_tools.py"
  ],
  "smoke": [
    {
      "name": "scan vulnerable-ai-app",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/vulnerable-ai-app", "-q",
              "-o", "{out}/scan-inventory.json"],
      "expect_exit": 0,
      "expect_files": ["{out}/scan-inventory.json"]
    },
    {
      "name": "--fail-on high gates on findings",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/vulnerable-ai-app", "-q",
              "--fail-on", "high"],
      "expect_exit": 1
    },
    {
      "name": "missing target is a clean error",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/does-not-exist", "-q"],
      "expect_exit": 2,
      "expect_output": "target does not exist"
    },
    {
      "name": "first scan with a cache",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/xfile-py-candidate",
              "--cache-dir", "{out}/cache"],
      "expect_exit": 0,
      "expect_output": "Cache: 0 file(s) reused, 5 analyzed"
    },
    {
      "name": "second scan reuses it",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/xfile-py-candidate",
              "--cache-dir", "{out}/cache"],
      "expect_exit": 0,
      "expect_output": "Cache: 5 file(s) reused, 0 analyzed"
    },
    {
      "name": "a cache inside the target is refused",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/xfile-py-candidate",
              "--cache-dir", "tests/fixtures/xfile-py-candidate/cache"],
      "expect_exit": 2,
      "expect_output": "outside the scanned directory"
    },
    {
      "name": "pattern-only languages show no path analysis",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/multi-language-agent"],
      "expect_exit": 0,
      "expect_output": "N/A (3 unsupported)"
    }
  ],
  "ui": [],
  "manual": []
}
```
