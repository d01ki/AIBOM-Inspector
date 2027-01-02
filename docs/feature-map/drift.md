# Behavioral drift

## Overview

`aibom diff` scans two revisions independently and reports what changed in
behavior, not just in components. Its headline case: the component BOM is
identical, yet a new untrusted → privileged prompt → bound tool path appeared.
Paths are matched line-insensitively (prompt slot, then semantic key for a sink
that moved), so moved code is not reported as remove/add noise. Findings about a
place in the code (a hardcoded secret, `trust_remote_code`) are matched by file
and content, so a second one counts as new.

## Entry points

- CLI: `aibom diff <baseline> <candidate> [--fail-on SEV] [--fail-on-incomplete] [-o drift.json]
  [--agent-privileges] [--capabilities]
  [--mcp-manifest f]`, `aibom mcp-diff <before.json> <after.json>`,
  `aibom pr-summary <baseline> <candidate> [-m f.md] [-o f.json]`
  (see [pr-summary.md](../pr-summary.md)), and `aibom demo` (the bundled 5-step talk demo).
- API: `POST /api/diff` (two refs of one repo), `POST /api/diff/demo`.
- UI: the compare view and the hero demo buttons.

## Source

`src/aibom/drift.py`, `src/aibom/capability.py` (one form for what agents can do),
`src/aibom/capability_drift.py`, `src/aibom/mcp_manifest.py` (recorded MCP servers, see
[mcp-manifest.md](../mcp-manifest.md)), `src/aibom/pr_summary.py` (all of them in one
Markdown text and JSON), `src/aibom/demo.py`, the CLI `diff` and `demo` commands,
and the fixtures `tests/fixtures/xfile-*`, `impact-demo*`, and
`examples/trust-boundary-drift`, `examples/capability-drift`,
`examples/mcp-manifest`.

## Depends on

Scan pipeline (exposure and impact paths) and Exports (BOM comparison).

## Normal paths

The cross-file candidate adds a proven path (`routes/api.py:11 →
prompts/builder.py:8 → assistant/main.py:9 → tools/executor.py:16`), and
`--fail-on high` exits 1. Identical revisions exit 0.

Both demo pairs (Python and TypeScript) go from no path to one and back to none
on the fixed revision. The baseline doubles as the fix, so it must have no
finding of its own: keep the TypeScript user message a fixed string.

## Error paths

A missing revision path is a clean error. An `unknown` evidence level never
gates `--fail-on`.

A file the baseline could analyze and the candidate cannot (syntax error, over
the size cap) is an `analysis_incomplete` change at High. A new file that cannot
be analyzed is Medium. The report then never says "boundary unchanged".

`analysis_quality` states both sides' unanalyzed files and reason codes, and
`--fail-on-incomplete` exits 1 when either side has one, after the reports are
written. An improvement whose evidence is in such a file carries
`details.unconfirmed_files`. A missing path or an unwritable report exits 2.

With `--capabilities`, anything that one side could not read (a file, a tool list, a
target, an approval setting) is `review_required` and never gates.

An MCP server whose tools could not be retrieved is `review_required`, never a removal,
and so is a manifest that only one side has. A malformed manifest, a credential-looking
key, or a manifest on neither side exits 2; the message never repeats a value.

## Boundaries

Comparing a revision with itself produces no changes. A rename or a line move
is not a change. Fixing one route while breaking another one is two changes,
not none. A path whose input can no longer be traced is `impact_path_unresolved`,
never `impact_path_removed`. Moving input from the instructions to the user message of the same
agent, or adding an approval, is `impact_path_reduced` (Info); a wider tool set
or another agent is still a new path. `potential` paths are capped at High.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_drift.py tests/test_drift_identical_bom.py` | the matching and gating rules |
| `pytest tests/test_silent_misses.py` | lost coverage, a second secret, and a swapped path all gate |
| `pytest tests/test_diff_analysis_quality.py` | both sides' completion state, the incomplete gate, and that a lost path is not called resolved |
| `pytest tests/test_unresolved_not_removed.py` | an unknown origin is not called a fix, and a constant still is |
| `pytest tests/test_injection_paths.py` | a tool added to a chat agent gates, and the recommended fix does not |
| `pytest tests/test_sdk_tools.py` | the SDK's own shell tool gates when it is added, not when it starts asking |
| `pytest tests/test_capability_drift.py` | access, target and approval changes are separate; order is no change; missing evidence asks for a review |
| `pytest tests/test_mcp_manifest.py` | key order and unordered arrays are no change, ordered ones are; a failed fetch removes nothing; texts and values stay out of the report |
| `pytest tests/test_pr_summary.py` | same components, no change and not analyzed have their own words; repository text has no effect in Markdown; nothing is sent |
| smoke: `pr-summary …` | the three answers on the examples; only the gate exits 1 |
| smoke: `mcp-diff mcp-manifest/…` | changed, unavailable and reordered records exit 1, 0 and 0 |
| smoke: `diff capability-drift/… --capabilities` | read to write gates, a tool list that cannot be read does not |
| smoke: `diff xfile-py-baseline xfile-py-candidate --fail-on high` | the CLI gate fires (exit 1) |
| smoke: `diff baseline baseline --fail-on high` | no false drift (exit 0) |
| smoke: `aibom demo` | the offline talk demo still runs end to end |

## Expected results

The exit codes above, and the demo's last step reports the fix removed the
path.

## Evidence

Exit codes, the drift JSON, and the demo stdout log.

## Known gaps / what usually breaks

Fixture line numbers are asserted in the demo text. Editing a fixture usually
breaks the demo before anything else.

The capability comparison is silent about a tool that no analysis reports. An agent
without `instructions` has no prompt in the inventory, so its shell tool was missed
until the agent analysis passed its own binding on; a new SDK tool must at least show
up by name (`other_sdk_tools`).

```json verify
{
  "id": "drift",
  "paths": [
    "src/aibom/drift.py",
    "src/aibom/source_changes.py",
    "src/aibom/capability.py",
    "src/aibom/capability_drift.py",
    "src/aibom/mcp_manifest.py",
    "src/aibom/pr_summary.py",
    "src/aibom/demo.py",
    "src/aibom/cli.py",
    "tests/fixtures/xfile-*/**",
    "tests/fixtures/impact-demo*/**",
    "examples/trust-boundary-drift/**",
    "examples/capability-drift/**",
    "examples/mcp-manifest/**"
  ],
  "tests": [
    "tests/test_drift.py",
    "tests/test_source_changes.py",
    "tests/test_drift_identical_bom.py",
    "tests/test_silent_misses.py",
    "tests/test_diff_analysis_quality.py",
    "tests/test_unresolved_not_removed.py",
    "tests/test_identity.py",
    "tests/test_injection_paths.py",
    "tests/test_sdk_tools.py",
    "tests/test_capability_drift.py",
    "tests/test_mcp_manifest.py",
    "tests/test_pr_summary.py"
  ],
  "smoke": [
    {
      "name": "diff gates a new cross-file path",
      "cmd": ["{py}", "-m", "aibom.cli", "diff", "tests/fixtures/xfile-py-baseline",
              "tests/fixtures/xfile-py-candidate", "-q", "--fail-on", "high",
              "-o", "{out}/drift.json"],
      "expect_exit": 1,
      "expect_files": ["{out}/drift.json"]
    },
    {
      "name": "identical revisions do not drift",
      "cmd": ["{py}", "-m", "aibom.cli", "diff", "tests/fixtures/xfile-py-baseline",
              "tests/fixtures/xfile-py-baseline", "-q", "--fail-on", "high"],
      "expect_exit": 0
    },
    {
      "name": "read to write on the same tool gates",
      "cmd": ["{py}", "-m", "aibom.cli", "diff", "examples/capability-drift/baseline",
              "examples/capability-drift/candidate", "--capabilities", "--fail-on", "high",
              "-o", "{out}/capabilities.json"],
      "expect_exit": 1,
      "expect_output": "access changed",
      "expect_files": ["{out}/capabilities.json"]
    },
    {
      "name": "the summary names a change behind the same components",
      "cmd": ["{py}", "-m", "aibom.cli", "pr-summary", "examples/capability-drift/baseline",
              "examples/capability-drift/candidate", "-o", "{out}/summary.json",
              "--fail-on", "high"],
      "expect_exit": 1,
      "expect_output": "Same components, different behavior",
      "expect_files": ["{out}/summary.json"]
    },
    {
      "name": "the summary says no change",
      "cmd": ["{py}", "-m", "aibom.cli", "pr-summary", "examples/capability-drift/baseline",
              "examples/capability-drift/fixed", "--fail-on", "info", "--fail-on-incomplete"],
      "expect_exit": 0,
      "expect_output": "## AI changes: No change"
    },
    {
      "name": "the summary asks for a review",
      "cmd": ["{py}", "-m", "aibom.cli", "pr-summary", "examples/capability-drift/baseline",
              "examples/capability-drift/unreadable", "--fail-on", "info"],
      "expect_exit": 0,
      "expect_output": "## AI changes: Needs a review"
    },
    {
      "name": "a tool list that cannot be read asks for a review",
      "cmd": ["{py}", "-m", "aibom.cli", "diff", "examples/capability-drift/baseline",
              "examples/capability-drift/unreadable", "--capabilities", "--fail-on", "low"],
      "expect_exit": 0,
      "expect_output": "Agent capabilities need a review"
    },
    {
      "name": "a changed MCP server gates although the code is the same",
      "cmd": ["{py}", "-m", "aibom.cli", "diff", "examples/mcp-manifest/baseline",
              "examples/mcp-manifest/candidate", "--mcp-manifest", "aibom-mcp.json",
              "--fail-on", "high"],
      "expect_exit": 1,
      "expect_output": "annotation changed"
    },
    {
      "name": "an MCP server that did not answer is no removal",
      "cmd": ["{py}", "-m", "aibom.cli", "mcp-diff",
              "examples/mcp-manifest/baseline/aibom-mcp.json",
              "examples/mcp-manifest/unavailable/aibom-mcp.json", "--fail-on", "low"],
      "expect_exit": 0,
      "expect_output": "MCP servers need a review"
    },
    {
      "name": "another order in an MCP manifest is no change",
      "cmd": ["{py}", "-m", "aibom.cli", "mcp-diff",
              "examples/mcp-manifest/baseline/aibom-mcp.json",
              "examples/mcp-manifest/reordered/aibom-mcp.json", "--fail-on", "low"],
      "expect_exit": 0,
      "expect_output": "MCP servers unchanged"
    },
    {
      "name": "complete revisions pass the incomplete gate",
      "cmd": ["{py}", "-m", "aibom.cli", "diff", "tests/fixtures/xfile-py-baseline",
              "tests/fixtures/xfile-py-baseline", "--fail-on-incomplete"],
      "expect_exit": 0,
      "expect_output": "baseline 0, candidate 0"
    },
    {
      "name": "offline talk demo",
      "cmd": ["{py}", "-m", "aibom.cli", "demo"],
      "expect_exit": 0,
      "expect_output": "5/5"
    }
  ],
  "ui": [],
  "manual": []
}
```
