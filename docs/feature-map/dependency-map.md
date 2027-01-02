# Dependency map

## Overview

The map connects every inventoried component (packages, models, services,
datasets, prompts, agents, and tools) with typed, **evidence-backed** edges.
It feeds three outputs: the graph JSON (`/api/scan` → `graph`), the UI
*Dependencies* tab, and the CycloneDX `dependencies` section (CISA 2026
*Component Dependency Relationship*). An edge exists only if a scanned line
proves it. The edge rules are in
[architecture.md#dependency-map](../architecture.md#dependency-map).

## Entry points

- CLI: `aibom scan <path> -o inv.json` writes `relationships[]`;
  `-c bom.json` writes `dependencies[]`; `-r report.html` draws the graph.
- API: `POST /api/scan`, `POST /api/demo` → `graph.nodes`, `graph.edges[]`
  (`source`, `target`, `type`, `evidence[]`). The demo APIs carry one map per
  revision: `/api/agent-drift/demo` → `revisions.<stage>.graph`,
  `/api/diff/demo` → `baseline.graph` / `candidate.graph`.
- Backwards: `aibom affected <path> --from kind:name[@version]`,
  `GET /api/results/{id}/affected`, `GET /api/demo/affected`, and "What uses it?" below
  the AI usage map.
- UI: results → **Dependencies** tab → *Graph* (the default when a lockfile
  records relations) draws package → package arrows from the lockfile, laid
  out by depth (longest path, so every arrow runs left to right); click a
  package for its version, scope and the lockfile line of each edge. *Table*
  lists the same packages. The **AI usage map** tab shows the AI components.
  The privilege-drift and MCP demos draw a *Dependency map* that follows the
  Baseline / Candidate / Fixed toggle. Compare draws both revisions in one map
  (`/api/diff` → `change_graph`), with agents, their identity and MCP servers.
- Demo: the bundled sample (`tests/fixtures/impact-demo`) ships a real
  `uv.lock` (generated with `uv lock` for its three pins), so the bundled
  sample (`?demo=1`) shows a 44-package graph with 77 lockfile-cited edges offline.
  `impact-demo-baseline` carries the same `uv.lock`, so the same-file drift demo
  still compares identical components (`test_same_components_can_gain_a_new_critical_blast_radius`).

## Source

- `src/aibom/collectors/dependencies.py`: manifests (11 ecosystems), AI flag
- `src/aibom/collectors/lockfiles.py`: lockfile packages and `depends_on` edges
- `src/aibom/collectors/blockyaml.py`: the line-numbered block-YAML reader
  behind `pnpm-lock.yaml` and yarn berry
- `src/aibom/linking.py`: `model → service`, `component → SDK package`, and MCP
  `tool → server`, `config/prompt → server`
- `src/aibom/tools.py` (`link_tools`): `prompt -invokes-> tool`, citing the agent constructor
- `src/aibom/collectors/repo.py` (`_link_intra_file`): prompt→model and agent co-location
- `src/aibom/graph.py`: projection into nodes and edges, plus visibility rules
- `src/aibom/change_graph.py`: one map for two revisions; joins the inventory,
  `capability.py`, the agent security report and `aibom-mcp.json`
- `src/aibom/affected.py`: that map for one revision plus `file -names-> component` and
  `file -imports-> package`, searched from the used end to the using end
- `src/aibom/export/cyclonedx.py` (`_dependencies`), `src/aibom/report/html.py` (`_graph_section`)
- `web/app.js`: `renderGraph`, `edgeStyle`, `connectionsHtml`, and for Compare
  `renderChangeGraph`, `changeDetail`, `withoutCycles`

## Depends on

Scan pipeline (entities must exist before they can be linked). The policy
view: `production_view` removes test, example, and docs entities before the
graph is built.

## Normal paths

- A lockfile with a graph (npm v1/v3, pnpm v5/v6/v9, yarn classic and berry,
  poetry, uv, Cargo, composer, Gemfile) produces `package -depends_on->
  package` edges that cite the declaring line. pnpm v9 edges come from
  `snapshots:` and cite the child's line there.
- A model whose provider service was found yields `model -served_by-> service`.
- A model, service, or dataset in a file that imports a same-provider AI
  package yields `-depends_on-> package`, citing the import line.
- A plain package directly required by an AI package is drawn (one hop).
- An MCP tool registered in a server file is `served_by` that server; a config
  or agent file naming the server script `invokes` it.

## Error paths

- Malformed lockfile JSON or TOML: the file is skipped and the scan still
  succeeds (`OSError`/`ValueError` are swallowed per file). The block-YAML
  reader never raises; lines outside its subset are skipped.
- In the map of two revisions, what one side lacks is `unconfirmed` and not
  added or removed if a file, a tool list, an identity manifest or a recorded
  MCP server could not be read there.
- A requirement on something the lock did not resolve (`php`, an uninstalled
  extra, a package from another lockfile): no edge.
- A file that is unreadable or larger than 1 MB is not linked. The linker
  never reads outside the scan root.

## Boundaries

- Empty repository: `nodes == []`, `edges == []`, and the UI shows "No
  components to graph."
- `Pipfile.lock` and hashed `requirements.txt` flatten the graph, so they
  produce packages but no edges.
- PyPI names are compared after PEP 503 normalization (`PyYAML` == `pyyaml`).
- Cargo dependency strings with versions (`"serde 1.0.1 (registry+…)"`).
- A file importing two providers (`openai` and `transformers`) links each
  model only to its own provider's SDK.
- Large repositories: thousands of edges. `add_relationship` is O(1) per edge.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_dependency_edges.py tests/test_linking.py tests/test_graph.py tests/test_lockfiles.py tests/test_dependencies.py` | edge rules, negatives, graph visibility, report arrows |
| smoke `scan` of `locked-ai-app` with `-c` | CycloneDX `dependsOn` is non-empty for locked packages |
| `python scripts/verify_ui.py --fixture vulnerable-ai-app` | the real browser draws directed edges, a legend, and the Connections panel, with no console errors |
| `pytest tests/test_change_graph.py` | agent → model / tool / identity with both sides' evidence; cycles end; nothing unread counts as removed |
| `python scripts/verify_ui.py --fixture demos` (`change-graph`) | by keyboard from an agent to its model, tool and identity and their source links; a mark per change besides color; a cycle does not spread the map |
| `pytest tests/test_affected.py` | the four starts, versions, assumed and unknown users, cycles, and both limits |
| `python scripts/verify_ui.py --fixture demos` (`affected`) | the table has the API's items and steps; a limit is shown; no sideways scrolling at 390 px |
| `python scripts/verify_ui.py --fixture demos` | the sample, privilege-drift, MCP and Compare demos each draw a non-empty map whose edges all carry evidence |

## Expected results

- `locked-ai-app`: `openai → form-data-encoder`, `transformers → tokenizers`,
  `anthropic → httpx`, `ruby-openai → faraday`.
- `vulnerable-ai-app`: `gpt-4o-mini -served_by-> openai` and `-depends_on->
  openai (package)` citing `app.py:8`. No `gpt-4o-mini → transformers`.
- UI: `edges == edges_with_arrow`, a non-empty legend, and no console errors.
- Demos: sample 28 nodes / 46 edges, privilege drift 7 / 6, MCP 7 / 6 (only the
  unused `openai-agents` is unlinked), Compare 6 / 8.

## Evidence

pytest output and exit code. The smoke `bom.json` with its `dependencies`
section. `verify-out/<run>/ui-<fixture>.png` and `.json` (node and edge
counts, the panel text, and console errors).

## Known gaps / what usually breaks

- uv.lock lists the scanned project itself as a `[[package]]`
  (`source = { virtual = "." }`); it used to appear as its own transitive
  dependency. `_is_uv_project` skips it, held by
  `test_the_uv_project_itself_is_not_a_dependency`.
- `bun.lock(b)` is not parsed (no package nodes or edges for those
  projects). It is recorded in `stats.lockfiles_unparsed`, so the analysis
  limits and `cisa:coverage-note` name the file instead of claiming "no
  lockfile". Held by
  `test_limits_name_a_lockfile_that_is_present_but_not_parsed` and
  `test_coverage_note_names_a_lockfile_it_could_not_parse`.
- pnpm and yarn were unparsed until 4 of the 26 benchmark checkouts
  (`ai-chatbot`, `gemini-chatbot`, `ai-sdk-preview-roundtrips`,
  `openai-cua-sample-app`) turned out to lock with pnpm v9. What breaks
  there: a peer suffix `(react@18.3.1)` or v5's `_react@18` left in the
  version; a `link:` workspace reported as a package; a peer *range* in
  `packages:` drawn as an edge (only `snapshots:` resolve peers); yarn
  berry's cache `checksum` reported as the artifact digest; the berry
  `@workspace:` entry (the project itself) reported as a dependency; only the
  first YAML document read, which in newer pnpm pins pnpm itself, so
  `vercel/ai-chatbot` listed pnpm's binaries and none of its packages; a
  parser whose file is missing from `GRAPH_LOCKFILES`, so every package it
  resolved was still reported as "relations unresolved". Each
  has a negative test in `tests/test_js_lockfiles.py`.
- PHP and Ruby source imports are not linked (`openai-php/client`,
  `ruby-openai` stay unlinked to models).
- Model IDs chosen at run time (gateway catalogs) cannot be linked.
- An MCP server started by a built artefact (`dist/server.js`) or a package
  name rather than its source path is not linked to its launcher.
- A new edge rule that forgets `source_evidence`: the demo UI check and
  `test_prompt_tool_bindings_cite_the_agent_constructor` fail.
- Map of two revisions: something known only through an agent (its identity)
  is cited in another file than the agent, so a broken agent file made it look
  removed. `Fact.through` holds the agent's place; held by
  `test_a_file_that_cannot_be_analyzed_makes_nothing_added_or_removed`.
- Search for users: a model is one component however many files call it, so going from an
  SDK to the model and on to all its users claimed files that use another SDK.
  `_in_files_of` keeps the uses in files that import the SDK; held by
  `test_a_model_used_through_another_sdk_does_not_carry_the_search_over`.
- The service `openai` and the package `openai` share a label. Read the type
  shown in the panel.

```json verify
{
  "id": "dependency-map",
  "paths": [
    "src/aibom/collectors/dependencies.py",
    "src/aibom/collectors/lockfiles.py",
    "src/aibom/collectors/blockyaml.py",
    "src/aibom/linking.py",
    "src/aibom/tools.py",
    "src/aibom/graph.py",
    "src/aibom/change_graph.py",
    "src/aibom/affected.py",
    "src/aibom/inventory.py",
    "src/aibom/models/entities.py",
    "src/aibom/export/cyclonedx.py",
    "src/aibom/report/html.py",
    "web/index.html",
    "web/app.js",
    "tests/fixtures/locked-ai-app/*",
    "tests/fixtures/locked-js-app/**",
    "tests/fixtures/impact-demo/*",
    "examples/change-graph/**"
  ],
  "tests": [
    "tests/test_dependency_edges.py",
    "tests/test_linking.py",
    "tests/test_graph.py",
    "tests/test_change_graph.py",
    "tests/test_affected.py",
    "tests/test_lockfiles.py",
    "tests/test_js_lockfiles.py",
    "tests/test_dependencies.py"
  ],
  "smoke": [
    {
      "name": "users of a model, cut at one step",
      "cmd": ["{py}", "-m", "aibom.cli", "affected", "examples/change-graph/baseline",
              "--from", "model:gpt-4.1-mini", "--max-depth", "1", "-o", "{out}/affected.json"],
      "expect_exit": 0,
      "expect_output": "Stopped at the limit of 1 steps",
      "expect_files": ["{out}/affected.json"]
    },
    {
      "name": "scan locked-ai-app to CycloneDX",
      "cmd": ["{py}", "-m", "aibom.cli", "scan", "tests/fixtures/locked-ai-app", "-q",
              "-c", "{out}/locked-bom.json"],
      "expect_exit": 0,
      "expect_files": ["{out}/locked-bom.json"]
    },
    {
      "name": "CycloneDX carries lockfile dependsOn edges",
      "cmd": ["{py}", "-c",
              "import json,sys; d=json.load(open(sys.argv[1])); n=sum(len(x['dependsOn']) for x in d['dependencies'][1:]); print('component dependsOn edges:', n); sys.exit(0 if n else 1)",
              "{out}/locked-bom.json"],
      "expect_exit": 0,
      "expect_output": "component dependsOn edges:"
    }
  ],
  "ui": ["vulnerable-ai-app", "locked-ai-app", "demos"],
  "manual": []
}
```
