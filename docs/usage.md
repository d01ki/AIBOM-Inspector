# Using AIBOM Inspector

Full reference for the CLI, configuration, risk rules, web app and API.
The [README](../README.md) is the short version.

## Quick start

Clone, then run one command. The launcher builds the image on first use and
handles every Docker flag for you.

```bash
git clone https://github.com/d01ki/AIBOM-Inspector && cd AIBOM-Inspector
./aibom
```

That opens a guided menu. Or go straight to what you want:

```bash
./aibom demo             # offline sample scan + drift demo (no URL, no network)
./aibom ui               # web UI at http://localhost:8000
./aibom scan .           # scan this directory
./aibom scan https://github.com/owner/repo
./aibom diff old/ new/   # behavioral drift between two revisions
```

On Windows PowerShell use `.\aibom.ps1` with the same arguments. Local paths are
mounted read-only and rewritten automatically; reports land in `./aibom-out`.

The UI and the CLI run the same pipeline and expose the same capabilities —
scan, behavioral drift, tool-reachability paths, and every export. Shareable scan links
work too: `http://localhost:8000/?repo=https://github.com/owner/repo` pre-fills
the form and starts the scan on load.

## Why

Existing SBOM tooling (Trivy, Syft) is package-level and blind to models,
datasets, prompts, and agents. Repository-level AIBOM discovery now exists in
several tools, so inventory alone is not the novelty. **AIBOM Inspector adds
code-proven behavioral context**: whether a component is merely declared or
actually invoked/reachable, how external input crosses a prompt trust boundary,
and whether a revision introduced a new exposure while keeping the same parts.

| Tool | Gap AIBOM Inspector fills |
|---|---|
| OWASP AIBOM Generator | Generates an AIBOM for a single HF model. AIBOM Inspector *discovers* AI usage across a codebase and adds graph + risk analysis. |
| Snyk / Cisco AI-BOM | Strong repository discovery and component/workflow graphs. AIBOM Inspector focuses on deterministic role-aware prompt lineage and impact drift without an online service or LLM verdict. |
| Snyk Agent Scan / Agent Audit | Detect prompt injection, toxic capabilities, and tool-boundary taint. AIBOM Inspector does **not** claim those primitives as novel; it connects them to AIBOM identity and flags a newly reachable source→instructions→bound-tool→operation path when the component set is unchanged — and runs that same analysis on TypeScript agent code without installing or executing the project's npm toolchain. |
| AIBOM / agent-bom | Provide broad fleet drift or multi-hop attack paths. AIBOM Inspector targets the narrower case they do not publicly document: a new untrusted-to-privileged prompt flow when the component inventory is identical. |
| Trivy / Syft (SBOM) | Package-level only; blind to models, datasets, prompts, agents. |
| Dependency-Track | Consumes SBOMs; no AI-specific discovery or risk rules. |
| `modelscan` / `picklescan` | Scan a *given* model file for unsafe pickles. AIBOM Inspector *finds which models a repo uses in the first place*, then flags the pickle risk in context. |

## Features

- **Discovery** — Python AST detectors for OpenAI, Anthropic, and Hugging Face
  usage (import aliases, real API invocations, auditable value resolution),
  plus JS/TS AI usage, MCP clients/servers, notebooks, prompts, datasets, and
  LangChain/LangGraph agents
- **Syntax-aware TypeScript/JavaScript analysis** — the same role-aware prompt
  lineage and tool-reachability analysis for the stacks agents are actually written
  in: Vercel AI SDK (`generateText`/`streamText`/`generateObject`), OpenAI
  Agents (`new Agent({ instructions, tools })`), the OpenAI and Anthropic Node
  SDKs, MCP TypeScript servers, Next.js route handlers, and Express. Uses a
  dependency-free tolerant parser — no Node.js, no bundling, no transpiling,
  and the analyzed code is never executed
- **Evidence & reachability** — declared/imported/instantiated/invoked states,
  bounded cross-file entrypoint paths, confidence factors, stable detector IDs, and
  production/test/example/docs source contexts. The complete inventory retains
  every context, while findings, score, graph, and behavioral paths default to
  production evidence so deliberately vulnerable fixtures do not score their
  host repository
- **Prompt source-to-sink analysis** — bounded data-flow paths from HTTP / CLI
  / environment / file / retrieval / database inputs into OpenAI & Anthropic
  prompt sinks, with trust boundaries and secret-safe prompt hashes
- **Trust-Boundary Drift** — `aibom diff` detects new privileged-prompt
  exposure, prompt target/content changes, usage escalation, component drift,
  and new findings across revisions; JSON output and severity gates make it
  usable in CI
- **Which tools untrusted input can reach** — for OpenAI Agents SDK constructions,
  correlates untrusted privileged instructions with explicit `tools=[...]`
  bindings and follows model-controlled tool parameters into command execution,
  filesystem mutation, network egress, or external actions. Fixed operations,
  unbound helpers, and undecorated functions are never reported as reachable.
  A remote user's message or external content sent to such an agent is reported
  too, one severity step lower
- **Reachability drift** — emits a critical `impact_path_added` when the
  component BOM is unchanged but a new trust-boundary path makes a powerful
  bound capability steerable
- **Agent privilege drift** — maps OpenAI Agents SDK agents to an explicitly
  declared AWS identity (`aibom-identity.yaml`), joins their bound tools'
  boto3 operations with a bounded IAM identity-policy evaluation
  (Allow/Deny/Unknown — `Condition`, `NotAction`, `NotResource` stay unknown),
  and reports `permission_scope_expanded` when the AI-BOM is unchanged but a
  policy change lets an agent's tool operation through. Verdicts cover the
  supplied policies only, never AWS effective authorization. Also follows
  helpers across files, maps MCP client -> server -> tool (incl. `tool_filter`
  and `.mcp.json`, never starting a server), records handoff / agent-as-tool
  delegation without
  merging privileges, checks an approved-agent registry, and emits SARIF —
  [docs/agent-privilege-drift.md](agent-privilege-drift.md)
- **Complete dependency BOM** — every package in `requirements*.txt`,
  `pyproject.toml`, `Pipfile`, `package.json`, `go.mod`, `Cargo.toml`,
  `pom.xml`, `build.gradle`, `Gemfile`, `composer.json` and `*.csproj` with
  versions and purls across **PyPI, npm, Go, crates.io, Maven, RubyGems,
  Packagist and NuGet**; the AI/ML layer is flagged and drives the risk analysis
- **Lockfile resolution** — `package-lock.json`, `Pipfile.lock`, `poetry.lock`,
  `uv.lock`, hash-pinned `requirements*.txt`, `Cargo.lock`, `composer.lock` and
  `Gemfile.lock` add the **transitive** graph, exact versions, the supplying
  registry, and the **artifact digest** of every locked component
- **SBOM minimum-elements conformance** ([CISA 2026](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom)) — SBOM author,
  generation context, primary component, component hashes + algorithms,
  licenses, producers, identifiers, and a dependency entry for every component;
  every remaining gap declared as a reasoned known unknown. `aibom conformance
  <bom.json>` scores any CycloneDX SBOM against the baseline, with
  `--fail-on-missing` as a CI gate
- **Hugging Face resolver** — license, model card, serialization formats,
  author, downloads, gated status (network-optional, cache-backed,
  offline-friendly; **never downloads or loads weights**)
- **Vulnerability mapping** — with `--resolve`, pinned packages are checked
  against [OSV.dev](https://osv.dev); matching CVE/GHSA advisories become
  evidence-backed findings
- **Deterministic risk rules** (TDR-001…012, AIBOM-PROMPT-004,
  AIBOM-IMPACT-001…003) + a reproducible
  0–100 security score over integrity / provenance / licensing / configuration
- **Standard outputs** — CycloneDX 1.6 ML-BOM (validated against the official
  schema), SARIF 2.1.0 for GitHub Code Scanning, JSON inventory, self-contained
  HTML report, severity-gated exit codes for CI
- **Web app** — FastAPI backend (`aibom serve`) + single-page UI with an
  interactive risk-colored dependency graph, the minimum-elements conformance
  table, and the same exports as the CLI (HTML, CycloneDX, SARIF, inventory
  JSON), plus **Security Drift** (baseline vs candidate: component, attack-path and
  permission changes, each path before and after with file:line)
- **Reproducible benchmark harness** — category precision/recall/F1 with
  explicit false-positive and false-negative reports, scored **per language**
  so Python results cannot mask TypeScript ones

## Running it

`./aibom <command>` (or `.\aibom.ps1 <command>`) is the only entry point you
need — it wraps Docker so there are no mounts, ports, or image names to
remember. Every flag of the underlying CLI still works: `./aibom scan . --resolve
--fail-on high -r /out/report.html`.

| Want to… | Command |
|---|---|
| Explore interactively | `./aibom` |
| Run the offline talk demo | `./aibom demo` |
| Use the web UI | `./aibom ui` |
| Scan a directory | `./aibom scan .` |
| Scan a public repo | `./aibom scan https://github.com/owner/repo` |
| Compare two revisions | `./aibom diff baseline/ candidate/` |

Troubleshooting:

- **Port 8000 already in use?** `AIBOM_PORT=8765 ./aibom ui` (PowerShell:
  `$env:AIBOM_PORT=8765; .\aibom.ps1 ui`).
- **`docker_engine` / daemon connection error?** Start Docker Desktop, wait
  until its engine reports ready, then rerun. No extra AIBOM setup is required.
- **Scanning a path outside the current directory?** `cd` to a directory that
  contains it first — only the working directory is mounted, deliberately.
- **Remote server / VM?** `./aibom ui` listens on all interfaces — reach it at
  `http://<server-ip>:8000` (verify with `curl http://localhost:8000/api/health`).

<details>
<summary>Prefer raw Docker Compose?</summary>

```bash
docker compose up                        # UI + API at http://localhost:8000
docker compose run --rm demo             # offline talk demo
docker compose run --rm cli scan /work   # scan the current directory
```

</details>

## Install without Docker

Not yet on PyPI — install from source into a virtual environment
(Debian/Ubuntu's system Python rejects bare `pip install`, per PEP 668):

```bash
git clone https://github.com/d01ki/AIBOM-Inspector
cd AIBOM-Inspector
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"    # or, with uv: uv venv && uv pip install -e ".[dev]"
```

Or without cloning, via pipx: `pipx install "git+https://github.com/d01ki/AIBOM-Inspector"`.

## Usage

New here? Just run `aibom` — a guided menu walks you through everything:

```text
AIBOM Inspector - AI supply-chain scanner (static, evidence-backed)

  1) Scan the bundled sample app - untrusted input reaching an agent tool (offline)
  2) Scan a public repository URL
  3) Scan a local directory
  4) Compare two revisions (behavioral drift)
  5) Start the web UI in your browser
  q) Quit
```

Direct commands for scripts and CI:

```bash
aibom scan .                                # local directory
aibom scan https://github.com/owner/repo    # public repo (shallow clone, cleaned up)
aibom scan --demo                           # bundled deliberately-vulnerable demo
aibom demo                                  # impact + same-components drift (Python and TypeScript)

# outputs: JSON inventory / CycloneDX 1.6 ML-BOM / SARIF / self-contained HTML
aibom scan . -o inv.json -c aibom.cdx.json --sarif findings.sarif -r report.html

# online enrichment (HF metadata + OSV vulnerabilities) and a CI severity gate
aibom scan . --resolve --fail-on high

# CISA 2026 SBOM minimum elements: supply the facts a scanner cannot know,
# write the conformance report, and check any CycloneDX SBOM (including
# someone else's) with a CI gate on silently missing elements
aibom scan . --sbom-author "Acme Security" --sbom-supplier "Acme Inc" \
  --sbom-lifecycle build -c aibom.cdx.json --minimum-elements elements.json
aibom conformance aibom.cdx.json --fail-on-missing

# fail when a source file could not be analyzed (syntax error, over 2 MB)
aibom scan . --fail-on high --fail-on-incomplete

# compare two revisions; fail when a new high-risk behavior appears
aibom diff ./baseline ./candidate --output drift.json --fail-on high

# also fail when a source file of either revision could not be analyzed
aibom diff ./baseline ./candidate -o drift.json --fail-on high --fail-on-incomplete

# checked-in demo: identical model/SDK, but the candidate taints a system prompt
aibom diff examples/trust-boundary-drift/baseline \
  examples/trust-boundary-drift/candidate --fail-on high

# agent privilege drift: same AI-BOM, the agent's role policy gains s3:PutObject
aibom demo --scenario agent-privilege-drift --output-dir out/
aibom demo --scenario mcp-tool-exposure    # same AI-BOM, MCP tool_filter removed
aibom diff examples/agent-privilege-drift/baseline   examples/agent-privilege-drift/candidate --agent-privileges --fail-on high

# what each agent's tools do, on what, and whether a person is asked first
aibom diff examples/capability-drift/baseline examples/capability-drift/candidate --capabilities --fail-on high

aibom scan ./app --identity-manifest aibom-identity.yaml -o inv.json  # adds "agent_security"

aibom scan --help   # everything else: confidence filter, detector/rule control, HF cache
```

### Read the BOM of somebody else

```bash
pip install "aibom[sbom]"
aibom import-bom vendor.cdx.json --key vendor.pub.pem   # valid? signed by whom? what is lost?
```

See [bom-import.md](bom-import.md).

### Keep results in a database

Optional, and described in [store.md](store.md):

```bash
aibom scan ./app --with-findings -o result.json
aibom store push result.json --org acme --project shop
```

`--with-findings` adds the list `findings` to the JSON, and `agent_security`: what the agents
may do, with the permissions of `aibom-identity.yaml` if there is one. Without it the file is
as before.
`stats.settings` names what the scan left out: ignored rules, disabled detectors, the
confidence limit, and lockfiles.

### Ids for comparing and storing results

Every id answers one question. They are in `-o inv.json`;
`asset_id`, `version_id`, `snapshot_id` and `run_id` are also in CycloneDX, as
`aibom:*` properties.

| Id | Same value means | Changes when |
|---|---|---|
| `asset_id` (component) | the same logical component | its name or provider changes; for a tool, prompt or agent also its file |
| `version_id` (component) | the same declared content of that asset | its version, revision, prompt text, endpoint or tool capabilities change |
| `metadata.snapshot_id` | the same result: components, edges, signals and evidence | anything in it changes, a line number included |
| `occurrence_id` (evidence) | the same place in the code, by the same rule | the line moves |
| `relationship_id` (edge) | the same edge between the same two assets | one of them changes |
| `metadata.run_id` | the same execution | every scan (random) |

- None of them contains the scan target or a time, so a store must key assets by
  project, and a new scan date never makes a new asset.
- `version_id` is about what the source *declares*. `gpt-4o` without a revision
  has one, and that does not mean the provider serves the same model. It is null
  for a prompt whose text could not be resolved, which includes every prompt
  found only by pattern (`SYSTEM_PROMPT = ...` that no recognized call uses).
- `id` is unchanged and remains the CycloneDX `bom-ref`; use it inside one
  document only. It contains a line number for prompts and agents.
- One model or dataset name at two providers is two components.
- `aibom.identity.load_inventory` reads a saved inventory, also one from before
  these ids existed, and derives them.

CycloneDX identifies a document by `serialNumber` and `version` together. By
default the serial is derived from the content: a rescan of unchanged code gives
the same pair, any difference gives another. The property `aibom:bom_series`
holds the serial per scan target that earlier versions wrote.

### What is known about a model

Each model in `-o inv.json` keeps what the code asks for apart from what was
found out, and says why a field is empty.

| Field | Meaning |
|---|---|
| `provider`, `name` | who supplies the model, and its id there |
| `references[]` | each call: `file`, `line`, `requested_version`, `kind`, `deployment_id` |
| `version_kind` | the weakest `kind` over all calls, see below |
| `resolved_revision` | the commit the hub returned for the requested version (`--resolve`) |
| `digest` | SHA-256 of a weight file in the repository, or the one in its Git LFS pointer |
| `base_models`, `datasets`, `license` | from the model card (`--resolve`); the base model also from a local `adapter_config.json` |
| `facts.<field>` | `status` (`declared`, `reported`, `confirmed`, `unavailable`), and a `source` or a `reason` |

| `kind` | Example | Fixed? |
|---|---|---|
| `commit` | `revision="<40 hex digits>"` | yes |
| `provider_snapshot` | `gpt-4o-2024-08-06` | by the provider's promise only |
| `mutable` | `revision="main"`, a tag, a short hash, `-latest`, an Azure deployment | no |
| `unspecified` | `gpt-4o`, no `revision=` | no |
| `unresolved` | `revision=pick()` | not known |

`revision_pinned` is true only if **every** call asks for a full commit. Until
now any `revision=` counted, `"main"` included, and one pinned call hid the
others, so TDR-002 can report models it did not before.

```bash
aibom scan . -o inv.json -c bom.json
aibom conformance bom.json --fail-on-broken-references
```

Exit code 1 if a reference in the BOM names a component that is not in it, or
two components share a `bom-ref`; 0 otherwise. Without the flag they are only
listed. The official schema does not check this.

In CycloneDX, `version` and the purl version are set only for a commit that all
calls share. The base model is in `pedigree.ancestors`, datasets in
`modelCard.modelParameters.datasets`, the digest in `hashes`, and the rest in
`aibom:*` properties (`aibom:requested_version`, `aibom:version_kind`,
`aibom:resolved_revision`, `aibom:deployment_id`, `aibom:fact_source`,
`aibom:unavailable`).

### Analysis coverage

`aibom scan` shows, per language, how many source files each analysis covered.
In a repository that mixes Python with Go, this is where you see that no path
was looked for in the Go part:

```text
Language   Component detection   Path analysis
Go         100% of 2             N/A (2 unsupported)
Python     100% of 5 (1 partial) 66% of 3 (1 failed, 2 excluded)
```

The same is in `stats.coverage` of `-o inv.json` and in the web UI under
*Analysis coverage by language*.

| Count | Meaning |
|---|---|
| `analyzed` | processed in full by the method for that language |
| `partial` | processed with limited support: the JS/TS subset parser, or the pattern fallback for a file that does not parse |
| `unsupported` | the analysis does not cover the language |
| `failed` | not parsed, or not read |
| `excluded` | out of scope for path analysis (test, example, docs, generated), or a required detector is disabled |

`ratio` is `(analyzed + partial) / (analyzed + partial + failed)`, and `null`
(shown as N/A) when nothing was in scope. It says how many files were
processed, not how much of what is in them was found.

### Incomplete analysis in `aibom diff`

A file that stops parsing loses every path in it, and fewer paths look like a
fix. `aibom diff` therefore reports how complete each side is, separately from
what changed. The summary always shows both counts, and names the files:

```text
Source files not analyzed: baseline 0, candidate 1
Not analyzed in the candidate: app/main.py (syntax_error)
```

`--output` holds the same under `analysis_quality`:

```json
{
  "analysis_quality": {
    "baseline": {"status": "complete", "incomplete_files": 0, "issues": []},
    "candidate": {
      "status": "incomplete",
      "incomplete_files": 1,
      "issues": [{"path": "app/main.py", "reason": "syntax_error"}]
    },
    "notes": ["The candidate was not fully analyzed: …"]
  }
}
```

| `reason` | Meaning |
|---|---|
| `syntax_error` | the file does not parse |
| `too_complex` | the parser hit its recursion limit |
| `file_too_large` | over the 2 MB limit, so not read |
| `unreadable` | the file could not be opened (permissions, dangling link) |
| `unspecified` | no reason was recorded (an inventory from an earlier version) |

Both sides count. An incomplete candidate can hide a new path, or make an old
one look fixed; an incomplete baseline can make an old path look new. A removed
path, finding or component whose evidence is in a file the candidate scan could
not analyze carries `details.unconfirmed_files`: it is gone from the report, not
confirmed as resolved.

| Exit code of `aibom diff` | When |
|---|---|
| 0 | no requested gate was violated |
| 1 | `--fail-on` was met, or `--fail-on-incomplete` was given and either side is incomplete |
| 2 | the comparison or a report could not be made (missing path, invalid option, unwritable file) |

Requested reports are written before a gate fails the command. Without
`--fail-on-incomplete` an incomplete side fails nothing by itself, but a file
that the baseline could analyze and the candidate cannot is still a High change
for `--fail-on`. `diff` reads no `aibom.toml`, so `fail_on_incomplete` there
applies to `scan` only; pass the flag. A value that could not be resolved in a
file that was analyzed is `unknown`, not incomplete, and never fails this gate.
Test, example and docs files, `*.min.js`, `*.d.ts` and ignored directories are
not counted.

### What an agent can do, before and after

`aibom diff --capabilities` compares the operations behind each agent's tools, also
when models, packages and tool names stay the same:

```bash
aibom diff examples/capability-drift/baseline examples/capability-drift/candidate --capabilities
```

```text
Agent capabilities changed
  HIGH access changed support (app/agent.py) / update_report
    'update_report' went from READ to WRITE.
    READ s3:GetObject on at most arn:aws:s3:::demo-reports/team/* -> WRITE s3:PutObject on at most arn:aws:s3:::demo-reports/*
    app/agent.py:12
  HIGH approval weakened support (app/agent.py) / update_report
    A person was asked before 'update_report' ran; now this is not required.
    required -> not_required
    app/agent.py:9
```

An operation is `READ`, `WRITE`, `DELETE`, `EXECUTE`, `NETWORK`, `EXPORT` (a message to
a recipient) or `DELEGATE` (another agent), or `UNCLASSIFIED` when its name does not
say. "At most" means that a part of the target is decided at run time.

| Change | Meaning | Can fail `--fail-on` |
|---|---|---|
| `access_changed` | the kinds of operation of a tool, such as read to write | yes, unless it only lost some |
| `capability_added`, `capability_removed` | a tool or one of its operations | added only |
| `scope_widened`, `scope_narrowed`, `scope_changed` | what an operation acts on | widened, changed |
| `approval_weakened`, `approval_strengthened` | whether a person is asked: always, decided at run time, never | weakened |
| `permission_changed`, `grant_*` | what the policies of `aibom-identity.yaml` allow, for the same code | when they allow more |
| `operation_changed`, `tool_added`, `tool_removed` | other calls with the same effect; a tool without a recognized operation | no |
| `review_required` | one side could not be read; `reason` says what | no |

The order of tools and agents, line numbers and a moved file are no change. If a tool
disappears while a part of the candidate could not be read, that is
`review_required` and not a removal; the same holds for an addition when the baseline
was not fully read. Use `--fail-on-incomplete` to fail on files that were not analyzed.

`-o` adds `capabilities`: `status`, `changes`, `incomplete` and every agent of both
sides. `status` is `no_change` only if everything was read, otherwise `no_change_found`.
For each cloud operation, `permission` keeps four answers apart:

| Field | Source |
|---|---|
| `declared` | the grants written in the supplied policies |
| `possible` | the bounded evaluation of those policies |
| `effective` | always `not_checked`: no cloud account is asked |
| `observed` | always `not_checked`: no execution log is read |

The policies are optional; without them the first two say so. The Compare view shows
the same table under "What agents can do".

### MCP servers that change without the code

`aibom mcp-diff before.json after.json` and `aibom diff --mcp-manifest aibom-mcp.json`
compare recorded MCP servers: tools, descriptions, schemas and permissions. The format,
and how a server that did not answer is recorded: [MCP manifest](mcp-manifest.md).

### One summary for a pull request

`aibom pr-summary base/ head/` puts components, paths, capabilities, MCP servers and
analysis coverage into one Markdown text, with the full result as JSON (`-o`). It posts
nothing; how a workflow can show it: [pull request summary](pr-summary.md).

### One map for both revisions

The Compare view draws both revisions in one map, and `POST /api/diff` returns it as
`change_graph`. Select an agent to go to its model, tools and identity, and from there to
the file and line in each revision; on GitHub and similar hosts these are links to that
commit. The buttons show both revisions, the changes only, or one revision.

| Mark | `change` | Meaning |
|---|---|---|
| `+` | `added` | only the candidate has it, and the baseline was read |
| `−` | `removed` | only the baseline has it, and the candidate was read |
| `Δ` | `changed` | both have it, with the differences under `changes` |
| `?` | `unconfirmed` | one side could not be read; `reason` says what |

The same changes are listed as a table below the map. Each node and relation has
`before` and `after` with up to 20 places of evidence and their total number. An identity
comes from `aibom-identity.yaml` and recorded MCP tools from `aibom-mcp.json`; without
these files the map says that they are not known. The bundled
`examples/change-graph` has a changed model, tool, identity and MCP tool, and two agents
that hand over to each other.

### What uses a model, an MCP server, an SDK or a dataset

`aibom affected` reads the map backwards: which agents, prompts, tools and files depend on
a component, directly or through something else. Without `--from` it lists the starts.

```bash
aibom affected examples/change-graph/baseline
aibom affected examples/change-graph/baseline --from model:gpt-4.1-mini -o affected.json
aibom affected . --from sdk:transformers@4.40.0
aibom affected . --from model:acme/small@main --max-depth 3
```

The second command finds the agent `billing`, which uses the model, and the agent
`support`, which hands over to it. Every item is listed once, with one path back to the
start and the file and line of each step; a proven path is preferred to a shorter assumed
one.

- **`direct`** is one step from the start; `counts` and `by_type` count each item once.
- **`certain: false`** ("possible") means a step rests on an `assumption`, which is stated:
  a call that names no version, a branch that may point to the commit, two things that are
  only in one file, or a training dataset that only the publisher of a model names
  (known only if the web app looked the models up online; this command stays offline).
- **`truncated`** says which limit ended the search (`--max-depth`, default 10;
  `--max-items`, default 200) and how many users were seen and not listed.
- **`not_known`** lists agents and calls that could use the start, but whose model, tools
  or handoffs cannot be read from the code; **`incomplete`** lists files not analyzed.
- `complete` is true only if all three are empty. Only then does an empty result mean that
  no use is in the code.

The exit code is 0 for an answer, also an empty or limited one, and 2 for a start that is
not in the scan. In the web app it is "What uses it?" below the AI usage map; the API is
`GET /api/results/{result_id}/affected?start=model:gpt-4o&max_depth=10&max_items=200`, and
a scan lists its starts in `usage_starts`.

### Where classified data can go

`aibom data-flows .` joins the agents with `aibom-data.yaml`, which states what data is
sensitive, where it may go, and what controls that. It keeps apart what *can* be sent and
what a record shows *was* sent, and controls that are missing from controls that nobody
confirmed. Format and meaning of each state: [data manifest](data-manifest.md).

### Scanning again after a change

With `--cache-dir`, a scan keeps what it found and analyzes only what changed the
next time. The report is the same as without it, except for `stats.cache`, which
says how many files were reused.

```bash
aibom scan . --cache-dir ~/.cache/aibom
aibom diff ./before ./after --cache-dir ~/.cache/aibom
```

```text
Cache: 836 file(s) reused, 4 analyzed
```

A file is analyzed again when any of these changed:

- the file itself, or its path;
- a file it imports or that imports it, over any number of steps, or what one of
  those imports resolves to (`tsconfig.json` included);
- the set of disabled detectors;
- any code of this tool, the Python version, or pydantic.

Manifests, lockfiles, risk rules, `--min-confidence` and `--ignore-rule` are never
taken from the cache. Agent identity analysis (`--identity-manifest`,
`--agent-privileges`, `--capabilities`) does not use it.

Without the option nothing is stored. The directory must be outside of what is
scanned (exit code 2 otherwise), because whoever can write to it can hide a
finding: in CI, do not restore a cache that an untrusted pull request could have
saved. It holds component and import names, relative paths, hashes and the redacted
evidence of a report, but no source or prompt text. Entries unused for 30 days
are deleted; the file `aibom-scan-cache.sqlite` can be deleted at any time.

On the 840 files of `python -m benchmark.performance.measure` a repeated scan took
0.75 s instead of 2.71 s, and the first scan with a cache 2.86 s
([conditions](../benchmark/reports/performance-latest.md)).

### Configuration (organization policy as code)

Scan defaults are read from `aibom.toml` at the target root, or from
`[tool.aibom]` in the target's `pyproject.toml`. Explicit CLI flags always
override the config; `--no-config` ignores it entirely. Unknown keys are
rejected loudly so a typo can't silently weaken the policy.

```toml
# aibom.toml — committed next to the code, one policy for every pipeline
fail_on = "high"
fail_on_incomplete = true               # a file that cannot be analyzed fails the scan
min_confidence = 0.6
disable_detectors = ["python.openai.ast"]
ignore_rules = ["TDR-004", "OSV-*"]     # exact IDs or 'PREFIX-*' families
lockfiles = true                        # resolve transitive deps + artifact digests

# CISA 2026 minimum elements about the SBOM document itself
sbom_author = "Acme Security"
sbom_supplier = "Acme Inc"
sbom_lifecycle = "pre-build"            # design|pre-build|build|post-build|operations|…
```

Detector IDs: `python.openai.ast`, `python.anthropic.ast`,
`python.huggingface.ast`, `python.prompt-flow.ast`,
`javascript.prompt-flow.ast`, `python.security-signals.ast`, `legacy.regex`.

Suppressed rules are excluded from the findings, the security score, and the
`--fail-on` gate. The web API never applies a scanned repository's own config —
a third-party repo can't silence its own findings.

Rules that a repository must not be able to relax belong into a
[policy of the organization](policy.md) (`aibom policy-check`).

### GitHub Code Scanning

```yaml
- run: |
    pip install "git+https://github.com/d01ki/AIBOM-Inspector"
    aibom scan . --sarif findings.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: findings.sarif }
```

## Risk rules & scoring

Findings are **deterministic and rule-based** (no LLM in the loop). Each carries a
severity, a `file:line` evidence trail, and a remediation.

The `OWASP` column maps each rule to a category of the
[OWASP Top 10 for LLM Applications v2.0](https://genai.owasp.org/llm-top-10/). It says which risk the
finding belongs to — it is not a claim of certification.

| ID | Check | OWASP | Default severity | Needs `--resolve` |
|---|---|---|---|---|
| TDR-001 | Pickle-based weight format (arbitrary code exec on load) | LLM03 | High | — |
| TDR-002 | Model reference without a pinned revision | LLM03 | Medium | — |
| TDR-003 | Name impersonates a popular model family (typosquat) | LLM03 | High | — |
| TDR-004 | Missing model card | LLM03 | Low | ✔ |
| TDR-005 | License missing / non-SPDX / unrecognized | LLM03 | Medium–Low | ✔ |
| TDR-006 | Very low adoption (verify author) | LLM03 | Medium | ✔ |
| TDR-007 | Hardcoded secret near an AI call | LLM02 | Critical | — |
| TDR-008 | Dataset with no provenance metadata | LLM04 | Low | — |
| TDR-009 | `trust_remote_code=True` | LLM03 | High | — |
| TDR-010 | Deprecated / superseded model referenced | LLM03 | Medium | — |
| TDR-011 | MCP server exposes an LLM-invokable tool surface | LLM06 | Low | — |
| TDR-012 | AI package declared without a pinned version | LLM03 | Low | — |
| AIBOM-PROMPT-004 | Untrusted input flows into system/developer instructions | LLM01 | High | — |
| AIBOM-IMPACT-001 | Untrusted privileged instructions reach a directly bound tool whose model-controlled parameter flows into a high-impact operation | LLM01 + LLM06 | Critical–Medium | — |
| AIBOM-IMPACT-002 | A remote user's message reaches an agent that directly binds such a tool | LLM01 + LLM06 | High–Low, Info when every call needs approval | — |
| AIBOM-IMPACT-003 | An agent that directly binds such a tool also reads external content: a page-reading or web-search tool, or a URL the user chose | LLM01 + LLM06 | High–Low, Info when every call needs approval | — |
| OSV-* | Known vulnerability in a pinned AI package (OSV.dev) | LLM03 | per advisory | ✔ (network) |

LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure ·
LLM03 Supply Chain · LLM04 Data and Model Poisoning · LLM06 Excessive Agency.
The categories this tool does **not** cover are as informative as the ones it
does: LLM05 (Improper Output Handling), LLM07 (System Prompt Leakage), LLM08
(Vector and Embedding Weaknesses), LLM09 (Misinformation) and LLM10 (Unbounded
Consumption) need runtime behavior, which a static scanner never observes.

**Headline status:** every result leads with *Action required* (any critical or
high finding), *Review* (medium/low only) or *No findings from the applied rules*.
The hygiene score below is secondary and is never a pass/fail verdict: a
repository with a critical finding is "Action required" even at 76/B.

**Known vulnerabilities (OSV):** OSV records that describe the same issue (GHSA,
PYSEC, CVE aliases) are merged into one finding listing every id and each
database's severity; the finding takes the highest rating. Fixed versions come
only from the package's release ranges, never from a Git commit. A failed or
skipped lookup is reported under the result's analysis limits, not as "no
vulnerabilities".

**Supply-chain hygiene score (0–100, secondary):** each of the four categories {integrity, provenance,
licensing, configuration} starts at 100 and loses points per finding
(critical 40 / high 20 / medium 10 / low 3, floored at 0, counting at most
3 findings per rule). The overall score is `0.55 × mean + 0.45 × worst category`,
so one wrecked category cannot be averaged away by categories with no components.
An empty inventory renders as "no AI components detected", not as 100/A. The
formula is printed in the report itself for reproducibility.

Run the focused impact and identical-component drift demo:

```bash
aibom demo
```

## Web app

`./aibom ui`, open the printed URL, then click **Explore demo**: two bundled
revisions with the same components, where one changed line lets an HTTP parameter
reach the instructions of an agent whose tool runs shell commands. It runs offline.
After that, paste a repository URL under **Analyze**, or compare two refs of a public
repository under **Security Drift** (`POST /api/diff`). [web-ui.md](web-ui.md)
explains the pages. Without Docker:

```bash
pip install -e ".[server]"         # in the venv from "Install without Docker"
aibom serve                        # then open http://localhost:8000
```

**The page is only the interface; the analysis runs on the backend.** Served by
`aibom serve` they are the same origin and it just works. If you host `web/`
somewhere static (GitHub Pages, a CDN), the page checks for a backend on load
and asks for its address — the **Analysis backend** field under *Advanced options*, remembered in the
browser, or `?api=https://backend.example.com` for a shareable link (the
visitor confirms it once with *Use this backend*; a link never switches the
backend silently). Point it at
a backend reachable over HTTPS whose `AIBOM_CORS_ORIGINS` lists your page's
origin (for example `https://<user>.github.io`). CORS is off by default; a
page served by the backend itself needs none.

The backend shallow-clones the URL into a throwaway temp dir, runs the same
static pipeline as the CLI, and returns JSON — it **never executes the cloned
code**. At most `AIBOM_MAX_CONCURRENT_SCANS` (default 4) clones run at once; a
request over the cap gets `503` with `Retry-After`. Each client may run
`AIBOM_MAX_SCANS_PER_CLIENT` (default 2) at once and start
`AIBOM_SCANS_PER_MINUTE` (default 6) per minute, else `429`; behind a proxy
set `AIBOM_TRUSTED_PROXY_HOPS` (the number of proxies) so clients are told apart
by address. Bodies over `AIBOM_MAX_BODY_BYTES` (64 KiB) get `413`, and git
is stopped once the clone passes `AIBOM_MAX_CLONE_DISK_MB` (default twice
`AIBOM_MAX_CLONE_MB`). Clone URLs are validated against a host allowlist (github.com,
gitlab.com, bitbucket.org, codeberg.org) and passed to git as argv, not a shell
string.

| Endpoint | Purpose |
|---|---|
| `POST /api/demo` | Offline built-in impact scan; no URL or network |
| `POST /api/demo/report` | Self-contained report for the built-in demo |
| `POST /api/scan` `{repo_url, ref?, resolve?}` | Inventory + CycloneDX + findings + score + dependency graph (JSON) |
| `POST /api/scan/stream` `{repo_url, ref?, resolve?}` | The same scan as NDJSON: one `{"stage": ...}` line per step, then `{"result": ...}` or `{"error": ..., "status": ...}`; disconnecting stops the scan before its next step |
| `POST /api/report` `{repo_url, resolve?}` | Self-contained HTML report |
| `POST /api/sarif` `{repo_url, resolve?}` | SARIF 2.1.0, identical to `aibom scan --sarif` |
| `GET /api/results/{result_id}/report` | HTML report of a recent scan (`result_id` from its payload), no second clone; 404 once expired (15 min) |
| `GET /api/results/{result_id}/sarif` | SARIF of a recent scan, same rules |
| `POST /api/demo/sarif` | SARIF for the built-in demo |
| `POST /api/diff` `{repo_url, base_ref, head_ref}` | Behavioral drift between two revisions, whether the component inventory is identical, and `source_changes`: the changed lines of the cited source files, without prompt text and credentials |
| `POST /api/diff/demo?language=python\|typescript` | Offline identical-components drift demo |
| `GET /api/health` | Liveness + version |

`/api/diff` pins each side to a branch, tag, or commit SHA with a one-revision
shallow fetch. Refs are validated before they reach git and passed as argv, so a
ref can neither inject a flag nor name a revision range.

The UI renders `impact_paths` and `exposure_paths` above the interactive
dependency graph. Reachable-tool paths state the potential consequence first, while
retaining the direct binding, controlled parameter, operation, confidence, and
evidence needed to audit the claim.

API responses include `analysis_scope`: risk and graph claims use
`production`, while test/example/docs entities remain available in the full
inventory and CycloneDX output. To assess a fixture as the target itself, scan
that fixture directory directly (as `aibom demo` does).

## What it detects

| Component | Signals |
|---|---|
| **Models** | Python AST-confirmed OpenAI/Anthropic calls, `from_pretrained(...)`, `pipeline(model=...)`, variables/dictionaries/f-strings/environment defaults, `repo_id=`, HF URLs, and weight files (`.safetensors`, `.gguf`, `.pkl`, `.bin`, …) |
| **Datasets** | `load_dataset(...)` |
| **Prompts** | template files, hardcoded system prompts, OpenAI Responses/Chat/Completions/Assistants, OpenAI Agents SDK instructions, and Anthropic Messages/Completions sinks, with bounded source-to-sink paths for HTTP, CLI, environment, file, retrieval, and database inputs |
| **Agents / capabilities** | LangChain/LangGraph constructors plus OpenAI Agents SDK direct tool bindings; bounded tool-parameter flow into command execution, filesystem writes/deletes, network egress, and external actions |
| **Services** | provider SDK imports in Python **and JS/TS** (`openai`, `anthropic`, `@anthropic-ai/sdk`, …), explicit `base_url`, MCP client configs (`mcpServers`), **MCP server implementations** (Python `mcp`/`FastMCP`, TS `@modelcontextprotocol/sdk`) |
| **TypeScript / JavaScript prompts & tools** | syntax-aware sinks (`generateText`/`streamText`/`generateObject` from `ai`, `new Agent({instructions})` from `@openai/agents`, `chat.completions.create`, `responses.create`, `messages.create`), sources (Next.js `request.json()`, Express `req.body`/`query`/`params`, MCP tool parameters, `process.argv`/`env`, `searchParams`), direct tool bindings (`tools: { name: tool({ execute }) }`, `tools: [boundTool]`), and operations inside them (`child_process`, `fs` writes/deletes, `eval`/`vm`, state-changing `fetch`/`axios`) |
| **Packages** | **every** dependency declared in `requirements*.txt`, `pyproject.toml`, `Pipfile`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`, `Gemfile`, `composer.json`, `*.csproj` — PyPI, npm, Go, crates.io, Maven, RubyGems, Packagist, NuGet — with version + purl. AI/ML-ecosystem packages are flagged `ai`, and that AI layer is what the risk rules, graph, and score focus on |
| **Other languages** (Go, Java, Kotlin, Rust, Ruby, C#, PHP, Swift, Scala) | pattern-tier only: model ids, provider SDK imports, prompt constants (`static final String SYSTEM_PROMPT = …`, `const SYSTEM_PROMPT: &str = …`, `systemPrompt := …`), MCP configs, secrets. **No** tool-reachability or drift verdicts — those need a parse tree |

## Design principles

- **Static only.** The scanner reads text. It never imports, executes, or unpickles anything.
- **Evidence-backed.** Every entity carries `file:line` + the matched pattern + a confidence.
- **Deterministic.** Detection and (planned) scoring are rule-based and reproducible; LLM assistance is opt-in and limited to *explaining* findings, never producing them.
- **Local-first.** No SaaS, no telemetry, air-gap friendly.

## Development

```bash
uv run pytest            # tests
uv run ruff check .      # lint
uv run mypy              # types
python benchmark/evaluate.py  # precision/recall benchmark
```

The benchmark covers three deterministic local fixtures plus a
[pinned public evaluation](../benchmark/reports/external-latest.md) over 20
repositories across Python, TypeScript/JavaScript, Go and one five-language MCP
repository.

Public corpus (2026-10-18): 20 pinned repositories, 9 positive and 11
negative, ground truth written before scanning. On its first run over the 13
newly added cases the scanner scored **precision 0.913, recall 0.661** — that
is the independent number, and it is kept frozen. The defects it exposed were
fixed (each with a failing-first regression test), after which the same corpus
scores precision 0.966, recall 0.869: regression evidence, not
generalization. The 11 negative repositories produced no false positive in
either run. Small repositories only; see [limitations](limitations.md).

Implementation details: [architecture](architecture.md),
[detection methodology](detection-methodology.md),
[benchmark methodology](benchmark-methodology.md), and
[known limitations](limitations.md).

### Releasing

Publishing is automated via [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/)
(OIDC — no tokens). One-time: add a trusted publisher on PyPI for this repo,
workflow `release.yml`, environment `pypi`. Then push a tag:

```bash
git tag v0.1.0 && git push origin v0.1.0   # builds, twine-checks, and publishes
```

## What a report does not contain

Reports are made to be shared, so every output (terminal, JSON, CycloneDX,
SARIF, HTML, Web API) leaves out the following. There is no option to turn this
off; the source is at the `file:line` of the evidence.

| Left out | Shown instead |
|---|---|
| provider keys, tokens, and values assigned to a credential name | `<redacted>` |
| logins in URLs of any scheme, including `git+https://` in manifests and lockfiles | the URL without them |
| prompts and other sentences in quoted source | `<text omitted>`; the prompt is identified by its SHA-256 |
| the path of a scanned directory | its name, such as `my-app` |

```console
$ aibom scan ./my-app -o inventory.json
# "target": "my-app"
# "snippet": "Agent(name=\"ops\", instructions=\"<text omitted>\", tools=[run])"
```

`metadata.series_id` is the same for every scan of one directory or URL, and
tells apart two directories with the same name. A rejected API request (422)
names the wrong field without repeating its value.
