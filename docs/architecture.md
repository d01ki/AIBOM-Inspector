# Architecture

AIBOM Inspector is an offline-first static analysis pipeline. Scanned code is
read and parsed, but never imported or executed.

```text
CLI / HTTP API / web UI
  -> run_scan
     -> RepoCollector
        -> pre-pass: parse every .py / JS / TS file once -> ProjectIndex
           (module + symbol index, import/re-export/tsconfig-paths resolution)
        -> per-file detector registry (Python AST, JS/TS subset AST),
           each with ScanContext.project for bounded cross-file resolution
        -> legacy regex compatibility detector
        -> generic model-file detector
     -> DependencyCollector / LockfileCollector (packages + lockfile depends_on edges)
     -> component linker (model -> provider service, component -> imported SDK package)
     -> Inventory normalization and deduplication
     -> optional metadata/vulnerability resolvers
     -> exposure + agent capability impact paths (evidence level, nodes)
     -> deterministic risk rules and score
  -> JSON / CycloneDX / SARIF / graph / self-contained HTML

Baseline scan + candidate scan
  -> BOM comparison (identical? over which entity types?)
  -> path matching: prompt slot, then line/file/rename-insensitive semantic key
  -> exposure-path and impact-path comparison (added/removed/changed/unresolved)
  -> component / usage / finding comparison
  -> drift JSON, severity-gated CLI (unknown never gates), compare view in the UI
```

```mermaid
flowchart TD
    A[Source files / syntax parsers] --> B[Module & symbol index]
    B --> C[Import / export / alias resolution]
    C --> D[Bounded interprocedural flow]
    D --> E[Source / prompt role / agent / tool binding / operation]
    E --> F[Evidence-backed impact paths]
    F --> G[Behavioral drift comparison]
    G --> H[CLI / API / web UI / SARIF / CycloneDX]
```

## Dependency map

The graph (`graph.py`, the UI's Dependencies tab, CycloneDX `dependencies`)
only draws an edge that a scanned line proves:

| Edge | Source | Evidence |
|---|---|---|
| `package -depends_on-> package` | `LockfileCollector` | the lockfile line declaring the dependency; only between packages that lockfile resolved |
| `model -served_by-> service` | `linking.py` | the line where the model's provider was attributed; the service must also have been found |
| `model/service/dataset -depends_on-> package` | `linking.py` | the import of the package in a file that evidences the component; package and component must share a provider family, and dataset loaders link only to datasets |
| `prompt -flows_to-> model` | prompt-flow detectors | data-flow evidence |
| `prompt -invokes-> tool` | `tools.py` (`link_tools`) | the agent constructor whose `tools=` binds the tool |
| `mcp tool -served_by-> mcp server` | `linking.py` | the tool's `@mcp.tool()` definition, in the one file that creates the server |
| `mcp server -depends_on-> package` | `linking.py` | the SDK import in the server file (`mcp`, `@modelcontextprotocol/*`) |
| `mcp config/prompt -invokes-> mcp server` | `linking.py` | the line naming the server script's repo-relative path (config 0.8; a prompt's file is co-location, 0.5); `my_server.py` does not match `server.py` |
| `agent -invokes/uses_prompt-> ...` | repo collector | the agent's construction line (co-location, confidence 0.5) |

Plain (non-AI) packages are drawn only when flagged or directly depended on by
an AI package, so a large lockfile does not flood the map; edges are drawn only
between drawn nodes. Not linked yet: `bun.lock` / `bun.lockb`,
PHP/Ruby imports, and models whose ID is chosen at run time.

`affected.affected_by` reads the map of one revision backwards, from a model, MCP server,
SDK or dataset to everything that uses it. It is the only step that follows relations from
one to the next: a shortest-path search that visits a component once, prefers proven to
assumed relations, and reports the limit that stopped it.

`data_flows.data_flows` joins the same agents with `aibom-data.yaml` (`data_manifest.py`):
who gets classified data, which ways out that agent has, and the state of each control.

`change_graph.compare_graphs` lays two revisions over each other for `/api/diff` and
the Compare view. It adds agents and what they use, from the analyses that know it:

| Edge | Source | Evidence |
|---|---|---|
| `agent -uses_model/uses_prompt/invokes-> ...` | `capability.py` | the agent's constructor or the model call |
| `agent/mcp server -runs_as-> identity` | `aibom-identity.yaml` | the manifest; a declaration, not a check |
| `agent -connects_to-> mcp server` | `agent_security/mcp.py` | the constructor and the client |
| `agent -delegates_to-> agent` | `agent_security/analyzer.py` | the handoff or agent-as-tool entry |
| `recorded tool -served_by-> mcp server` | `aibom-mcp.json` | the place in the manifest |

What changed inside an agent or a recorded tool is taken from `capability_drift.py` and
`mcp_manifest.py`, not judged again. The result is a flat list: nothing walks along the
relations, and the map's layout leaves out the links that close a cycle.

## Identity

`identity.assign_ids` runs once, after every collector and resolver. `Entity.id`
is the dedupe hash and the `bom-ref`; the logical ids are derived next to it, so
published references keep their value. Drift matches prompts by the same order
(`prompts.ordered_prompts`) and agents by `logical_keys`. `Inventory.add_entity`
keeps two providers' components of one name apart; a provider that the pattern
layer only inferred from the name never causes a split.

## Organization policy

`org_policy.evaluate` applies the rules of an organization to the results above and detects
nothing itself. It takes the policy of the organization and the `[policy]` of the repository
as two separate inputs, so that the second can only add. See [policy.md](policy.md).

## MCP refresh

`mcp_refresh.py` turns approved exports of `tools/list` into numbered MCP manifests and compares
them with `mcp_manifest.py`. It reads files only. See [mcp-refresh.md](mcp-refresh.md).

## BOM import

`bom_import.py` reads a CycloneDX document into an inventory of its own, which stays apart from
the results of a scan. `bom_signature.py` says whether the caller's key made its signature. What
was not read from the document is reported as lost. See [bom-import.md](bom-import.md).

## Result store

`aibom.store` keeps results in PostgreSQL. It is optional: only `aibom store` uses it, and
the driver is imported on first use. It takes the JSON of `aibom scan -o`, so it has no
judgement of its own.

- `database.py` connects, migrates (`migrations/NNNN_name.sql`, in order, each in one
  transaction, never edited after release) and manages organizations.
- `results.py` has `OrgStore`, the only way to the results. It opens one organization.
- PostgreSQL decides what a login may see, by row-level security and by grants without
  UPDATE and DELETE. Each key and each reference contains the organization.
- A result is one `runs` row and one composition (`snapshots` and the tables below it),
  which every run with the same `snapshot_id` shares.

- `jobs.py` is the queue, a table: `SKIP LOCKED` gives a job to one worker, and a lease
  that is checked in the transaction of the result keeps a lost worker from storing.
- `worker.py` starts `scan_process.py` for each job, which calls the same `run_scan`.
- `finding_history.py` follows each finding over the runs, by the key that `drift.py` uses.
  `overview.py` has the queries; `dashboard.py` shows them on the loopback address.
- `prune()` in the database is the only way to delete, by the period of the owner.

The web API does not read or write the store, because it does not know who is asking.

## Detector boundary

`Detector` implementations receive an immutable `ScanContext` and emit
`Detection` objects. Each detection contains a normal inventory entity with:

- a stable detector ID;
- `file:line[:column]` evidence;
- declared/imported/instantiated/invoked state;
- `true`/`false`/`unknown` reachability;
- confidence factors;
- a value-resolution path;
- production/test/example/docs source context.

The registry supports per-detector disabling. `RepoCollector` parses each
Python and JS/TS file once, in a pre-pass, and shares the resulting syntax
trees between detectors and with the cross-file `ProjectIndex`.

## Exposure paths and behavioral drift

Whether a scan is complete is decided once, in `policy.analysis_quality`, from
the reason codes the collector records (`ScanStats.incomplete_reasons`). `scan`
and `diff` gate on it and the drift report carries it for both sides; it never
changes a severity. `coverage.analysis_coverage` counts all source files by
language and feature from the same facts; the CLI, the inventory JSON and the
web UI show that one result.

`build_exposure_paths` derives a path only when a prompt is proven
`user_controlled=True`. A path records the source kind, trust boundary, provider
sink, prompt role, consuming model, reachability, sanitized resolution steps,
confidence, and file/line evidence. Prompt content is never copied.

`aibom diff` compares two independently scanned inventories. Prompt entities use
a line-insensitive slot identity—source file, role, sink, and same-kind ordinal—
so unrelated line movement does not become remove/add noise. A newly proven
untrusted path into a system/developer prompt is a high-severity
`exposure_added` change even when the two revisions have identical component
sets.

`pr_summary.summarize` judges nothing again: it puts the component, path, capability and
MCP comparisons and both coverages into one result, and keeps "no change" apart from "not
analyzed". `render_markdown` treats every text from the scanned code as hostile.

`build_impact_paths` is stricter than a graph reachability join. It requires a
direct agent tool binding, a bounded flow from a tool parameter into a
recognized high-impact operation, and one way for untrusted text to get to that
agent, recorded as `path_class`: `instruction` (a confirmed privileged exposure),
`direct_input` (a remote user's message) or `external_content`. The last two are
rated one step lower. The derived `ImpactPath` records the model, tool, controlled parameter, operation,
severity, reachability, confidence, and source/sink/capability evidence.

## Cross-file analysis

`ProjectIndex` (`detectors/project.py`) holds every module parsed in a scan.
Detectors still run one file at a time; the index only answers "which module
and binding does this name refer to?" for the statically resolvable subset:

| Language | Resolved | Left unresolved |
|---|---|---|
| Python | `import a.b`, `from a.b import c`, `from ..x import y`, re-exports in `__init__.py`; unique module-name suffixes for `src/`-style layouts | `importlib`, `__import__`, `getattr`, methods on objects, ambiguous suffixes, single-segment names that are not project root modules |
| JS/TS | `./x`, `../x` (with extension and `index` resolution, `.js` meaning `.ts`), `export {a as b} from`, `export * from`, `import * as ns`, root `tsconfig`/`jsconfig` `paths` | bare package specifiers, dynamic `import()`, `extends`/project references, `export default function name` |

On top of it each language's tracer adds three steps, each recorded in the
prompt's `data_flow_path` with its own file and line:

- `call_argument` — a parameter of an ordinary function is bound to the
  argument at each resolved call site (up to 8 sites, 4 boundaries up);
- `call_return` / `return_value` — a call into a project function is traced
  through the callee's return expressions with its parameters bound to the
  call's arguments, so a helper that returns only literals sanitizes;
- `import_reference` — an imported module-level binding is followed to the
  module that defines it.

Tool bindings resolve imported tools (and imported `TOOLS` lists / barrels /
one level of tool factory), and capability search descends into project
helpers that receive a tool parameter. Reachability walks resolved callers to
an entrypoint in another file. A shared `Budget` caps visits per trace; cycles
are detected per module/function frame.

## Evidence levels

Every impact path has a `severity` (potential impact class of the reachable
operation) and an independent `evidence_level`:

| Level | Meaning | Gate |
|---|---|---|
| `proven_static` | every hop resolved; input is from a recognized untrusted source; route from an entrypoint resolved | may be Critical |
| `potential` | user-controlled, but taint crossed an `unresolved_call`, a bound was hit, or no entrypoint route was resolved | capped at High; `impact_severity` keeps the uncapped class |
| `unknown` | privileged prompt with a steerable bound tool whose input could not be resolved either way | INFO, never fails `--fail-on` |

## Compatibility migration

The legacy regex detector remains enabled. For syntactically valid Python,
provider/model invocation detection is owned by AST detectors while sanitized
source (comments and docstrings removed) still feeds legacy prompt, agent, MCP,
and risk-signal rules. If AST parsing fails, the complete legacy path runs and
the failure is recorded in `stats.parse_errors`.

Inventory identity remains `<entity type, normalized name>`, so existing entity
IDs and CycloneDX `bom-ref` values are stable. New analysis data is additive in
inventory JSON and is exported as `aibom:*` CycloneDX properties.

## Analysis policy view

The normalized inventory is complete across production, test, example, and
documentation contexts. Before risk evaluation, OSV mapping, graph projection,
or behavioral path synthesis, `production_view` removes entities and signals
that have only non-production evidence. It does not mutate or delete them from
the exported inventory. This prevents deliberately vulnerable golden fixtures
and detector source strings from becoming findings against the scanner that
contains them.

## Current detector modules

- `python.openai.ast`: OpenAI SDK, async/Azure clients, LangChain OpenAI.
- `python.anthropic.ast`: Anthropic SDK/Bedrock clients, LangChain Anthropic.
- `python.huggingface.ast`: Transformers, Diffusers, Datasets,
  SentenceTransformers, Hugging Face Hub, LangChain Hugging Face.
- `python.prompt-flow.ast`: OpenAI/Anthropic/OpenAI Agents SDK prompt sinks,
  sanitized source-to-sink paths, explicit agent tool bindings, and bounded
  tool-parameter-to-operation paths.
- `legacy.regex`: compatibility and non-Python textual patterns.
- `manifest.dependencies`: Python/npm dependency declarations.
- `generic.weight-file`: serialized local model files.

## Agent identity and privilege drift

`src/aibom/agent_security/` is a separate, opt-in layer
([agent-privilege-drift.md](agent-privilege-drift.md)). It never changes the
inventory, findings, CycloneDX or SARIF; its output lives under the
`agent_security` / `agent_privileges` JSON keys only.

```text
RepoCollector.index_project()  ──► analyzer.py ──► AgentSecurityReport (schema 1.0)
  (same ProjectIndex as a scan)     │  Agent(...) sites + _bound_tools()   (reuses prompt_flow)
                                    │  operations.py: boto3 call -> IAM action
                                    │  manifest.py + safeio.py: RUNS_AS (explicit only)
                                    │  iam.py: bounded Allow/Deny/Unknown
Inventory (run_scan) ──────────────►│  tool component IDs, untrusted-instruction flag
                                    ▼
             drift.py: compare_reports(baseline, candidate, bom_identical=compare_boms(...))
                                    ▼
                         PrivilegeDriftReport ──► render.py / JSON / demo (scenario.py)
```

| Module | Responsibility |
|---|---|
| `models.py` | Versioned Pydantic schema: agents, identities, policies, permissions, operations, capability paths, unknowns, graph, privilege changes, remediation |
| `safeio.py` | Workspace-confined path resolution, size limits, strict YAML subset |
| `manifest.py` | `aibom-identity.yaml` schema (extra keys forbidden, credential keys rejected) |
| `iam.py` | AWS identity-policy subset parser/evaluator; unsupported elements → unknown |
| `operations.py` | boto3 method → IAM action/hazard dictionary; resource ARN resolution |
| `analyzer.py` | Evidence-only edge construction and capability-path verdicts |
| `drift.py` | Stable-key comparison, severity vs certainty, remediation |
| `scenario.py` | Bundled Baseline → Candidate → Fixed scenario and artifact export |
| `mcp.py` | Static MCP server / client / config graph and tool-filter evaluation (P1-A) |
| `registry.py` | Operator-supplied approved-agent registry (P1) |
| `sarif.py` | SARIF 2.1.0 log for privilege-drift additions (P1) |

### One form for capabilities

`capability.py` translates the operations of the inventory (`ToolCapability`,
`ToolIngestion`) and of the agent security report (`ToolOperation`, MCP connections,
delegations, verdicts) into `AgentProfile -> ToolProfile -> Capability`. It detects
nothing itself, and turns what an analysis could not read into a `Gap`.
`capability_drift.py` compares two such lists. New detectors extend the sources; only a
new *kind* needs an entry in the translation tables.

`mcp_manifest.py` stands beside both: it reads the recorded `tools/list` answers of
`aibom-mcp.json` and compares two of them. Nothing in it comes from the scanned code.

## Backward-compatibility risks

- JSON consumers using strict `additionalProperties: false` must allow the new
  analysis fields.
- Valid Python files no longer report model names found only in comments,
  docstrings, or unused string assignments. This is an intentional precision
  correction.
- Entities with the same type and name are still merged across files; every
  evidence location and source context is retained.
- Reachability is same-file only in this release. `unknown` is used when there
  is no supported entrypoint or static dispatch cannot be established.

## Next migration slices

1. Extract remaining agent and MCP rules from the compatibility detector into
   independently tested detectors.
2. Add cross-file symbol/configuration resolution for YAML, JSON, and TOML.
3. Expand the call graph across imports before treating reachability as a CI gate.
4. Add MCP capability nodes and cross-file prompt paths to the graph.
