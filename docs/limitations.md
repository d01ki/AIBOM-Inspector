# Known limitations

## Language coverage is two-tier

- **Python and JavaScript/TypeScript** are parsed into a syntax tree, so they
  get prompt-flow, blast-radius and drift analysis.
- **Go, Java, Kotlin, Rust, Ruby, C#, PHP, Swift and Scala** are read by the
  pattern layer only: dependencies, model ids, provider SDK imports, prompt
  constants and secrets. They **never** yield an impact path, an exposure path
  or a drift verdict, because those claims need a parse tree to be honest.
  Anything else — every other language, and any construct the regex rules do
  not name — is not analyzed at all.
- `asset_id` tells prompts and agents, which have no name in the code, apart by
  file, kind and order. Moving lines keeps it. Inserting a prompt or agent of the
  same kind *before* another one in the file shifts the ids of the later ones, and
  renaming a file changes the ids of the prompts, agents and tools in it.
  An asset first seen without a provider gets another `asset_id` once one is known.
- Model facts: an Azure deployment is recognized in Python only
  (`AzureOpenAI`, `AzureChatOpenAI`), and not for a client kept in an attribute
  such as `self.client`. A deployment name does not say which model it serves.
- `resolved_revision` is the hub's answer at lookup time. An `--hf-cache` entry
  has no expiry, so for a branch it can be an old one. Entries cached without a
  commit hash have the reason `not_reported`.
- License, base models and datasets from a model card are the publisher's claims.
  Nothing checks them. Weight files over 100 MB are not hashed.
- `stats.coverage` counts files, by extension, as analyzed, partial,
  unsupported, failed or excluded. It is **not a detection rate**: 100% means
  every in-scope file was processed, not that everything in it was found.
  JS/TS path analysis is always `partial`, because its parser models a subset
  and does not report what it skipped. Files under ignored directories
  (`node_modules`, `.venv`, …), files with an extension outside the language
  list in `coverage.py`, and dependency manifests are not counted.
- Dependency manifests are parsed for PyPI, npm, Go, crates.io, Maven,
  RubyGems, Packagist and NuGet. Lockfiles are read for **npm
  (`package-lock.json`, `pnpm-lock.yaml` v5/v6/v9, `yarn.lock` classic and
  berry), PyPI (`Pipfile.lock`, `poetry.lock`, `uv.lock`,
  hash-pinned `requirements*.txt`), crates.io, Packagist and RubyGems**, which
  is where transitive components and artifact digests come from. Without one of
  those lockfiles, transitive dependencies are absent — the emitted SBOM says
  so in `cisa:coverage` rather than implying completeness. The YAML
  lockfiles are read by a small built-in reader for the subset package
  managers write (no YAML dependency); a construct outside it is skipped, not
  guessed. yarn classic does not mark direct dependencies, so their scope
  comes from `package.json`. The pnpm version that a lockfile pins for itself
  is not listed as a dependency. `bun.lock` / `bun.lockb` are not read; when one is present, the
  analysis limits and `cisa:coverage-note` name it as found but not parsed;
  `go.sum` records module-tree hashes rather than artifact digests, so it is
  not used (`go.mod` already lists resolved versions).
- Dependencies are never resolved over the network: what is not in the
  repository is not in the BOM.
- Maven version resolution follows a single `${property}` indirection in the
  same POM. Parent POMs, `dependencyManagement`, BOM imports and Gradle version
  catalogs are not resolved, so some versions stay unknown.

- Reachability and prompt flow are **cross-file but bounded** (since 2026-10).
  A project-wide index resolves the statically resolvable subset of imports:
  Python absolute and relative imports (`import a.b`, `from ..x import y`,
  re-exports through `__init__.py`), and JS/TS relative specifiers,
  `export { a as b } from`, `export * from`, namespace imports and
  `tsconfig.json` `paths` of the `"@/*": ["./*"]` shape (root tsconfig/jsconfig
  only; no `extends`, no nested project references). Across that subset the
  tracers follow a parameter to its resolved call sites, a call through the
  callee's `return` values, and an imported constant to its definition.
- What stays unresolved, and is reported as `unknown` rather than safe:
  bare package specifiers (code in `node_modules`/site-packages is never read),
  dynamic `import()`/`importlib`/`getattr`, method calls on objects
  (`self.helper(x)`, `client.build(x)`), dependency injection, decorators that
  wrap a function, monkey patching, framework-generated routes, and a module
  name that matches more than one file (`svc_a/tools/x.py` and
  `svc_b/tools/x.py` for `import tools.x`) — ambiguity is never guessed.
- Bounds: 4 call boundaries, 8 call sites per function, 4,000 expression visits
  per trace, 6 re-export hops, 3 helper levels below a tool. A path cut by a
  bound carries an `analysis_budget_exhausted` step and cannot be proven.
- Untrusted input passing through a call the index cannot see is assumed to
  propagate (an `unresolved_call` step). That keeps the flow, but marks any
  resulting path `potential`: it is never reported as Critical. A small list
  of pure transformations (`str`, `.format`, `.join`, `.strip`, `String`,
  `.trim`, `JSON.stringify`, ...) does not weaken a proof.
- Sanitization is recognized only structurally: a helper whose `return`
  values do not depend on the tainted parameter (an allowlist returning
  literals) breaks the flow. A sanitizer that returns a transformed version of
  its input (`re.sub`, `escape`) is not trusted.
- Values loaded through arbitrary config-loader functions are unresolved;
  cross-file YAML/JSON/TOML linking is not implemented yet.
- JavaScript/TypeScript uses a **bounded subset parser**, not a spec-compliant
  one. It models bindings, calls, members, objects, template literals, and
  function bodies, and skips type-level syntax. Constructs it does not model
  degrade to `Unknown` rather than raising, so a file can be partially analyzed
  without any signal that a specific expression was skipped. JSX children,
  `with` blocks, and label/`switch` control flow are not represented.
  `export default function name()` is not indexed as the `default` export.
- JS/TS prompt sinks and dangerous operations come from a fixed list (Vercel AI
  SDK, OpenAI Agents, OpenAI/Anthropic Node SDKs; `child_process`, `fs`,
  `eval`/`vm`, state-changing `fetch`/`axios`, mailer sends). LangChain.js
  chains, custom provider wrappers, and framework middleware are not modeled.
- JS/TS model ids reached through the Vercel AI Gateway are recorded as
  *invoked* only when the `gateway.languageModel(...)` argument resolves
  statically (also through an imported object). Ids in a model catalog are
  recorded as *declared* only, and only when the codebase imports an AI SDK and
  the id has a known vendor prefix (`openai/`, `anthropic/`, `xai/`, ...). A
  runtime-selected id (a function parameter, `process.env`) is never invented.
- Drift matches paths by prompt slot (file/role/sink/ordinal), then by a
  semantic key (source kind, sink kind, trust boundary, bound capability
  signature) that ignores files, lines and function names. The semantic key
  only matches a sink that moved: its old file lost one and its new file gained
  one, or the same file serves it from the same route in another order. Two
  different paths are still read as one when both sinks are in the same file and
  neither has a known route.
- A variable is traced through every assignment that can reach its use (both
  sides of a branch, loops, `+=`, `list.append`, `array.push`). Branch
  conditions are not evaluated, so a path guarded by a condition that never
  holds is still reported. Not followed: attributes (`self.prompt = q`), a
  module variable changed inside a function (`global`, or a closure in JS/TS),
  and which key of a dictionary was replaced (`config["system"] = q` makes the
  whole dictionary `unknown`). A property is told apart from its neighbors only
  in a literal object or dictionary without a spread; otherwise one untrusted
  property counts for the whole object.
- The result of a call whose code is not in the project is `unknown` even when
  its arguments are constants: `load_page("https://…")` may return anything.
- A file with a Python syntax error, or over 2 MB, has no path analysis. The
  scan lists such files, `--fail-on-incomplete` turns them into a failure, and
  `aibom diff` reports a file the baseline could analyze and the candidate
  cannot as a High change. The JS/TS parser is tolerant and never reports a
  syntax error, so a badly broken JS/TS file is analyzed in part, silently.
- `analysis_quality` in a drift report (`complete` / `incomplete`) only says
  whether every production Python and JS/TS file was read and parsed. `complete`
  does not mean that every construct in them is supported, that other languages
  had path analysis, or that nothing was missed. A directory that cannot be
  listed is skipped and not counted.
- An agent is followed from its run call to `Agent(...)` through assignments,
  imports and factories (in JS/TS, a factory with one `return`). Not followed: an
  agent passed as a parameter
  (`def ask(agent, q)`), handoffs, `agent.clone(...)`, agents used
  as tools, agents stored in attributes or containers, and manual tool loops
  that pass JSON schemas in `tools=`.
- For `ShellTool`, `ComputerTool` and `ApplyPatchTool` the code that carries out
  the action is not judged: an executor that runs in a sandbox, or an editor that
  asks before it writes, is reported all the same. Not reported: a shell tool
  whose settings cannot be read, hosted containers and code interpreters (also
  when they have network access), `SandboxAgent`, and the shell, computer and
  editor tools of the Vercel AI SDK providers unless their `execute` contains a
  recognized operation. What a computer tool sees on screen is not counted as
  external content.
- An agent without `instructions` whose run call is not found
  has no `AIBOM-IMPACT-003` path.
- Approval settings are read from the code. Whether the installed SDK version
  honors `needsApproval` or `toolApproval` is not checked.
- Tests are left out of findings: test directories, and `*.test.ts`, `*.spec.ts`,
  `*_test.py` or `__tests__/` beside the source. In the latter group a string in a
  provider's key format is still reported (TDR-007); in `tests/` it is not.
- Hardcoded secrets are recognized by the provider's key format (OpenAI,
  Anthropic, Hugging Face, Groq, Google, AWS access key ids, GitHub) or by a
  name ending in `api_key`, `secret`, `token`, `password` or `access_key`. A
  secret under another name is missed, and so is one in a Python comment. Values
  with spaces, single words in a mapping, and names of other variables are
  treated as text.
- "Component BOM unchanged" means: the same set of non-prompt entities (models,
  packages, services, agents, datasets) with the same names, versions and
  security metadata. Prompts are excluded from that verdict on purpose and are
  compared as exposure and impact paths.
- Trust-Boundary Drift proves static paths, not runtime exploitability. A
  framework guard or sanitizer outside the supported tracer can remain
  invisible, and `unknown` is never treated as safe.
- Agent capability impact analysis recognizes explicit bindings only — OpenAI
  Agents SDK `tools=[...]` in Python (also an imported tool or an imported
  `TOOLS` list), and `tools: {…}` / `tools: [...]` in TypeScript (also an
  imported tool, through barrels, or one level of tool factory) — over a small
  high-confidence operation set per language. Dynamic tool registries, wrapper
  decorators, policy middleware, approvals decided at run time, and
  provider-side guardrails are not modeled.
- An impact path proves that model-controlled tool parameters can reach an
  operation; it does not prove that a model will select the tool, that an
  attacker can produce the required arguments, or that runtime exploitation
  succeeds. The UI and finding text label the consequence as potential.
- Tool inventory and the MCP capability graph cover: Python `@function_tool`,
  LangChain `@tool`, MCP `@<server>.tool()` (in a module importing `mcp` or
  `fastmcp`); TypeScript `server.tool(...)` / `server.registerTool(...)` (in a
  module importing `@modelcontextprotocol/sdk`) and `tool({...})` from `ai` or
  `@openai/agents`, including `const make = (deps) => tool({...})` factories.
  Not covered: `server.setRequestHandler(CallToolRequestSchema, ...)` dispatch
  tables, tools registered in a loop or from a registry object, MCP server
  configuration (`mcpServers` JSON) mapped to the server code, and tool
  descriptions/schemas (a description is never used as evidence of danger).
- A registered MCP tool whose parameter reaches an operation is
  `potentially_reachable` because the MCP client chooses its arguments;
  authorization middleware, per-tool approval and client-side confirmation are
  not modeled. Such a change is reported at most as High.
- A binding is matched to a tool definition by name; with several tools of the
  same name, only a capability-location match counts, otherwise the binding is
  left unmatched.
- Tools are not scored by the benchmark: no curated ground truth lists tools
  yet, so the `Tools` row stays N/A.
- Runtime observations are not imported, so `runtime_observed` is always false.
- The external benchmark covers 20 pinned public repositories (9 positive,
  11 negative; Python, TypeScript/JavaScript, Go and one five-language MCP
  repository) plus three local fixtures. Small repositories only: a case
  counts once every component has been hand-reviewed, which is not possible on
  a 10k-file tree, so large frameworks and monorepos are not represented.
- The first run on the 13 newly curated cases is the only independent number:
  precision 0.913, recall 0.661 (frozen in `reports/external-20-unseen.md`).
  The defects it exposed were fixed, after which the same corpus scores 0.966 /
  0.869 — regression evidence, not generalization. All 11 negative
  repositories produced no false-positive *component* in either run.
- Risk findings are not component-free on those repositories: the
  hardcoded-secret rule (TDR-007, regex tier) fires on a placeholder token
  inside a JSDoc usage example in `sindresorhus/ky`
  (`source/types/options.ts:409`). Comments are scanned on purpose, since a
  real credential in a comment is still a leak, so such examples remain a
  known false-positive source (found by `benchmark/competitors/compare.py`).
- Still missed on that corpus (by design or not yet supported): model ids
  registered with a plugin framework rather than passed to an SDK call (the
  `llm` plugin in simonw/llm-claude-3), prompts passed to a sink only through
  `**kwargs`, and model ids that appear only in recorded test cassettes (found,
  but with test-file evidence instead of the source location).
- Attack-path accuracy (exposure and impact paths) is measured only on the
  checked-in positive/negative/unknown fixtures, not on public repositories.
  Component inventory accuracy and path accuracy must not be conflated.
- The scanner identifies references and risky configuration; it does not load,
  sandbox, or behaviorally test models.

## What counts as an "AI package"

Every dependency is inventoried. The `ai` flag, which the risk rules, graph and
score act on, comes from a curated allowlist per ecosystem with one scope:

- **In scope:** LLM provider SDKs, ML/DL frameworks, agent frameworks, MCP.
- **Out of scope:** vector stores (Chroma, Pinecone, Weaviate, Milvus, Qdrant,
  pgvector) and general cloud SDKs used to reach a hosted model (`boto3` for
  Bedrock, `google-cloud-aiplatform` for Vertex, `watsonx`). They are in the
  BOM with their purl, without the flag.

The allowlist lags new SDKs. A missing entry is a recall miss, never a wrong
claim.

## Agent identity and privilege drift

- Verdicts reflect only the **supplied identity policies**. SCPs, permission
  boundaries, session policies, resource-based and KMS key policies, role
  trust policies and `Condition` are not evaluated; `potentially_allowed` is not
  AWS effective authorization and `no_matching_allow_in_supplied_policies` is
  not proof that an operation is impossible.
- `NotAction`, `NotResource`, `Condition`, policy variables and `Principal` in
  an identity policy make a statement *unknown* whenever it could apply.
- Agent → identity comes only from `aibom-identity.yaml`; source code is never
  used to guess the runtime principal. Unmapped agents produce `unknown` paths.
- Only Python OpenAI Agents SDK `x = Agent(...)` / `x = Agent[T](...)`
  assignments are recognized as agents. Only boto3 client method calls in the
  tool body or in project helpers reachable through resolvable calls (≤3 hops)
  are recognized as operations. The client may come from `boto3.client(...)`,
  `boto3.Session().client(...)`, or a project factory function or
  `self._method()` whose every `return` is such a client for one statically
  known service. `boto3.resource`, dynamic dispatch, and helpers reached
  through callbacks or attributes the call graph cannot resolve are not seen.
  Missed operations mean missed paths (false negatives), so an empty result is
  not a clean bill of health.
- IAM actions for boto3 methods outside the built-in table are derived from
  the API name (`start_execution` → `states:StartExecution`) and carry the
  constraint `action-derived-from-api-name`. A few APIs need a different or
  additional IAM action, and the derived action can then be wrong.
- DynamoDB/Secrets Manager/IAM resources are not resolved to concrete ARNs, so
  resource-scoped grants on them evaluate to `unknown`.
- Delegation is one hop and only from inline `handoffs=[...]` /
  `tools=[x.as_tool(...)]` lists (an `as_tool` result may be held in a
  variable first) or `x.handoffs.append(...)` / `.extend([...])` on a known
  agent. Agents built by `clone(...)` and dynamically assembled lists are not
  followed; handoff guards, approvals and identity
  propagation are not analyzed, so delegated capabilities are always
  `unknown` for the parent and never gate CI.
- MCP analysis is Python-only and static: servers are never started, so
  only tools of a `FastMCP(...)` / `MCPServer(...)` defined in the repository
  are known: `@srv.tool` functions, and `srv.tool(...)(fn)` /
  `srv.tool(...)(self.method)` calls where `srv` is the module-level server or
  is passed into a registration function or method one call away. An MCP client
  passed into the function that builds the agent is resolved one call hop
  back; all callers must agree on the transport. A literal `require_approval`
  is recorded and marks matching paths `human-approval-required`. Whether a
  human actually reviews the call is not verified, and the verdict does not
  change. Remote (SSE / streamable HTTP) servers, servers launched from outside
  the repository, dynamically registered tools and non-literal launch
  parameters stay unknown. A non-literal `tool_filter` is treated as exposing
  every tool (conservative). TypeScript MCP servers are not linked yet.
- Registry matching is by `agent_ref` or `file:variable` alias only; renamed
  files or variables need an alias. MCP, JS/TS agents and cloud-side policy
  retrieval are not implemented.
- Extraction accuracy on external repositories has been measured only on a
  small held-out set (2 pinned cases, 65 items, ground truth by the tool
  author); see `docs/benchmark-methodology.md`, *Agent-security extraction
  accuracy*. Verdict accuracy is not measured on external repositories.
- The symlink-escape test is skipped on Windows hosts without symlink
  privilege; the containment check itself is platform-independent.

## Capability comparison

`aibom diff --capabilities` only orders and compares what the other analyses found, so
their limits above apply. In addition:

- The target is known for boto3 calls: the bucket, and the key or its fixed start when
  that is written in the call (`Key=f"team/{name}"`). A start that is put together
  elsewhere is not followed, and files, commands, URLs and mail recipients have no
  target. Widening one of those is not shown.
- Outside boto3, an operation counts when a parameter of the tool reaches it. Reading
  local files is not an operation yet.
- A tool whose code is not in the repository, such as `HostedMCPTool`, is listed for
  review when it is added. A change in its settings is not compared. What a remote MCP
  server offers is only known from an [MCP manifest](mcp-manifest.md#limits).
- An agent without a variable is known by its tools. If two such agents in one file
  both change, they can be paired the wrong way round. Renaming an agent and changing
  its tools at once reads as one agent removed and one added.
- Approval is the setting in the code: `needs_approval`, `needsApproval`,
  `toolApproval` and a literal `require_approval`. Whether a person really looks at the
  request is not known, and other frameworks' settings read as `null`.
- Effective permissions and executions are never checked; those fields exist so that
  they are not mistaken for the policy evaluation.

## Map of two revisions

- Agents, identities and MCP servers are in the map of the Compare view and in
  `change_graph` of `/api/diff`. The map of a single scan, the HTML report and the CLI
  do not have them.
- Handoffs, identities and MCP connections are known for the OpenAI Agents SDK in Python.
  For TypeScript and plain model calls the map shows the model, prompts and tools.
- A prompt has no name, so it is matched by its order in the file, as in the other
  comparisons. A tool or server that moved to another file is one removed and one added.
- An identity manifest is cited as a file, without a line. Recorded MCP tools are joined
  to a server by the name that the code gives it.

## What uses a component

- A file counts as a user if it names a model, dataset or MCP server or imports an SDK. A
  file that only imports such a file is not followed, and neither is a dataset through a
  training loop into the model that it trains.
- Only known AI packages can be a start. Imports are searched for them and for the packages
  that need them. A package whose import name differs from its name is found only if it is
  in the linker's table, and PHP and Ruby imports are not read.
- If a lockfile has several versions of a package, the inventory has one of them, so a
  search for another version finds nothing.
- Code in tests, examples and docs is left out. A component used only there is an error
  that says so.
- On the web server the answer comes from the kept scan, for 15 minutes by default.

## Pull request summary

- It shows what `aibom diff --capabilities --mcp-manifest` finds, so those limits apply.
  Privilege drift (`--agent-privileges`) and [data flows](data-manifest.md) are not in it.
- "Not known in the candidate" lists what the candidate has, whether or not it is new.
- Evidence is given as `file:line`, not as a link.
- Coverage counts files. A percentage that falls because files were added in a language
  without path analysis is shown, but does not change the result.

## Data flows

- The classification, approvals and records are what the project states. The tool checks
  that a named document exists, not what is in it.
- A flow is found per agent: it gets the data and has a way out. The value itself is not
  followed, so a tool that returns only a summary of the data counts as well. Data that
  code outside of an agent's tools sends is not found, and neither is a tool that reads the
  data and sends it on by itself, without an argument from the model.
- Only the model's provider is taken as the destination of a model call. An endpoint from an
  environment variable (`OPENAI_BASE_URL`), a proxy or a gateway is not seen.
- A host is named only if the code fixes it at the call, as a text or a module constant.
  For a TypeScript or JavaScript tool the address must be on the line of the call.
- Cloud reads, handoffs and MCP connections are known for the OpenAI Agents SDK in Python.
  For other agents, name the data by `tools` or `prompts`.
- What a local (stdio) MCP server sends on is listed as not known.

## Confidential text in reports

Redaction works on patterns. It can miss a credential in a form it does not know
that is assigned to a neutral name (`x = "..."`), and a quoted text of one or two
words that is not assigned to a prompt-like name. Names are kept, since they are
what the inventory is about: files, models, agents, tools, packages, and hosts.
A prompt is identified by an unsalted SHA-256, so somebody who already has a
text can confirm that it is the one in use. Read a report before publishing it.

## Governance evidence

- `aibom governance` lists evidence and never says that a framework or a law is met.
- Its items are a selection, compared with excerpts and, for ISO/IEC 42001, with descriptions
  by others. Hosted models have no revision that the scan could ask for.

## Organization policy

- It sees what the scan sees: a model or a host that is not detected breaks no rule.
- A destination is compared by its name. Who runs the host behind it is not checked.
- Stored runs do not name the hosts that tools send to; `egress` covers their model providers.
- Whether the check runs at all is decided by the pipeline, not by this tool.
- A policy result is computed by the client that stores it. A developer with direct access to
  the database can add a wrong one, as they can add a wrong scan. Approvals are not affected.
- An approval binds to what is declared. A model named with a branch (`main`) can change
  without another declaration, and then the approval still counts.
- The owner of the tables can change everything, the audit log included.

## Result store

- It knows database logins, not people. Who has the password of a login is that login.
- An owner of the tables, a superuser and a login with `BYPASSRLS` are not stopped by
  the separation of organizations: they can change the policy.
- A member with the right to add results can add a result that no scan produced. The ids
  are computed from the content, and nothing proves where the content comes from.
- "The state at a time" is the latest *scan* up to then, by the clock of the machine that
  scanned. An incomplete scan counts as well and is marked as such.
- A worker limits a scan by a process with limits, not by a container. The scanner runs
  nothing of what it scans, but git handles the repository in the same process group and
  with the network of the worker. Run the worker in a container of its own for more.
- The history of findings goes back 100 scans of an environment. A finding about a prompt
  or an agent is matched by its place in the order of the file, so one that is inserted
  before it can make it look resolved and new.
- What is ignored or left out is recorded since `stats.settings` exists. For older results
  a finding that an ignored rule hid counts as resolved.
- The memory limit is per process, and the limit of all files together is the one for
  cloned repositories. A member of an organization can falsify the progress of its jobs.
- File names, component names and redacted code lines are stored, see above.
- There is no single sign-on and no login in the browser. Who somebody is, is the login of
  the database; connect PostgreSQL itself to the company's directory (LDAP, Kerberos,
  certificates) if that is needed. The dashboard is for one person on their own computer.
- A project name is taken for the whole organization. Who adds a project with the name of one
  in another department is told that it cannot be used, and so learns that it exists.

## Scan cache

- Every file is still read, to see whether it changed, and components are still
  merged and linked again. A repeated scan is faster, not free.
- Files that import each other form one group, and a change in one of them
  analyzes all of them again. In a project where everything is connected, a
  change to any source file costs nearly as much as a full scan.
- Entries are protected against damage by a checksum, not against someone who can
  write to the directory.
- The web API and agent identity analysis do not use the cache.
