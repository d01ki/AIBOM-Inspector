# Detection methodology

## Evidence contract

Every reported entity is tied to source evidence. AST evidence includes the
detector ID, source kind, line/column span, a bounded snippet, and confidence.
No target code is imported, evaluated, or executed.

## Python analysis

The parser indexes imports and aliases, assignments by scope, parent nodes,
function calls, docstring spans, and known entrypoints. Provider detectors then
identify actual constructor/API calls rather than model-like strings alone.

The bounded value resolver supports:

- scalar string constants and variable references;
- dictionaries, lists, tuples, subscripts, and `dict.get`;
- static string concatenation and fully static f-strings;
- `os.getenv`/`os.environ.get` defaults;
- unresolved `os.environ[...]` references without exposing a secret value;
- one-hop wrapper-function argument tracing.

Unknown expressions remain `unresolved`; they are never converted into guessed
model names. Resolution steps are serialized so users can audit how a value was
derived.

## TypeScript / JavaScript analysis

JS/TS is parsed by `aibom.detectors.javascript`, a dependency-free tolerant
recursive-descent parser. There is no Node.js runtime, no `npm install` of the
target, no bundling, and no transpilation — the scanner reads text, exactly as
it does for Python.

The parser models only what the analysis needs: import bindings, `require()`,
variable and property bindings by scope, call and member expressions, object and
array literals, template literals (including nested `${…}`), and function bodies
including arrow functions. TypeScript type syntax — annotations, generics,
`interface`/`type`/`enum`/`declare`, `as`/`satisfies`, non-null assertions,
parameter modifiers, and decorators — is skipped rather than represented.

Tolerance is a contract, not an accident: unfamiliar or invalid syntax degrades
to an `Unknown` node and the parser resynchronizes at the next statement, so one
odd file cannot abort a repository scan. Bracket nesting is capped so a
pathological input cannot exhaust the stack.

The index it produces mirrors the Python one — import aliases (resolving npm
scopes and `node:` prefixes), scoped bindings, call sites, and entrypoint
classification. Entrypoints are recognized from framework-named exports
(`export async function POST`), router registrations (`app.post(path, handler)`),
and tool registrars (`server.tool(name, schema, handler)`). What makes an object
a router is how it was created (`new Hono()`, `express.Router()`) or, with a URL
path as the first argument, a name ending in `router`, `app` or similar. Python
routes work the same way (`APIRouter()`, `@chat.post("/send")`,
`app.add_api_route("/send", handler)`). A Python function that is passed to other
code is `unknown`, never unreachable.

`javascript.prompt-flow.ast` then applies the same reasoning as its Python
counterpart:

| Stage | TypeScript surface |
|---|---|
| Prompt sinks | `generateText`/`streamText`/`generateObject`/`streamObject` (`ai`), `new Agent({instructions})` (`@openai/agents`), `chat.completions.create`, `responses.create`, `beta.assistants.create`, `messages.create`/`messages.stream` |
| Roles | `system`/`prompt` options and `messages[].role` are separated; only `system`/`developer` count as privileged |
| Sources | route-handler parameters, `request.json()`/`text()`/`formData()`, `req.body`/`query`/`params`/`headers`, `searchParams.get`, MCP tool parameters, `process.argv`/`env`, `fs` reads, retrieval and database calls |
| Bindings | `tools: { name: tool({ execute }) }` (object map) and `tools: [boundTool]` (array), resolved through variable bindings and imports |
| Operations | `child_process`, `fs`/`fs/promises` writes and deletes, `eval`/`new Function`/`vm`, state-changing `fetch`/`axios`, mailer sends |

The same restrictions apply as in Python: the operation must sit inside an
explicitly bound tool's executor, and at least one of that executor's parameters
must be proven to influence the call. A fixed command, an unbound helper, or a
merely co-located dangerous call is not promoted to a capability.

## Other languages: the pattern tier

Go, Java, Kotlin, Rust, Ruby, C#, PHP, Swift and Scala are read, but only by the
line-level pattern rules — there is no parser for them. That buys
*inventory* coverage:

- dependency manifests: `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`,
  `Gemfile`, `composer.json`, `*.csproj`, each emitted with the OSV ecosystem
  name and a purl so advisories and Dependency-Track still work;
- model ids, provider SDK imports, MCP configurations, hardcoded secrets;
- system-prompt constants, recognized across the declaration shapes those
  languages use (`static final String SYSTEM_PROMPT = …`,
  `const SYSTEM_PROMPT: &str = …`, `systemPrompt := …`).

It explicitly does **not** buy behavioral analysis. No impact path, exposure
path, or drift verdict is ever produced from a regex match, because the
evidence contract requires a syntax tree behind the claim. The split is
enforced by a test: scanning the multi-language fixture must yield zero impact
paths and no `user_controlled` prompt.

The precision risk here is real and specific — `system` is a substring of
`ecosystem`, `filesystem_path` and `subsystem`. The prompt-constant rule
therefore requires `system` to begin the identifier, or to follow an underscore
*and* carry a prompt-ish suffix. `gin-gonic/gin` (121 files) is checked in as a
negative case for exactly this reason.

## Prompt source-to-sink analysis

The `python.prompt-flow.ast` detector recognizes privileged and user prompt
arguments in OpenAI Responses, Chat Completions, Completions, and Assistants,
plus Anthropic Messages and Completions. Direct message lists are split by role
so untrusted user content does not taint an independent static system message.

The bounded tracer follows assignments, concatenation, f-strings, containers,
subscripts, and call arguments. A name stands for every value it can hold at
that point, not for the nearest assignment above it: a small reaching-definitions
analysis (`detectors/reaching.py`, shared by both languages) covers branches,
loops, `try`, `+=` and list appends. An input that one branch overwrites with a
constant is still reported through the other branch; one that every branch
overwrites is not. The content hash of a prompt is only recorded when a single
assignment reaches it. With the project index it crosses files: a
parameter is bound to its resolved call sites, a call into a project function
is traced through that function's returns (so a helper returning only literals
sanitizes), and an imported constant is followed to its definition. Taint
through a call outside the index is kept but marked `unresolved_call`, which
makes any resulting impact path `potential` instead of proven (see
[architecture](architecture.md#evidence-levels)). Recognized sources include
HTTP request/route parameters, CLI input, environment variables, WebSocket
messages, files, retrieved documents, and database results. Each prompt records
the source kind, sink kind, trust boundary, model reference, and sanitized flow
steps. Prompt text is never written to evidence or flow paths; statically
resolved content is represented only by a SHA-256-derived hash.

`AIBOM-PROMPT-004` fires only when a proven untrusted path reaches a system or
developer instruction. Unknown paths remain explicit and do not become a
security claim.

Confirmed user-controlled paths are also projected into `ExposurePath`
artifacts. The path contains only source/sink identifiers, trust-boundary
metadata, model references, reachability, sanitized operations, and evidence.
Static prompt text is never copied. `aibom diff` compares these paths across
revisions; a safe static system instruction becoming user-controlled is
reported even when the model and dependency inventories do not change.

## Which agent tools untrusted input can reach

For an OpenAI Agents SDK `Agent(...)` call, the detector reads
`instructions=`, `model=`, and an explicit `tools=[...]` list.

The recognized construction follows the official
[Agents](https://openai.github.io/openai-agents-python/agents/) and
[function tools](https://openai.github.io/openai-agents-python/tools/)
interfaces; repository code is parsed but the SDK is never imported.

A potential impact path is produced only when all of the following are proven
in one bounded analysis:

1. untrusted input reaches system-level `instructions`;
2. the same constructor directly binds the named tool;
3. the function has a recognized tool decorator such as `@function_tool`;
4. a tool parameter reaches a recognized operation, including command
   execution, filesystem mutation, network egress, or an external action; and
5. the agent constructor is not classified as unreachable.

This intentionally rejects same-file co-location, unbound dangerous helpers,
undecorated functions, and fixed operations such as
`subprocess.run(["uptime"])`. Evidence stores the binding, parameter name,
sanitized qualified operation, and line—not argument values.

The tool may live in another module: an imported tool, an imported `TOOLS`
list, a barrel re-export or (TS) a one-level tool factory is resolved through
the project index, and the operation may sit in a project helper the tool
passes its parameter to (up to three helper levels). Evidence then contains
both the helper call site and the operation, each with its own file.

`AIBOM-IMPACT-001` is emitted instead of the generic prompt-exposure finding
for the same root path, avoiding duplicate score deductions. `aibom diff`
compares stable prompt anchors, then a semantic key that ignores files, lines
and function names, plus capability signatures; it emits `impact_path_added`
when a revision connects that path while the component set remains unchanged,
`impact_path_changed` when the bound surface or evidence level changes, and
`impact_path_unresolved` (never gated) when a privileged prompt with a
steerable tool gains an input the tracer cannot resolve.

A path is `impact_path_removed` only if its input is now known to be safe, or the
prompt or its tools are gone. If the prompt is still there and its new origin
cannot be traced (a database, an external loader), the change is
`impact_path_unresolved`, with the earlier path under `details.before`. This
holds for instructions and user messages. The prompt itself is then
`exposure_unresolved` instead of `exposure_removed`. Both are Info and never
gated: the candidate is not proven worse, and not proven fixed.

### Agents steered without owning their instructions

Two more rules use the same tool proof with a weaker way in. A user message is
normal and is never a finding by itself; the finding is about the tool behind it.

- `AIBOM-IMPACT-002`: input from HTTP, a WebSocket, an event, or an MCP client
  reaches a non-privileged prompt of the call that binds the tool. For the
  OpenAI Agents SDK that is `Runner.run(agent, input)` (Python) and
  `run(agent, input)` (JS/TS); the agent is followed to its constructor, also
  in another file. Command-line input is left out: the operator is steering
  their own agent. When the instructions of the same agent are user-controlled,
  only `AIBOM-IMPACT-001` is reported.
- `AIBOM-IMPACT-003`: the same agent also binds a tool that returns a page whose
  host a tool parameter chooses, or an SDK web search tool. It also covers code
  that loads a URL the user chose and sends the page as a message. A page on a
  fixed host, a file, a database or a vector store stays `unknown`: the code
  does not show who can write there. That an attacker controls a page is an
  assumption, and every such path says so.

Some tools of the OpenAI Agents SDK act by themselves, so no function of the
project holds the operation. They are recorded where they are constructed, under
the SDK's name for them:

| Tool | Operation | Class for 002 and 003 |
|---|---|---|
| `ShellTool`, `LocalShellTool`, `shellTool` | command execution | High |
| `ComputerTool`, `computerTool` | external action (clicks, typing) | Medium |
| `ApplyPatchTool`, `applyPatchTool` | file changes and deletion | Medium |

A shell tool counts only when it runs on this host: it has an executor (`shell` in
JS/TS), or its environment is `local`. A container at OpenAI is left out. An
`on_approval` / `onApproval` callback can answer in place of a person, so a tool
that has one is not treated as always needing approval.

Severity is one step below `AIBOM-IMPACT-001` (command execution is High), since
the developer's instructions still apply. If every reachable operation is in a
tool that always needs approval (`needs_approval=True`, `needsApproval: true`, or
`toolApproval: { name: "user-approval" }`) the finding is Info. An approval
decided by a function is not trusted.

`aibom diff` reports a new tool on such an agent as `impact_path_added` and a
removed approval as `impact_path_changed`. Moving input out of the instructions
into the user message, or adding an approval, is `impact_path_reduced`: Info,
never a boundary change. It only counts for the same agent with no additional
operation.

## Tools and the MCP capability graph

`python.tool-capability.ast` and `javascript.tool-capability.ast` record every
tool definition as a `Tool` entity, bound or not, with the operations its own
parameters are proven to reach (the same proof as impact paths, including
helper descent and cross-file resolution). After collection, `link_tools`
grades each one:

| State | Meaning |
|---|---|
| `declared` | a tool definition no analyzed agent binds |
| `registered` | registered on an MCP server: the client chooses the arguments |
| `bound` | listed in an analyzed agent's `tools` |
| `potentially_reachable` | an MCP tool with a parameter-controlled operation, or a bound tool whose agent takes proven user-controlled instructions or a remote user's message |
| `unknown` | an MCP registration whose handler cannot be resolved |

The state is behavior: it is excluded from the BOM-identity fields and drift
reports a move to `potentially_reachable` as `tool_reachability_escalated`
(High at most), unless a new impact path already covers the same tool.
Descriptions and schemas are never used as evidence of danger.

## Gateway-routed and catalog-declared models (JS/TS)

`javascript.model-catalog.ast` records the Vercel AI Gateway service at each
`gateway.languageModel(...)` / `gateway(...)` call (imported from `ai` or
`@ai-sdk/gateway`). The model argument is resolved statically — literal,
`const`, template without expressions, `+` concatenation, an object member,
also through an import — and only then recorded as an *invoked* model, with
evidence at both the call site and the declaration. Gateway-style ids
(`vendor/model` with a known AI vendor) in a top-level catalog (`id`,
`model`, `modelId` keys of object/array literals) or a `*model*` constant are
recorded as *declared* only, and only when the codebase imports an AI SDK.
A runtime-selected argument records the gateway, never a model.

## Usage classification

The states are intentionally independent:

```text
declared -> imported -> instantiated -> invoked -> reachable
                                      runtime_observed (independent evidence)
```

An SDK import creates an imported service, not an invoked model. An API call
with a model argument creates an invoked model. Manifest packages are declared
only. Runtime evidence is not yet ingested and therefore remains false.

## Reachability

Reachability first uses the same-file call graph, then walks resolved
cross-file callers (bounded) until an entrypoint is found; the recorded path
names each hop as `file:function`. The same-file call graph is bounded. It recognizes FastAPI/Flask-
style routes, router routes, CLI command decorators, task/tool decorators,
common Lambda handler names, and `if __name__ == "__main__"` calls. Results are:

- `true`: a static path from a supported entrypoint was found;
- `false`: supported entrypoints exist in the file, but no same-file path was found;
- `unknown`: there is no supported entrypoint or analysis is insufficient.

`false` must not be interpreted as globally unreachable: dynamic dispatch,
methods on objects and framework-generated routes are still invisible.

## Confidence

Confidence is separated into syntax, value resolution, framework identity,
reachability, and runtime confirmation. AST-confirmed calls receive high syntax
confidence; unresolved values and regex-only matches stay lower. The original
evidence confidence remains available for existing filters.

## Precision controls

For valid Python source, comments and docstrings are removed before legacy
matching and model-like unused constants are not inventory components. Test,
fixture, example, demo, and docs paths are tagged so downstream policy can
filter them without discarding their evidence.

Security configuration signals in valid Python use AST nodes rather than line
regexes. `trust_remote_code=True` must be an actual boolean call keyword, and a
hardcoded secret must be an actual literal assignment or keyword value.
Detector regex definitions, finding descriptions, and source-code strings used
by unit tests are therefore not interpreted as runtime configuration.

The default risk policy evaluates production-context entities and signals.
Test/example/docs components remain in the inventory and CycloneDX output, but
are excluded from findings, score, dependency graph, exposure paths, and impact
paths. Scanning a fixture directory as the target makes its relative source
files production scope, preserving the built-in demos and focused fixture
analysis.
