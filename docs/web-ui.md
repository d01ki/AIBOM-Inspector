# Web UI

`aibom serve` (or `docker compose up`), then <http://localhost:8000>. The page
needs no sign-in and loads nothing from another host: fonts and icons are part
of it.

## See it in one click

**Explore demo** compares two bundled revisions of a small support application.
They have the same models, prompts, tools and packages. One file differs, and
because of it an HTTP parameter reaches the instructions of an agent whose tool
runs a shell command. The comparison runs on your server when you click; it needs
no network, no API key and no language model, and the bundled code is never
executed.

Two buttons below the result continue the demo: *See the fix* compares the risky
revision with a fixed one, and *Open a full analysis* scans the bundled sample
application, with every result view. More recorded cases open by address:
`/?demo=typescript`, `/?demo=typescript-fixed`, `/?demo=policy` (an identity policy
grows) and `/?demo=mcp` (an MCP tool filter is removed).

## Analyze

Enter the URL of a public repository and, if needed, a branch, tag or commit.

- **Repositories:** public ones on github.com, gitlab.com, bitbucket.org and
  codeberg.org, as `https://host/owner/repository`. Not accepted: GitLab subgroups and
  links to a file or folder.
- **Limits:** the clone stops after 120 seconds, and checkouts over 300 MB or 60,000
  files are rejected. Use `aibom scan PATH` on a local checkout for larger ones.
- **Result:** five numbers, then the *AI usage map*. A red route is an attack path:
  untrusted input, the prompt it reaches, the bound tool, and the operation that the
  tool runs. Select a component for its file and line, its connections and its
  findings. Drag the background to move, Ctrl + wheel or the buttons to zoom.
- **Supporting packages** are hidden on the map until you switch them on. All of them
  are in *Inventory* and *Dependencies*.
- **Tabs:** usage map, inventory, findings, dependencies, agent paths, data flows and
  SBOM fields. *Agent paths* and *Data flows* appear when the analysis has them.
- **What uses a component?** below the map walks it backwards: choose a model, an MCP
  server, an SDK or a dataset to see the agents, prompts, tools and files that use it.
- **Export** gives an HTML report, CycloneDX, SARIF and the inventory as JSON.

## Security drift

Compares two revisions of one repository: component changes, new attack paths and
permission changes. Each path is drawn *before* and *after*; select a step for its
evidence. *Source change* shows the changed lines of the files the result cites, and
marks the line that is on the path.

Only Python and JavaScript/TypeScript files are shown there, at most ten, with
120 lines each. Prompt text, prose in comments and credentials are replaced with
`<text omitted>` or `<redacted>`, as in every other output. Read the full line in the
repository.

## What the words mean

| Word | Meaning |
|---|---|
| Critical, High, Medium, Low | severity: how bad it would be |
| Proven statically, Potential, Unknown | evidence level: how much of the path the code shows |
| No change | both revisions were compared and are equal |
| No change found | nothing differs, but a part could not be read |
| Not evaluated | the input for this check is missing, so nothing was compared |
| Analysis failed, Not fully analyzed | the check ran and could not finish |

**A path is not a proven exploit.** The analysis reads code and does not run it. That
the model picks the tool, and that the attacker controls its arguments, is not proven.

## What is analyzed

- **Dependencies:** `requirements*.txt`, `pyproject.toml`, `Pipfile`, `package.json`,
  `go.mod`, `Cargo.toml`, `composer.json`, `Gemfile` and more. Relations between
  packages come only from lockfiles that record them.
- **AI components:** models, providers, prompts, tools, agents and MCP servers in Python
  and JavaScript/TypeScript.
- **Agent permissions:** only if the repository has an `aibom-identity.yaml` that maps
  agents to IAM policy files.
- **Data flows:** sensitive data is known only from an `aibom-data.yaml`.
- **Not analyzed:** values chosen at run time, code that is reached only dynamically,
  private repositories, and files larger than 2 MB.

[limitations.md](limitations.md) has the full list.

## Where your data goes

- The repository is shallow-cloned into a temporary directory on the analysis server
  and deleted when the analysis ends. Results are not stored.
- Package names, ecosystems and exact versions go to [OSV.dev](https://osv.dev) for
  advisories. Hugging Face model and dataset IDs go to huggingface.co for license and
  model-card metadata.
- Code is read as text. Nothing from the repository is executed and model weights are
  never loaded. Findings come from deterministic rules, not from an AI model.

## Supply-chain hygiene score

A secondary number, in *Findings*. Integrity, provenance, licensing and configuration
each start at 100 and lose 40 / 20 / 10 / 3 points per critical / high / medium / low
finding (at most three per rule); the total weights the average and the weakest
category. It is not a verdict: the worst finding decides the status of a result.

## Another backend

The page is only the interface; a backend does the analysis. If you host `web/`
somewhere static, set the backend's address under *Advanced options*. See
[usage.md](usage.md#web-app).
