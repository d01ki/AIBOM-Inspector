# AIBOM Inspector

**Find the attack paths in agentic AI applications, and the ones a change introduces.**

As agentic AI applications combine models, prompts, autonomous agents and
external tools, SBOMs and AIBOMs show what is there but little about the
security risks of how those parts interact. AIBOM Inspector is an
open-source security analysis tool that discovers AI components, maps trust
boundaries, and identifies potential attack paths through evidence-based
static analysis. Every claim is traced to a `file:line`; it never executes
the scanned code or loads a model.

Its key capability is **Security Drift Detection**: it finds newly introduced
attack paths even when the AI component inventory is unchanged, so security
teams can see how a change in behavior creates risk, not only which
components exist.

[![CI](https://github.com/d01ki/AIBOM-Inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/d01ki/AIBOM-Inspector/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

## Demo

[![Watch the AIBOM Inspector demo on YouTube](https://img.youtube.com/vi/BPWNt6KgGvY/maxresdefault.jpg)](https://youtu.be/BPWNt6KgGvY)

▶ **Video:** <https://youtu.be/BPWNt6KgGvY> · **Try it locally:** `docker compose up`,
then open <http://localhost:8000> and click *Try the bundled sample* (no URL or
sign-in needed)

## The problem, in one pull request

A pull request changes one line of a prompt template. The model, the SDK and
every package stay the same, so an SBOM diff reports **no change**.
AIBOM Inspector reports that user input now reaches the instructions of an
agent whose tool runs shell commands, a path that did not exist before:

```
HTTP request body   routes/api.py:11
  → system prompt   prompts/builder.py:8
  → agent           assistant/main.py:9
  → bound tool      tools/executor.py:16   → subprocess (shell command)
```

> **An AIBOM does not change. The attack surface does.**

`aibom diff --fail-on high` turns that into a CI failure.

## What it does

- **Inventory:** AI models, datasets, prompts, agents, MCP servers and
  providers in Python and TypeScript/JavaScript, plus every package across
  PyPI, npm, Go, crates.io, Maven, RubyGems, Packagist and NuGet, with a
  dependency graph drawn from the lockfile (each arrow cites its line).
- **Attack paths:** follows untrusted input (HTTP, CLI, env, files,
  retrieval) through prompts into a tool bound to an agent, and into what the
  tool does: shell, file writes, network. Each path is labelled
  *proven statically* or *potential*.
- **Drift between revisions:** new input-to-tool paths, and agent cloud
  permissions that grow (IAM policy or MCP tool filter) while the component
  list stays identical.
- **Known vulnerabilities:** OSV.dev advisories merged across GHSA, PYSEC and
  CVE aliases, with one upgrade per package that clears every advisory with
  a known fixed release.
- **Standard outputs:** CycloneDX 1.6 ML-BOM (checked against the
  [CISA 2026 SBOM minimum elements](docs/cisa-2026-minimum-elements.md)),
  SARIF for GitHub code scanning, an HTML report and JSON.

Rules are deterministic, with no LLM in the loop, and are mapped to the
OWASP Top 10 for LLM Applications. Every finding carries file and line
evidence and a fix.

## Run locally with Docker

Start Docker Desktop or a Docker Engine with Compose v2. On Windows, run
the Bash commands below in WSL with Docker Desktop integration enabled.
Run the commands from the root of this repository.

### Web UI with Docker Compose

```bash
docker compose up -d --build --wait aibom
```

Open [http://localhost:8000](http://localhost:8000). For the verified Arsenal
scan, enter `https://github.com/vercel/ai-chatbot` as the repository URL and
`a8989b522fa3672a2ae52f053105e40993b36ca1` as the commit. Choose **Analyze
repository**, then open **AI usage map**. Stop with `docker compose down`.
If port 8000 is busy, prefix the startup command with `AIBOM_PORT=8080` and open
port 8080.

### Launcher shortcuts

Choose one launcher command based on the result you want:

```bash
./aibom ui                                  # Web UI at http://localhost:8000
./aibom scan https://github.com/vercel/ai-chatbot  # One scan in the terminal
```

`./aibom ui` starts the UI in the foreground as an alternative to Compose.
Stop it with Ctrl+C. `./aibom scan` starts its own Docker container and scans
the repository's default branch. Both commands need Docker running, and
scanning a public URL needs access to its Git host.

### Arsenal live scans and offline fallback

Verified public repositories were [Vercel AI Chatbot](https://github.com/vercel/ai-chatbot),
[Open WebUI Pipelines](https://github.com/open-webui/pipelines), and
[Azure AI Search RAG](https://github.com/Azure-Samples/azure-search-openai-demo).

Run this once while online to fetch all three repositories at their pinned
commits and build the same image used by the web UI:

```bash
bash scripts/arsenal.sh prepare
```

At the venue, run a fresh scan of any prepared checkout. Docker blocks network
access and writes a self-contained HTML graph and JSON inventory to `aibom-out/`.

```bash
bash scripts/arsenal.sh scan chatbot
bash scripts/arsenal.sh scan pipelines
bash scripts/arsenal.sh scan rag
```

Open the matching `aibom-out/arsenal-<pattern>.html` in a browser. Generate the
reports before travelling as a fallback if Docker Desktop cannot start.
See the [Arsenal walkthrough](docs/arsenal-demo.md) for repository URLs, commits,
what to show in each graph, and how to preserve the tested Docker image.

The launchers are also available as `./aibom` and `.\aibom.ps1`.
For a Python installation, run `pip install -e ".[server]"`, then
`aibom scan .` or `aibom serve`.


## Documentation

- [Usage](docs/usage.md): CLI, configuration, risk rules and scoring,
  web app and API, what it detects
- [Architecture](docs/architecture.md) ·
  [Detection methodology](docs/detection-methodology.md) ·
  [Agent privilege drift](docs/agent-privilege-drift.md) ·
  [MCP manifest](docs/mcp-manifest.md) ·
  [MCP refresh](docs/mcp-refresh.md) ·
  [Governance evidence](docs/governance.md) ·
  [Organization policy](docs/policy.md) ·
  [Result store](docs/store.md) ·
  [BOM of somebody else](docs/bom-import.md)
- [Benchmark](docs/benchmark-methodology.md): 20 pinned public repositories,
  ground truth written before scanning ·
  [Known limitations](docs/limitations.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
