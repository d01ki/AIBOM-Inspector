"""RepoCollector — static discovery of AI usage in a source tree.

Detects model references, datasets, prompts, agents, and external AI services by
pattern-matching source files. It never imports, executes, or otherwise runs the
scanned code; it only reads text.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path

from aibom.cache import ScanCache
from aibom.collectors.base import Collector
from aibom.collectors.incremental import FileResult, ScanPlan, SourceFile, imports_of
from aibom.collectors.walk import repo_files
from aibom.credentials import (
    has_secret_assignment,
    is_provider_key,
    is_secret_literal,
    provider_keys,
)
from aibom.detectors.base import ScanContext
from aibom.detectors.javascript.parser import JsModule, parse_javascript
from aibom.detectors.project import ProjectIndex, imports_ai
from aibom.detectors.python.parser import (
    PythonModule,
    classify_source_context,
    parse_python,
)
from aibom.detectors.registry import DetectorRegistry, default_registry
from aibom.inventory import CacheUse, Inventory
from aibom.model_facts import describe_weight_file
from aibom.models.analysis import (
    ConfidenceFactors,
    IncompleteReason,
    UsageState,
    ValueResolution,
)
from aibom.models.entities import (
    Agent,
    Dataset,
    Entity,
    Model,
    Prompt,
    Relationship,
    RelationshipType,
    Service,
)
from aibom.models.evidence import Evidence
from aibom.models.model_facts import is_commit, model_reference
from aibom.models.signals import RiskSignal
from aibom.redaction import safe_endpoint
from aibom.tools import link_tools

# Text files worth reading line-by-line.
_TEXT_SUFFIXES = {
    ".py",
    ".txt",
    ".md",
    ".rst",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".cfg",
    ".ini",
    ".jinja",
    ".jinja2",
    ".j2",
    ".prompt",
    ".sh",
    ".env",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    ".mts",
    ".cts",
    ".ipynb",
    # Read by the pattern layer only: model ids, provider SDK imports, prompt
    # constants, and secrets. Prompt-flow and blast-radius analysis stay
    # Python/JS-TS, where a syntax tree backs every claim.
    ".go",
    ".java",
    ".kt",
    ".kts",
    ".rs",
    ".rb",
    ".cs",
    ".php",
    ".swift",
    ".scala",
}
_TEXT_NAMES = {
    "dockerfile",
    "requirements.txt",
    "pipfile",
    ".env",
    "go.mod",
    "cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gemfile",
    "composer.json",
}

# Source files handed to the syntax-aware JS/TS detectors.
_JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}

# Serialized-model weight formats, by extension. Value = confidence.
_WEIGHT_SUFFIXES: dict[str, float] = {
    ".safetensors": 0.95,
    ".gguf": 0.95,
    ".onnx": 0.9,
    ".h5": 0.85,
    ".pt": 0.85,
    ".pth": 0.85,
    ".ckpt": 0.85,
    ".pkl": 0.9,
    ".pickle": 0.9,
    ".msgpack": 0.8,
    ".bin": 0.5,
    ".pb": 0.6,
}

_MAX_FILE_BYTES = 2_000_000

# ── line-level detectors (regex applied per source line) ─────────────────────

_RE_FROM_PRETRAINED_CALL = re.compile(r"""\bfrom_pretrained\s*\(""")
_RE_STRING = re.compile(r"""['"]([^'"]+)['"]""")
_RE_PIPELINE_MODEL = re.compile(r"""model\s*=\s*['"]([A-Za-z0-9._\-/]+/[A-Za-z0-9._\-]+)['"]""")
_RE_HF_URL = re.compile(r"""huggingface\.co/([A-Za-z0-9][\w\-.]*/[\w\-.]+)""")
_RE_REPO_ID = re.compile(r"""repo_id\s*=\s*['"]([^'"]+)['"]""")
_RE_REVISION_ARG = re.compile(r"""\brevision\s*=\s*(?!None\b|['"=])""")
_RE_REVISION = re.compile(r"""revision\s*=\s*['"]([^'"]+)['"]""")
_RE_LOAD_DATASET = re.compile(r"""load_dataset\(\s*['"]([^'"]+)['"]""")
_RE_LLM_MODEL = re.compile(r"""['"]((?:gpt-|o1|o3|o4|chatgpt-|claude-)[A-Za-z0-9._\-]+)['"]""")
# A SYSTEM-ish variable assigned a *string literal* — the hardcoded-prompt shape.
# Requiring the string RHS avoids matching expressions like ``= re.compile(...)``.
# A SYSTEM-ish binding assigned a *string literal* — the hardcoded-prompt shape.
# Leading modifiers/types are optional so the same shape is recognized in Java,
# C#, Go, Rust, Kotlin and Swift, not only Python:
#   SYSTEM_PROMPT = "..."                       (Python)
#   static final String SYSTEM_PROMPT = "..."   (Java)
#   const SYSTEM_PROMPT: &str = "..."           (Rust)
#   systemPrompt := "..."                       (Go)
# Requiring the string RHS avoids matching expressions like ``= re.compile(...)``.
_RE_SYSTEM_PROMPT_VAR = re.compile(
    r"""(?x)
    ^\s*
    (?:(?:public|private|protected|internal|static|final|const|readonly|let|var|
        val|def|string|String|str)\s+){0,4}     # optional modifiers / simple type
    # Either the identifier starts with 'system', or 'system' follows an
    # underscore AND carries a prompt-ish suffix. That keeps AGENT_SYSTEM_PROMPT
    # while rejecting ecosystem, filesystem_path, subsystem, operating_system.
    (?:
        (?:SYSTEM|System|system)[A-Za-z0-9_]*
      | (?:[A-Za-z][A-Za-z0-9]*_)+ (?:SYSTEM|System|system) _?
        (?:PROMPT|Prompt|prompt|MESSAGE|Message|message
           |INSTRUCTIONS?|Instructions?|instructions?)
    )
    \s*(?::\s*[\w:<>\[\]&'\ ]{1,40})?           # optional type annotation
    \s*(?::=|=)\s*
    [rbfRBF@$]{0,2}['"]
    """
)
_RE_ROLE_SYSTEM = re.compile(r"""["']role["']\s*:\s*["']system["']""")
_RE_BASE_URL = re.compile(r"""base_url\s*=\s*['"](https?://[^'"]+)['"]""")
# Require a call ``ctor(`` — matches real agent construction, not bare mentions of
# the name in prose, imports, or regex/string literals (precision over recall).
_RE_AGENT_CTOR = re.compile(
    r"""\b(initialize_agent|create_react_agent|create_tool_calling_agent"""
    r"""|create_openai_functions_agent|create_openai_tools_agent|AgentExecutor)\s*\("""
)
_RE_TRUST_REMOTE = re.compile(r"""trust_remote_code\s*=\s*True""")

# An mcpServers entry used as a JSON/dict key — an actual MCP config, not a mention.
_RE_MCP = re.compile(r"""['"]mcpServers['"]\s*:""")

# MCP *server* implementations (the supply-chain surface an AI client consumes):
# Python mcp / fastmcp usage, or the TS server SDK.
_RE_MCP_SERVER_PY = re.compile(
    r"""(?:^\s*from\s+mcp\.server(?:[.\w]*)\s+import\b"""
    r"""|^\s*import\s+mcp\.server\b"""
    r"""|^\s*from\s+fastmcp(?:[.\w]*)\s+import\b"""
    r"""|^\s*import\s+fastmcp\b"""
    r"""|\b(?:FastMCP|MCPServer)\s*\()"""
)
# Server entry points only: `@modelcontextprotocol/sdk/client/...` and
# `@modelcontextprotocol/client` are MCP *clients*.
_RE_MCP_SERVER_JS = re.compile(
    r"""(?:from\s*|require\s*\(\s*)['"]@modelcontextprotocol/(?:server|sdk/server)[^'"]*['"]"""
)
# Pattern-tier languages: the official SDKs' server constructors.
_RE_MCP_SERVER_OTHER = re.compile(
    r"""\bmcp\.NewServer\s*\("""  # Go (modelcontextprotocol/go-sdk)
    r"""|\bMCP::Server\.new\b"""  # Ruby (mcp gem)
    r"""|\bimpl\s+(?:rmcp::)?ServerHandler\s+for\b"""  # Rust (rmcp)
)

# JS/TS provider SDK imports (ESM import-from or CJS require of an AI SDK).
_JS_PROVIDER_IMPORTS: dict[str, tuple[str, str | None]] = {
    "openai": ("openai", "https://api.openai.com"),
    "@anthropic-ai/sdk": ("anthropic", "https://api.anthropic.com"),
    "@google/generative-ai": ("google", "https://generativelanguage.googleapis.com"),
    "@google/genai": ("google", "https://generativelanguage.googleapis.com"),
    "cohere-ai": ("cohere", "https://api.cohere.ai"),
    "@mistralai/mistralai": ("mistral", "https://api.mistral.ai"),
    "groq-sdk": ("groq", "https://api.groq.com"),
    "ollama": ("ollama", "http://localhost:11434"),
    # Provider packages for the Vercel AI SDK and LangChain.js reach the same
    # external services; importing one is what puts the API in the supply chain.
    "@ai-sdk/openai": ("openai", "https://api.openai.com"),
    "@ai-sdk/azure": ("openai", "https://api.openai.com"),
    "@ai-sdk/anthropic": ("anthropic", "https://api.anthropic.com"),
    "@ai-sdk/google": ("google", "https://generativelanguage.googleapis.com"),
    "@ai-sdk/mistral": ("mistral", "https://api.mistral.ai"),
    "@ai-sdk/cohere": ("cohere", "https://api.cohere.ai"),
    "@ai-sdk/groq": ("groq", "https://api.groq.com"),
    "@langchain/openai": ("openai", "https://api.openai.com"),
    "@langchain/anthropic": ("anthropic", "https://api.anthropic.com"),
}
_RE_JS_IMPORT = re.compile(
    r"""(?:import\s[^;]*?from\s*|import\s*|require\s*\(\s*)['"]("""
    + "|".join(re.escape(k) for k in _JS_PROVIDER_IMPORTS)
    + r""")['"]"""
)

_RE_URL = re.compile(r"https?://[^'\"\s)]+")

# import <-> provider service mapping
_PROVIDER_IMPORTS = {
    "openai": ("openai", "https://api.openai.com"),
    "anthropic": ("anthropic", "https://api.anthropic.com"),
    "cohere": ("cohere", "https://api.cohere.ai"),
    "mistralai": ("mistral", "https://api.mistral.ai"),
}
_RE_PROVIDER_IMPORT = re.compile(
    rf"\s*(?:import|from)\s+({'|'.join(re.escape(key) for key in _PROVIDER_IMPORTS)})\b"
)


def _looks_like_hf_repo(name: str) -> bool:
    """Heuristic: 'org/model' shape, not a local filesystem path."""
    return "/" in name and not name.startswith((".", "/", "~")) and " " not in name


def _assignment_target_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [
            name
            for item in node.elts
            for name in _assignment_target_names(item)
        ]
    if isinstance(node, ast.Attribute):  # client.api_key = "..."
        return [node.attr]
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
    ):
        return [node.slice.value]  # os.environ["OPENAI_API_KEY"] = "..."
    return []


def _call_args(text: str, open_paren_idx: int) -> str | None:
    """Return the substring inside a balanced ``(...)`` starting at ``open_paren_idx``.

    Skips string literals so parentheses/quotes inside strings do not confuse
    depth tracking. Returns ``None`` if the parentheses are unbalanced.
    """
    depth = 0
    quote: str | None = None
    i = open_paren_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
        i += 1
    return None


def _model_provider(name: str) -> str:
    """Classify a model reference as a remote HF repo or a local path."""
    if name.startswith((".", "/", "~")) or "\\" in name:
        return "local"
    if name.lower().endswith(tuple(_WEIGHT_SUFFIXES)):
        return "local"
    return "huggingface"


def _parse_failure(error: Exception) -> IncompleteReason:
    # A NUL byte is a ValueError before Python 3.12 and a SyntaxError after.
    if isinstance(error, RecursionError):
        return IncompleteReason.TOO_COMPLEX
    return IncompleteReason.SYNTAX_ERROR


class RepoCollector(Collector):
    """Scan a repository/local directory for AI supply-chain components."""

    name = "repo"

    def __init__(
        self,
        root: str | Path,
        *,
        disabled_detectors: set[str] | None = None,
        detector_registry: DetectorRegistry | None = None,
        cache: ScanCache | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        if not self.root.exists():
            raise FileNotFoundError(f"scan target does not exist: {self.root}")
        self.disabled_detectors = disabled_detectors or set()
        self.detectors = detector_registry or default_registry(disabled=self.disabled_detectors)
        self.project: ProjectIndex | None = None
        self._parsed: dict[Path, PythonModule | JsModule | Exception] = {}
        self._plan: ScanPlan | None = None
        if cache is not None:
            if detector_registry is not None:
                raise ValueError("a cache cannot tell when a detector from elsewhere changes")
            # The ids say which detectors run; their code is part of every key.
            settings = [*self.detectors.detector_ids, "-", *sorted(self.disabled_detectors)]
            self._plan = ScanPlan(cache, settings)

    # -- public API ------------------------------------------------------------

    def collect(self, inventory: Inventory) -> None:
        detector_ids = self.detectors.detector_ids
        if "legacy.regex" not in self.disabled_detectors:
            detector_ids.append("legacy.regex")
        if "python.security-signals.ast" not in self.disabled_detectors:
            detector_ids.append("python.security-signals.ast")
        for detector_id in detector_ids:
            if detector_id not in inventory.stats.detectors_run:
                inventory.stats.detectors_run.append(detector_id)
        files = self._iter_files()
        if self._plan is None:
            self._index_project(files)
        else:
            self._index_changed(files, self._plan)
            inventory.stats.cache = CacheUse()
        for path in files:
            rel = self._rel(path)
            inventory.stats.source_files.append(rel)
            suffix = path.suffix.lower()
            if suffix in _WEIGHT_SUFFIXES:
                self._detect_weight_file(inventory, path, rel)
            if self._is_text_file(path):
                self._scan_text_file(inventory, path, rel)
        if self._plan is not None:
            self._plan.cache.save()
        # Bindings and steerability span files, so tools are graded last.
        link_tools(inventory)

    def files(self) -> list[Path]:
        """Every file a scan would read (ignore-dirs and root-escaping links excluded)."""
        return self._iter_files()

    def index_project(self) -> ProjectIndex:
        """Parse the target into a :class:`ProjectIndex` without running detectors."""
        self._index_project(self._iter_files())
        assert self.project is not None
        return self.project

    # -- project index ---------------------------------------------------------

    def _index_project(self, files: list[Path]) -> None:
        """Parse every Python and JS/TS file once, before any detector runs.

        Detectors still inspect one file at a time; the index only lets them
        resolve an import to the module that defines it.  Parse failures are
        remembered so the per-file pass reports them exactly as before.
        """
        self.project = ProjectIndex()
        self._parsed = {}
        self.project.load_tsconfig(self._tsconfig())
        for path, text in self._structured_sources(files):
            self._index(path, self._parsed_module(path, text, self._rel(path)))

    def _index_changed(self, files: list[Path], plan: ScanPlan) -> None:
        """The same with a cache: parse only what a missing result depends on."""
        self.project = ProjectIndex()
        self._parsed = {}
        tsconfig = self._tsconfig()
        self.project.load_tsconfig(tsconfig)
        sources: list[SourceFile] = []
        for path, text in self._structured_sources(files):
            rel, digest = self._rel(path), _sha(text)
            imports = plan.load_imports(rel, digest)
            if imports is None:
                module = self._parsed[path] = self._parsed_module(path, text, rel)
                imports = imports_of(module)
                plan.store_imports(rel, digest, imports)
            if imports.parsed:
                python = path.suffix.lower() == ".py"
                sources.append(SourceFile(path, rel, digest, python, imports))
            self.project.js_uses_ai |= imports_ai(imports.packages)
        plan.group(sources, self.project, tsconfig)
        for source in plan.needed:
            if source.path not in self._parsed:
                text = source.path.read_text(encoding="utf-8", errors="replace")
                self._parsed[source.path] = self._parsed_module(source.path, text, source.relative)
            self._index(source.path, self._parsed[source.path])

    def _tsconfig(self) -> str:
        base = self.root if self.root.is_dir() else self.root.parent
        for name in ("tsconfig.json", "jsconfig.json"):
            config = base / name
            if config.is_file():
                with contextlib.suppress(OSError, UnicodeDecodeError):
                    return config.read_text(encoding="utf-8")
                break
        return ""

    def _structured_sources(self, files: list[Path]) -> Iterator[tuple[Path, str]]:
        """Each file that has a parser, with its text."""
        for path in files:
            suffix = path.suffix.lower()
            if suffix != ".py" and suffix not in _JS_SUFFIXES:
                continue
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                yield path, path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

    def _index(self, path: Path, module: PythonModule | JsModule | Exception) -> None:
        assert self.project is not None
        self._parsed[path] = module
        if isinstance(module, PythonModule):
            self.project.add_python(module)
        elif isinstance(module, JsModule):
            self.project.add_javascript(module)

    def _parsed_module(
        self, path: Path, text: str, rel: str
    ) -> PythonModule | JsModule | Exception:
        cached = self._parsed.get(path)
        if cached is not None:
            return cached
        try:
            if path.suffix.lower() == ".py":
                return parse_python(text, rel)
            return parse_javascript(text, rel)
        except (SyntaxError, ValueError, RecursionError) as exc:
            return exc

    # -- file iteration --------------------------------------------------------

    def _iter_files(self) -> list[Path]:
        # Ignored directories and links out of the root: see collectors.walk.
        return repo_files(self.root)

    def _rel(self, path: Path) -> str:
        try:
            base = self.root if self.root.is_dir() else self.root.parent
            return path.relative_to(base).as_posix()
        except ValueError:
            return path.as_posix()

    @staticmethod
    def _is_text_file(path: Path) -> bool:
        if path.suffix.lower() in _TEXT_SUFFIXES:
            return True
        return path.name.lower() in _TEXT_NAMES

    # -- weight-file detector --------------------------------------------------

    def _detect_weight_file(self, inventory: Inventory, path: Path, rel: str) -> None:
        suffix = path.suffix.lower()
        fmt = suffix.lstrip(".")
        ev = Evidence(
            file=rel,
            line_start=1,
            line_end=1,
            snippet=path.name,
            matched_pattern="weight-file-extension",
            confidence=_WEIGHT_SUFFIXES[suffix],
            detector_id="generic.weight-file",
            kind="file",
        )
        model = Model(
            name=rel,
            provider="local",
            formats=[fmt],
            source_evidence=[ev],
            detector_ids=["generic.weight-file"],
            usage=UsageState(declared=True),
            confidence_factors=ConfidenceFactors(
                syntax_confidence=_WEIGHT_SUFFIXES[suffix],
                value_resolution_confidence=1.0,
            ),
            source_contexts=[classify_source_context(rel)],
            value_resolution=ValueResolution.RESOLVED,
        )
        describe_weight_file(model, path)
        inventory.add_entity(model)

    # -- text scanner ----------------------------------------------------------

    def _scan_text_file(self, inventory: Inventory, path: Path, rel: str) -> None:
        try:
            size = path.stat().st_size
            if size > _MAX_FILE_BYTES:
                inventory.stats.skipped_files.append(rel)
                inventory.stats.incomplete_reasons[rel] = IncompleteReason.FILE_TOO_LARGE
                return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            inventory.stats.skipped_files.append(rel)
            inventory.stats.incomplete_reasons[rel] = IncompleteReason.UNREADABLE
            return
        inventory.stats.files_scanned += 1
        inventory.stats.files_read.append(rel)
        inventory.stats.bytes_scanned += size

        digest = _sha(text)
        plan = self._plan
        flow = plan.flows.pop(rel, None) if plan is not None else None
        name = (
            plan.text_key(rel, digest, self._is_prompt_template(path)) if plan is not None else None
        )
        own = plan.load(name) if plan is not None else None
        if inventory.stats.cache is not None:
            structured = plan is not None and rel in plan.flow_keys
            if own is not None and (flow is not None or not structured):
                inventory.stats.cache.files_reused += 1
            else:
                inventory.stats.cache.files_analyzed += 1
        if flow is None:
            flow = self._structured_result(path, text, rel)
            if plan is not None and rel in plan.flow_keys:
                plan.store(plan.flow_keys[rel], flow)
        if own is None:
            own = self._text_result(path, text, rel)
            if plan is not None:
                plan.store(name, own)
        self._merge(inventory, flow, own, rel)

    def _merge(
        self, inventory: Inventory, flow: FileResult, own: FileResult, rel: str
    ) -> None:
        if own.parse_error is not None:
            inventory.stats.parse_errors.append(own.parse_error)
        if own.incomplete is not None:
            inventory.stats.unparsed_files.append(rel)
            inventory.stats.incomplete_reasons[rel] = own.incomplete
        # per-file buckets used to draw intra-file relationship edges
        buckets: dict[type[Entity], list[str]] = defaultdict(list)
        found: dict[str, Entity] = {}
        for entity in (*flow.entities, *own.entities):
            canonical = inventory.add_entity(entity)
            entity_id = canonical.id
            found[entity_id] = canonical
            buckets[type(canonical)].append(entity_id)
        for signal in own.signals:
            inventory.add_signal(signal)
        self._link_intra_file(inventory, found, buckets, rel)

    def _structured_result(self, path: Path, text: str, rel: str) -> FileResult:
        """What the detectors find that may follow a value into other files."""
        suffix = path.suffix.lower()
        if suffix != ".py" and suffix not in _JS_SUFFIXES:
            return FileResult()
        module = self._parsed_module(path, text, rel)
        if isinstance(module, Exception):
            return FileResult()
        context = ScanContext(
            root=self.root,
            path=path,
            relative_path=rel,
            text=text,
            source_context=classify_source_context(rel),
            python=module if isinstance(module, PythonModule) else None,
            javascript=module if isinstance(module, JsModule) else None,
            project=self.project,
        )
        return FileResult(entities=[d.entity for d in self.detectors.detect(context)])

    def _text_result(self, path: Path, text: str, rel: str) -> FileResult:
        """What can be told from this file alone."""
        result = FileResult()
        suffix = path.suffix.lower()
        # Notebooks are JSON with the code escaped; unescape quotes so the
        # detectors see the code as written (line numbers are unaffected).
        legacy_text = text.replace('\\"', '"') if suffix == ".ipynb" else text
        is_prompt_template = self._is_prompt_template(path)
        documentation_only = suffix in {".md", ".rst"} and not is_prompt_template
        structured_python = False
        if suffix == ".py" or suffix in _JS_SUFFIXES:
            # The JS/TS parser is tolerant by design, so a malformed file
            # degrades to the regex pass instead of failing the scan.
            module = self._parsed_module(path, text, rel)
            if isinstance(module, Exception):
                line = getattr(module, "lineno", None) if suffix == ".py" else None
                result.parse_error = f"{f'{rel}:{line}' if line else rel}: {module}"
                result.incomplete = _parse_failure(module)
            elif isinstance(module, PythonModule):
                structured_python = True
                if "python.security-signals.ast" not in self.disabled_detectors:
                    self._scan_python_signals(result, module, rel)
                legacy_text = module.sanitized_source()
        lines = legacy_text.splitlines()

        # Whole-file prompt template? (prompts/ dir or template-ish extension)
        if is_prompt_template and "legacy.regex" not in self.disabled_detectors:
            result.entities.append(self._make_template_prompt(text, rel))

        if "legacy.regex" not in self.disabled_detectors and not documentation_only:
            # Structured Python detectors own model calls when parsing succeeds.
            # Regex remains a fallback for invalid Python and non-Python text.
            if not structured_python:
                result.entities.extend(self._scan_calls(legacy_text, lines, rel))
            for lineno, line in enumerate(lines, start=1):
                result.entities.extend(
                    self._scan_line(
                        line,
                        lineno,
                        rel,
                        detect_models=not structured_python,
                        detect_base_urls=not structured_python,
                    )
                )
                if not structured_python:
                    self._scan_signals(result, line, lineno, rel)
        for entity in result.entities:
            self._annotate_legacy(entity, rel)
        return result

    def _scan_signals(self, result: FileResult, line: str, lineno: int, rel: str) -> None:
        """Detect non-entity risk signals (trust_remote_code, hardcoded secrets)."""

        def signal(kind: str, pattern: str, conf: float, detail: str | None = None) -> None:
            safe_snippet = line
            result.add_signal(
                RiskSignal(
                    kind=kind,
                    detail=detail,
                    source_context=classify_source_context(rel),
                    source_evidence=[
                        Evidence(
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            snippet=safe_snippet.strip()[:200],
                            matched_pattern=pattern,
                            confidence=conf,
                            detector_id="legacy.regex",
                            kind="regex",
                        )
                    ],
                )
            )

        if _RE_TRUST_REMOTE.search(line):
            signal("trust_remote_code", "trust_remote_code=True", 0.95)

        if provider_keys(line):
            signal("hardcoded_secret", "provider-key-literal", 0.9, "provider API key literal")
        elif has_secret_assignment(line):
            signal("hardcoded_secret", "secret-assignment", 0.6, "secret assigned a string literal")

    def _scan_python_signals(
        self,
        result: FileResult,
        module: PythonModule,
        rel: str,
    ) -> None:
        """Detect actual Python settings without matching strings that describe them."""
        reported: set[int] = set()

        def check(name: str, value: ast.AST | None, *, key: bool = False) -> None:
            if value is None or id(value) in reported:
                return
            if self._add_secret_signal(result, rel, value, name, key=key):
                reported.add(id(value))

        for node in ast.walk(module.tree):
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if (
                        keyword.arg == "trust_remote_code"
                        and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is True
                    ):
                        self._add_python_signal(
                            result,
                            rel,
                            keyword.value,
                            "trust_remote_code",
                            "trust_remote_code=True",
                            "<keyword:trust_remote_code=True>",
                            0.99,
                        )
                    if keyword.arg is not None:
                        check(keyword.arg, keyword.value)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    for name in _assignment_target_names(target):
                        check(name, node.value)
            elif isinstance(node, ast.AnnAssign):
                for name in _assignment_target_names(node.target):
                    check(name, node.value)
            elif isinstance(node, ast.Dict):
                for item, value in zip(node.keys, node.values, strict=True):
                    if isinstance(item, ast.Constant) and isinstance(item.value, str):
                        check(item.value, value, key=True)
            elif isinstance(node, ast.Constant) and node.lineno not in module.docstring_lines:
                # A provider key is a secret wherever it is written.  The walk
                # is breadth-first, so a name for it was tried before.
                check("", node)

    def _add_secret_signal(
        self, result: FileResult, rel: str, node: ast.AST, name: str, *, key: bool
    ) -> bool:
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            return False
        provider_key = is_provider_key(node.value)
        if not provider_key and not is_secret_literal(name, node.value, key=key):
            return False
        self._add_python_signal(
            result,
            rel,
            node,
            "hardcoded_secret",
            "provider-key-literal" if provider_key else "secret-assignment",
            f"{name} = <redacted>" if name else "<redacted>",
            0.98 if provider_key else 0.85,
            "provider API key literal" if provider_key else "secret assigned a string literal",
        )
        return True

    @staticmethod
    def _add_python_signal(
        result: FileResult,
        rel: str,
        node: ast.AST,
        kind: str,
        pattern: str,
        snippet: str,
        confidence: float,
        detail: str | None = None,
    ) -> None:
        line = getattr(node, "lineno", 1)
        result.add_signal(
            RiskSignal(
                kind=kind,
                detail=detail,
                source_context=classify_source_context(rel),
                source_evidence=[
                    Evidence(
                        file=rel,
                        line_start=line,
                        line_end=getattr(node, "end_lineno", line),
                        column_start=getattr(node, "col_offset", 0) + 1,
                        snippet=snippet,
                        matched_pattern=pattern,
                        confidence=confidence,
                        detector_id="python.security-signals.ast",
                        kind="ast",
                    )
                ],
            )
        )

    def _scan_line(
        self,
        line: str,
        lineno: int,
        rel: str,
        *,
        detect_models: bool = True,
        detect_base_urls: bool = True,
    ) -> list[Entity]:
        found: list[Entity] = []

        def ev(pattern: str, snippet: str, conf: float) -> Evidence:
            return Evidence(
                file=rel,
                line_start=lineno,
                line_end=lineno,
                snippet=snippet.strip()[:200],
                matched_pattern=pattern,
                confidence=conf,
                detector_id="legacy.regex",
                kind="regex",
            )

        revision_match = _RE_REVISION.search(line)
        revision = revision_match.group(1) if revision_match else None
        revision_unresolved = revision is None and _RE_REVISION_ARG.search(line) is not None

        # models — repo_id / pipeline(model=) / HF url (from_pretrained is multiline)
        model_patterns = (
            (
                ("repo_id", _RE_REPO_ID, 0.85),
                ("pipeline-model", _RE_PIPELINE_MODEL, 0.9),
            )
            if detect_models
            else ()
        )
        for pat, regex, conf in model_patterns:
            for m in regex.finditer(line):
                name = m.group(1)
                if not _looks_like_hf_repo(name):
                    continue
                found.append(
                    Model(
                        name=name,
                        provider=_model_provider(name),
                        revision=revision,
                        revision_pinned=is_commit(revision),
                        references=[
                            model_reference(
                                rel,
                                lineno,
                                name,
                                _model_provider(name),
                                revision=revision,
                                revision_unresolved=revision_unresolved,
                            )
                        ],
                        source_evidence=[ev(pat, line, conf)],
                    )
                )
        for m in _RE_HF_URL.finditer(line if detect_models else ""):
            found.append(
                Model(
                    name=m.group(1),
                    provider="huggingface",
                    source_evidence=[ev("hf-url", line, 0.9)],
                )
            )
        for m in _RE_LLM_MODEL.finditer(line if detect_models else ""):
            name = m.group(1)
            provider = "anthropic" if name.startswith("claude-") else "openai"
            found.append(
                Model(name=name, provider=provider, source_evidence=[ev("llm-model-id", line, 0.7)])
            )

        # datasets
        for m in _RE_LOAD_DATASET.finditer(line):
            found.append(
                Dataset(
                    name=m.group(1),
                    source="huggingface",
                    source_evidence=[ev("load_dataset", line, 0.9)],
                )
            )

        # prompts — hardcoded system prompt
        if _RE_SYSTEM_PROMPT_VAR.search(line) or _RE_ROLE_SYSTEM.search(line):
            content_hash = _sha(line)
            found.append(
                Prompt(
                    name=f"system-prompt@{rel}:{lineno}",
                    kind="system",
                    content_hash=content_hash,
                    source_evidence=[
                        Evidence(
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            snippet=f"<prompt content sha256:{content_hash}>",
                            matched_pattern="system-prompt",
                            confidence=0.7,
                            detector_id="legacy.regex",
                            kind="regex",
                        )
                    ],
                )
            )

        # services — provider SDK imports, explicit base_url, MCP
        provider_import = _RE_PROVIDER_IMPORT.match(line)
        for key, (svc_name, endpoint) in _PROVIDER_IMPORTS.items():
            if provider_import is not None and provider_import.group(1) == key:
                found.append(
                    Service(
                        name=svc_name,
                        kind="api",
                        endpoint=endpoint,
                        source_evidence=[ev("provider-import", line, 0.6)],
                    )
                )
        for m in _RE_BASE_URL.finditer(line if detect_base_urls else ""):
            sanitized_endpoint = safe_endpoint(m.group(1))
            if sanitized_endpoint is None:
                continue
            found.append(
                Service(
                    name=sanitized_endpoint,
                    kind="api",
                    endpoint=sanitized_endpoint,
                    source_evidence=[ev("base-url", line, 0.7)],
                )
            )
        if _RE_MCP.search(line):
            found.append(
                Service(
                    name=f"mcp-config@{rel}",
                    kind="mcp",
                    source_evidence=[ev("mcp-config", line, 0.8)],
                )
            )
        if (
            _RE_MCP_SERVER_PY.search(line)
            or _RE_MCP_SERVER_JS.search(line)
            or _RE_MCP_SERVER_OTHER.search(line)
        ):
            found.append(
                Service(
                    name=f"mcp-server@{rel}",
                    kind="mcp",
                    source_evidence=[ev("mcp-server", line, 0.85)],
                )
            )
        for m in _RE_JS_IMPORT.finditer(line):
            js_svc, js_endpoint = _JS_PROVIDER_IMPORTS[m.group(1)]
            found.append(
                Service(
                    name=js_svc,
                    kind="api",
                    endpoint=js_endpoint,
                    source_evidence=[ev("provider-import-js", line, 0.6)],
                )
            )

        # agents (ignore import statements — those are dependencies, not constructions)
        is_import = bool(re.match(r"""^\s*(?:import|from)\s""", line))
        for m in () if is_import else _RE_AGENT_CTOR.finditer(line):
            found.append(
                Agent(
                    name=f"agent@{rel}:{lineno}",
                    framework="langchain",
                    source_evidence=[ev(f"agent-ctor:{m.group(1)}", line, 0.8)],
                )
            )

        return found

    def _scan_calls(self, text: str, lines: list[str], rel: str) -> list[Entity]:
        """Detect ``from_pretrained(...)`` calls, including those spanning lines."""
        found: list[Entity] = []
        for m in _RE_FROM_PRETRAINED_CALL.finditer(text):
            args = _call_args(text, m.end() - 1)
            if args is None:
                continue
            name_match = _RE_STRING.search(args)
            if name_match is None:
                continue
            name = name_match.group(1)
            rev_match = _RE_REVISION.search(args)
            revision = rev_match.group(1) if rev_match else None
            lineno = text.count("\n", 0, m.start()) + 1
            snippet = lines[lineno - 1].strip() if lineno - 1 < len(lines) else name
            found.append(
                Model(
                    name=name,
                    provider=_model_provider(name),
                    revision=revision,
                    revision_pinned=is_commit(revision),
                    references=[
                        model_reference(
                            rel,
                            lineno,
                            name,
                            _model_provider(name),
                            revision=revision,
                            revision_unresolved=(
                                revision is None and _RE_REVISION_ARG.search(args) is not None
                            ),
                        )
                    ],
                    source_evidence=[
                        Evidence(
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            snippet=snippet[:200],
                            matched_pattern="from_pretrained",
                            confidence=0.95,
                            detector_id="legacy.regex",
                            kind="regex",
                        )
                    ],
                )
            )
        return found

    @staticmethod
    def _annotate_legacy(entity: Entity, rel: str) -> None:
        """Add normalized analysis metadata to compatibility-detector results."""
        if "legacy.regex" not in entity.detector_ids:
            entity.detector_ids.append("legacy.regex")
        context = classify_source_context(rel)
        if context not in entity.source_contexts:
            entity.source_contexts.append(context)
        for item in entity.source_evidence:
            item.detector_id = item.detector_id or "legacy.regex"
            if item.kind == "source":
                item.kind = "regex"

        entity.usage.declared = True
        pattern = entity.source_evidence[0].matched_pattern if entity.source_evidence else ""
        if isinstance(entity, Model):
            entity.usage.invoked = pattern in {"from_pretrained", "pipeline-model", "repo_id"}
            entity.value_resolution = ValueResolution.RESOLVED
        elif isinstance(entity, Dataset):
            entity.usage.invoked = pattern == "load_dataset"
            entity.value_resolution = ValueResolution.RESOLVED
        elif isinstance(entity, Agent):
            entity.usage.instantiated = True
        elif isinstance(entity, Service):
            entity.usage.imported = pattern in {"provider-import", "provider-import-js"}
            entity.usage.instantiated = pattern == "mcp-server"

        confidence = max((item.confidence for item in entity.source_evidence), default=0.5)
        entity.confidence_factors.syntax_confidence = confidence
        entity.confidence_factors.framework_identification_confidence = confidence

    # -- prompt templates ------------------------------------------------------

    @staticmethod
    def _is_prompt_template(path: Path) -> bool:
        if path.suffix.lower() in {".jinja", ".jinja2", ".j2", ".prompt"}:
            return True
        parts_lower = {p.lower() for p in path.parts}
        return bool({"prompts", "prompt"} & parts_lower) and path.suffix.lower() in {".txt", ".md"}

    @staticmethod
    def _make_template_prompt(text: str, rel: str) -> Prompt:
        n_lines = max(len(text.splitlines()), 1)
        content_hash = _sha(text)
        ev = Evidence(
            file=rel,
            line_start=1,
            line_end=n_lines,
            snippet=f"<prompt content sha256:{content_hash}>",
            matched_pattern="prompt-template-file",
            confidence=0.85,
        )
        return Prompt(name=rel, kind="template", content_hash=content_hash, source_evidence=[ev])

    # -- relationships ---------------------------------------------------------

    @staticmethod
    def _link_intra_file(
        inventory: Inventory,
        entities: dict[str, Entity],
        buckets: dict[type[Entity], list[str]],
        rel: str,
    ) -> None:
        """Link the entities of one file using detector metadata and file scope."""
        for prompt_id in dict.fromkeys(buckets.get(Prompt, [])):
            prompt = entities.get(prompt_id)
            if not isinstance(prompt, Prompt) or not prompt.model_refs:
                continue
            named = [
                model
                for model_id in dict.fromkeys(buckets.get(Model, []))
                if isinstance(model := entities.get(model_id), Model)
                and model.name in prompt.model_refs
            ]
            names = Counter(model.name for model in named)
            for model in named:
                # Two providers' models share the name: only the sink's own counts.
                if names[model.name] > 1 and not (prompt.sink_kind or "").startswith(
                    f"{model.provider}."
                ):
                    continue
                inventory.add_relationship(
                    Relationship(
                        source_id=prompt.id,
                        target_id=model.id,
                        relationship=RelationshipType.FLOWS_TO,
                        source_evidence=[
                            Evidence(
                                file=prompt.source_evidence[0].file,
                                line_start=prompt.source_evidence[0].line_start,
                                line_end=prompt.source_evidence[0].line_end,
                                snippet="prompt flows to resolved model argument",
                                matched_pattern="prompt-model-data-flow",
                                confidence=0.9,
                                detector_id=(
                                    prompt.detector_ids[0]
                                    if prompt.detector_ids
                                    else "python.prompt-flow.ast"
                                ),
                                kind="data-flow",
                            )
                        ],
                    )
                )

        agents = buckets.get(Agent, [])
        if not agents:
            return
        edges = (
            (Model, RelationshipType.INVOKES),
            (Prompt, RelationshipType.USES_PROMPT),
            (Service, RelationshipType.INVOKES),
        )
        for agent_id in agents:
            agent = entities.get(agent_id)
            # The edge cites the agent's construction in this file: co-location
            # is a weak (0.5) claim, but it is still pinned to a real line.
            anchor = next(
                (ev for ev in (agent.source_evidence if agent else []) if ev.file == rel),
                None,
            )
            if anchor is None:
                continue
            for entity_cls, rel_type in edges:
                for target_id in buckets.get(entity_cls, []):
                    inventory.add_relationship(
                        Relationship(
                            source_id=agent_id,
                            target_id=target_id,
                            relationship=rel_type,
                            source_evidence=[
                                Evidence(
                                    file=rel,
                                    line_start=anchor.line_start,
                                    line_end=anchor.line_end,
                                    snippet="agent and target co-located in file",
                                    matched_pattern="intra-file-colocation",
                                    confidence=0.5,
                                )
                            ],
                        )
                    )


def _sha(text: str) -> str:
    """Full SHA-256 of prompt text.

    The digest is the prompt's *Component Hash* in the emitted SBOM, so it must
    be a complete digest a consumer can recompute — never a truncation.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
