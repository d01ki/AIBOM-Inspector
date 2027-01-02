"""Bounded Python prompt source-to-sink analysis.

The detector recognizes provider-specific prompt sinks and follows simple
same-file assignments and expression composition back to external input
sources.  It never imports or executes repository code, and it never stores
prompt text in evidence or resolution paths.
"""

from __future__ import annotations

import ast
from collections.abc import Collection, Iterable
from dataclasses import dataclass

from aibom.detectors.base import ScanContext
from aibom.detectors.flow import (
    CONDITIONAL,
    EXTERNAL_CONTENT,
    EXTERNAL_FETCH,
    FIXED_HOST,
    NOT_REQUIRED,
    REQUIRED,
    SDK_COMPUTER,
    SDK_PATCH,
    SDK_SHELL,
    FlowTrace,
    SourceRef,
    Span,
    binding_evidence,
    call_site,
    capability_evidence,
    combine_traces,
    content_hash,
    flow_step,
    ingestion_evidence,
    sdk_capability,
    sink_evidence,
    source_evidence,
)
from aibom.detectors.project import (
    MAX_CALL_DEPTH,
    MAX_CALL_SITES,
    Budget,
    ProjectIndex,
    python_returns,
)
from aibom.detectors.python.common import argument_node, require_python
from aibom.detectors.python.parser import FunctionInfo, PythonModule
from aibom.detectors.python.value_resolver import ValueResolver
from aibom.detectors.reaching import ASSIGN, AUGMENT, WRITE, Definition
from aibom.detectors.result import Detection
from aibom.models.analysis import (
    ConfidenceFactors,
    Reachability,
    ResolutionStep,
    UsageState,
    ValueResolution,
)
from aibom.models.entities import Prompt, ToolCapability, ToolIngestion
from aibom.models.evidence import Evidence

_MAX_DEPTH = 20
_MAX_HELPER_DEPTH = 3
# `parse` and `stream` (also under `beta.`) take the same prompt arguments.
_RESPONSES_SUFFIXES = (".responses.create", ".responses.parse", ".responses.stream")
_CHAT_SUFFIXES = (
    ".chat.completions.create",
    ".chat.completions.parse",
    ".chat.completions.stream",
)
_OPENAI_SUFFIXES = (
    *_RESPONSES_SUFFIXES,
    *_CHAT_SUFFIXES,
    ".completions.create",
    ".beta.assistants.create",
    # Assistants API: a thread message is a prompt the next run sends.
    ".beta.threads.messages.create",
)
_ANTHROPIC_SUFFIXES = (
    ".messages.create",
    ".messages.stream",
    ".completions.create",
)
_OPENAI_AGENT_CONSTRUCTORS = {"agents.Agent"}
#: ``agents.decorators.tool`` is the SDK's own alias of ``function_tool``.
_OPENAI_TOOL_DECORATORS = {
    "agents.function_tool",
    "agents.tool.function_tool",
    "agents.decorators.function_tool",
    "agents.decorators.tool",
}
_OPENAI_AGENT_RUNS = {
    "agents.Runner.run",
    "agents.Runner.run_sync",
    "agents.Runner.run_streamed",
}
#: SDK tools that put text from the open web in front of the model.
_WEB_SEARCH_TOOLS = {"agents.WebSearchTool", "agents.tool.WebSearchTool"}
#: SDK tools that act on this host by themselves.
_SDK_TOOLS = {
    f"{package}.{name}": action
    for package in ("agents", "agents.tool")
    for name, action in (
        ("ShellTool", SDK_SHELL),
        ("LocalShellTool", SDK_SHELL),
        ("ComputerTool", SDK_COMPUTER),
        ("ApplyPatchTool", SDK_PATCH),
    )
}
_FETCH_CALLS = {
    "requests.get",
    "requests.request",
    "httpx.get",
    "httpx.request",
    "httpx.stream",
    "urllib.request.urlopen",
}
_FETCH_CLIENTS = {
    "requests.Session",
    "requests.session",
    "httpx.Client",
    "httpx.AsyncClient",
    "aiohttp.ClientSession",
}
_FETCH_METHODS = {"get", "request", "stream"}
#: Parts of a response that say how the request went, not what the page says.
_RESPONSE_STATUS = {"status_code", "status", "ok", "reason", "reason_phrase", "elapsed", "url"}
_UNTRUSTED_ENTRYPOINTS = {
    "http_route": ("http_parameter", "network_to_application"),
    "cli": ("cli_argument", "local_user_to_application"),
    "mcp_tool": ("tool_input", "tool_caller_to_application"),
    "lambda": ("event_input", "event_source_to_application"),
}


def _span(node: ast.AST) -> Span:
    """Reduce a Python AST node to the position the shared analysis uses."""
    line = getattr(node, "lineno", 1)
    return Span(
        line=line,
        end_line=getattr(node, "end_lineno", line) or line,
        column=getattr(node, "col_offset", 0) + 1,
    )


@dataclass(frozen=True)
class PromptInput:
    expression: ast.AST
    kind: str
    name: str
    sink_kind: str


@dataclass(frozen=True)
class _AgentBinding:
    """The tools and model behind one sink call, and where they are bound."""

    model_refs: list[str]
    tool_refs: list[str]
    capabilities: list[ToolCapability]
    ingestions: list[ToolIngestion]
    site: str
    tools_unresolved: bool
    tool_approvals: dict[str, str | None]
    #: constructor locations, when the sink call is not the constructor itself
    evidence: list[Evidence]


class PromptFlowPythonDetector:
    """Detect prompt sinks and emit sanitized, auditable data-flow metadata."""

    detector_id = "python.prompt-flow.ast"

    def supports(self, path: str) -> bool:
        return path.lower().endswith(".py")

    def detect(self, context: ScanContext) -> Iterable[Detection]:
        module = require_python(context)
        resolver = ValueResolver(module)
        for call in module.calls:
            provider = _provider_for_call(module, call, context.project)
            if provider is None:
                continue
            binding = _agent_binding(module, call, self.detector_id, context.project)
            for prompt_input in _prompt_inputs(module, call, provider, resolver):
                yield Detection(self._entity(context, module, call, prompt_input, binding))

    def _entity(
        self,
        context: ScanContext,
        module: PythonModule,
        call: ast.Call,
        prompt_input: PromptInput,
        binding: _AgentBinding,
    ) -> Prompt:
        expression = prompt_input.expression
        resolved = ValueResolver(module, exact=True).resolve(expression)
        trace = _FlowTracer(module, context.project).trace(expression)
        reachable, reachability_path = cross_file_reachability(module, call, context.project)

        hashed = (
            content_hash(resolved.value)
            if resolved.resolved and not trace.sources
            else None
        )
        value_resolution = (
            ValueResolution.RESOLVED if resolved.resolved else ValueResolution.UNRESOLVED
        )
        source = trace.sources[0] if trace.sources else None
        evidence = [
            sink_evidence(
                context.relative_path, _span(call), self.detector_id, prompt_input.sink_kind
            )
        ]
        evidence.extend(
            source_evidence(context.relative_path, item, self.detector_id)
            for item in trace.sources
        )
        evidence.extend(item.model_copy() for item in binding.evidence)
        sink_step = flow_step(
            context.relative_path, _span(call), prompt_input.sink_kind, "prompt_sink"
        )
        resolution_path = [
            item.model_copy(update={"value": None}) for item in resolved.steps
        ]

        return Prompt(
            name=prompt_input.name,
            kind=prompt_input.kind,
            content_hash=hashed,
            source_kind=source.kind if source else None,
            sink_kind=prompt_input.sink_kind,
            trust_boundary=source.trust_boundary if source else None,
            user_controlled=trace.user_controlled,
            model_refs=list(binding.model_refs),
            tool_refs=list(binding.tool_refs),
            capabilities=[item.model_copy(deep=True) for item in binding.capabilities],
            ingestions=[item.model_copy(deep=True) for item in binding.ingestions],
            agent_site=binding.site,
            tools_unresolved=binding.tools_unresolved,
            tool_approvals=dict(binding.tool_approvals),
            data_flow_path=[*trace.steps, sink_step],
            source_evidence=evidence,
            detector_ids=[self.detector_id],
            usage=UsageState(
                declared=True,
                imported=True,
                instantiated=True,
                invoked=True,
                reachable=reachable,
            ),
            confidence_factors=ConfidenceFactors(
                syntax_confidence=1.0,
                value_resolution_confidence=(resolved.confidence if resolved.resolved else 0.55),
                framework_identification_confidence=1.0,
                reachability_confidence=(0.85 if reachable is not Reachability.UNKNOWN else 0.25),
            ),
            resolution_path=resolution_path,
            reachability_path=reachability_path,
            source_contexts=[context.source_context],
            value_resolution=value_resolution,
        )


@dataclass(frozen=True)
class _Frame:
    """One resolved call the tracer descended into: params bind to ``call``'s args."""

    module_path: str
    function: str
    caller: _FlowTracer
    call: ast.Call


# Calls whose result is a plain transformation of their inputs.  Tainted input
# through one of these is still a *proven* flow; through any other call that
# the index cannot resolve, it is only a potential one.
_TRANSPARENT_CALLS = frozenset(
    {"str", "repr", "format", "textwrap.dedent", "json.dumps", "dict", "list", "tuple"}
)
_TRANSPARENT_METHODS = frozenset(
    {
        "format",
        "join",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "replace",
        "split",
        "splitlines",
        "encode",
        "decode",
        "removeprefix",
        "removesuffix",
        "get",
    }
)

# Calls that compute a value themselves and never return outside text.
_VALUE_CALLS = frozenset(
    {"len", "int", "float", "bool", "round", "min", "max", "sum", "abs", "range", "sorted", "set"}
)
_VALUE_MODULES = ("datetime.", "time.", "uuid.", "random.", "secrets.", "math.")

#: One value on the current path: a definition, or a name's entry value, within
#: one call context.
_SeenKey = tuple[object, ...]


class _FlowTracer:
    """Conservative expression tracer, bounded in depth, call depth, and visits.

    Within a file it follows assignments and expression composition.  With a
    :class:`ProjectIndex` it also follows, across files when needed:

    * a parameter of an ordinary function back to the arguments at its resolved
      call sites (``call_argument``);
    * a call into a project function through that function's ``return``
      expressions, with its parameters bound to this call's arguments
      (``call_return``) -- so a helper that ignores its input does not taint;
    * an imported name to the module-level binding that defines it
      (``import_reference``).

    Anything outside that subset stays ``unknown`` or, for an unresolved call
    that receives tainted input, is marked ``unresolved_call`` (potential).
    """

    def __init__(
        self,
        module: PythonModule,
        project: ProjectIndex | None = None,
        *,
        budget: Budget | None = None,
        frames: tuple[_Frame, ...] = (),
        ascent: int = 0,
    ) -> None:
        self.module = module
        self.project = project
        self.budget = budget or Budget()
        self.frames = frames
        self.ascent = ascent
        #: which call this body is being read for; the same line in another
        #: call is a different value
        self._context = (module.relative_path, tuple(id(frame.call) for frame in frames))
        self._traced: dict[Definition, FlowTrace] = {}

    def trace(self, node: ast.AST) -> FlowTrace:
        return self._trace(node, set(), 0)

    def _spawn(
        self,
        module: PythonModule,
        *,
        frames: tuple[_Frame, ...] | None = None,
        ascent: int | None = None,
    ) -> _FlowTracer:
        return _FlowTracer(
            module,
            self.project,
            budget=self.budget,
            frames=self.frames if frames is None else frames,
            ascent=self.ascent if ascent is None else ascent,
        )

    def _trace(self, node: ast.AST, seen: set[_SeenKey], depth: int) -> FlowTrace:
        if depth > _MAX_DEPTH:
            return FlowTrace(None, steps=(self._step(node, None, "max_depth"),))
        if not self.budget.spend():
            return FlowTrace(None, steps=(self._step(node, None, "analysis_budget_exhausted"),))

        if isinstance(node, ast.Constant):
            return FlowTrace(False)

        if isinstance(node, ast.Name):
            source = self._parameter_source(node)
            if source is not None and not self.module.reaching(node.id, node).definitions:
                return self._source(node, *source)
            named = _named_source(node.id)
            if named is not None:
                return self._source(node, *named)
            return self._name_flow(node, seen, depth)

        if isinstance(node, ast.Attribute):
            qualified = self.module.qualified_name(node) or node.attr
            source = _named_source(qualified)
            if source is not None:
                return self._source(node, *source)
            return self._trace(node.value, seen, depth + 1)

        if isinstance(node, ast.Subscript):
            qualified = self.module.qualified_name(node.value) or ""
            source = _named_source(qualified)
            if source is not None:
                return self._source(node, *source)
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                item = self._key_flow(node.value, node.slice.value, seen, depth)
                if item is not None:
                    return item
            return combine_traces(
                self._trace(node.value, seen, depth + 1),
                self._trace(node.slice, seen, depth + 1),
            )

        if isinstance(node, ast.Call):
            qualified = self.module.qualified_name(node.func) or ""
            source = _call_source(qualified)
            if source is not None:
                return self._source(node, *source)
            summarized = self._call_summary(node, seen, depth)
            if summarized is not None:
                return summarized
            children = [*node.args, *(kw.value for kw in node.keywords)]
            if isinstance(node.func, ast.Attribute):
                children.append(node.func.value)
            traced = combine_traces(
                *(self._trace(child, seen, depth + 1) for child in children)
            )
            if _is_fetch(self.module, node):
                host = _host_expression(self.module, _fetched_url(self.module, node))
                chosen = (
                    traced.user_controlled is True
                    and host is not None
                    and self._trace(host, seen, depth + 1).user_controlled is True
                )
                if traced.user_controlled is True:
                    # `requests.get` is not a dictionary's `get`: what comes
                    # back is the server's answer, not the input.
                    operation = EXTERNAL_FETCH if chosen else "unresolved_call"
                    return _with_step(traced, self._step(node, qualified, operation))
                return FlowTrace(None, steps=(self._step(node, qualified, EXTERNAL_CONTENT),))
            if traced.user_controlled is True and not _transparent_call(node, qualified):
                return _with_step(traced, self._step(node, qualified or None, "unresolved_call"))
            if traced.user_controlled is False and not _constant_call(node, qualified):
                # Constant arguments do not make the result constant: the call
                # may read a page, a file or a database.
                return FlowTrace(None, steps=(self._step(node, qualified or None, "opaque_call"),))
            return traced

        if isinstance(node, ast.JoinedStr):
            return combine_traces(*(self._trace(value, seen, depth + 1) for value in node.values))

        if isinstance(node, ast.FormattedValue):
            return self._trace(node.value, seen, depth + 1)

        if isinstance(node, ast.Dict):
            return combine_traces(*(self._trace(value, seen, depth + 1) for value in node.values))

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return combine_traces(*(self._trace(value, seen, depth + 1) for value in node.elts))

        if isinstance(node, ast.BinOp):
            return combine_traces(
                self._trace(node.left, seen, depth + 1),
                self._trace(node.right, seen, depth + 1),
            )

        if isinstance(node, ast.IfExp):
            return combine_traces(
                self._trace(node.body, seen, depth + 1),
                self._trace(node.orelse, seen, depth + 1),
            )

        if isinstance(node, ast.Await):
            return self._trace(node.value, seen, depth + 1)

        return FlowTrace(None, steps=(self._step(node, None, "dynamic_expression"),))

    # -- names --------------------------------------------------------------

    def _name_flow(self, node: ast.Name, seen: set[_SeenKey], depth: int) -> FlowTrace:
        """Trace every value the name can hold here, not only the nearest one."""
        reaching = self.module.reaching(node.id, node)
        parts: list[FlowTrace] = []
        looped = False
        for definition in reaching.definitions:
            if definition.value is None:
                parts.append(FlowTrace(None))
                continue
            key = (self._context, definition)
            if key in seen:
                # Already being traced on this path: in `p = p + q` inside a
                # loop, the earlier `p` adds nothing the trace does not have.
                looped = True
                self.budget.cycles += 1
                continue
            parts.append(self._definition_flow(node.id, definition, {*seen, key}, depth))
        if reaching.entry:
            parts.append(self._entry_flow(node, seen, depth))
        if not parts:
            operation = "cycle" if looped else "unknown_symbol"
            return FlowTrace(None, steps=(self._step(node, node.id, operation),))
        return parts[0] if len(parts) == 1 else combine_traces(*parts)

    def _key_flow(
        self, node: ast.AST, key: str, seen: set[_SeenKey], depth: int
    ) -> FlowTrace | None:
        """``config["system"]`` when ``config`` is one literal dictionary.

        None when the entry cannot be singled out; the whole value then counts.
        """
        if isinstance(node, ast.Name):
            reaching = self.module.reaching(node.id, node)
            if reaching.entry or len(reaching.definitions) != 1:
                return None
            [definition] = reaching.definitions
            if definition.kind != ASSIGN or (self._context, definition) in seen:
                return None
            node = definition.value
        if not isinstance(node, ast.Dict) or not all(
            isinstance(item, ast.Constant) for item in node.keys
        ):
            return None
        value = _dict_value(node, key)
        return self._trace(value, seen, depth + 1) if value is not None else None

    def _definition_flow(
        self, name: str, definition: Definition, seen: set[_SeenKey], depth: int
    ) -> FlowTrace:
        known = self._traced.get(definition)
        if known is not None:
            return known
        cycles = self.budget.cycles
        traced = self._trace(definition.value, seen, depth + 1)
        if definition.kind == WRITE and traced.user_controlled is not False:
            # Which element is read later is not tracked: neither safe nor proven.
            traced = FlowTrace(
                None, steps=(self._step(definition.value, name, "dynamic_expression"),)
            )
        traced = _with_step(traced, self._step(definition.value, name, "variable_reference"))
        # Reusable unless this path cut it short.
        if self.budget.cycles == cycles and not self.budget.exhausted and not any(
            step.operation in {"max_depth", "cycle"} for step in traced.steps
        ):
            self._traced[definition] = traced
        return traced

    def _entry_flow(self, node: ast.Name, seen: set[_SeenKey], depth: int) -> FlowTrace:
        """The value the name had before any assignment in this file."""
        source = self._parameter_source(node)
        if source is not None:
            return self._source(node, *source)
        key = (self._context, self.module.scope_for(node), node.id)
        if key in seen:
            self.budget.cycles += 1
            return FlowTrace(None, steps=(self._step(node, node.id, "cycle"),))
        crossed = self._parameter_flow(node, {*seen, key}, depth)
        if crossed is None:
            crossed = self._import_flow(node, {*seen, key}, depth)
        if crossed is not None:
            return crossed
        return FlowTrace(None, steps=(self._step(node, node.id, "unknown_symbol"),))

    # -- interprocedural ----------------------------------------------------

    def _parameter_flow(
        self, node: ast.Name, seen: set[_SeenKey], depth: int
    ) -> FlowTrace | None:
        """Bind a parameter of an ordinary function to its call-site arguments."""
        function = self.module.enclosing_function(node)
        if function is None or node.id not in _function_parameters(function.node):
            return None
        for frame in reversed(self.frames):
            if (
                frame.module_path == self.module.relative_path
                and frame.function == function.qualified_name
            ):
                argument = _argument_for(frame.call, function.node, node.id)
                if argument is None:
                    return FlowTrace(None, steps=(self._step(node, node.id, "unbound_parameter"),))
                traced = frame.caller._trace(argument, seen, depth + 1)
                return _with_step(traced, frame.caller._step(argument, node.id, "call_argument"))
        if self.project is None or self.ascent >= MAX_CALL_DEPTH:
            return None
        callers = self.project.python_callers(self.module, function)
        if not callers:
            return None
        traces: list[FlowTrace] = []
        for caller_module, call in callers[:MAX_CALL_SITES]:
            argument = _argument_for(call, function.node, node.id)
            if argument is None:
                traces.append(FlowTrace(None))
                continue
            caller = self._spawn(caller_module, frames=(), ascent=self.ascent + 1)
            traced = caller._trace(argument, seen, depth + 1)
            traces.append(_with_step(traced, caller._step(argument, node.id, "call_argument")))
        if len(callers) > MAX_CALL_SITES:
            traces.append(
                FlowTrace(None, steps=(self._step(node, node.id, "analysis_budget_exhausted"),))
            )
        return combine_traces(*traces)

    def _call_summary(
        self, node: ast.Call, seen: set[_SeenKey], depth: int
    ) -> FlowTrace | None:
        """Trace a call into a project function through its return values."""
        if self.project is None or len(self.frames) >= MAX_CALL_DEPTH:
            return None
        target = self.project.python_function(self.module, node.func)
        if target is None:
            return None
        if any(
            frame.module_path == target.module.relative_path
            and frame.function == target.info.qualified_name
            for frame in self.frames
        ):
            return FlowTrace(None, steps=(self._step(node, target.info.name, "cycle"),))
        returns = python_returns(target.info.node)
        if returns is None:
            return None
        if not returns:
            return FlowTrace(False)
        frame = _Frame(target.module.relative_path, target.info.qualified_name, self, node)
        callee = self._spawn(target.module, frames=(*self.frames, frame))
        traced = combine_traces(
            *(
                _with_step(
                    callee._trace(item, seen, depth + 1),
                    callee._step(item, target.info.name, "return_value"),
                )
                for item in returns
            )
        )
        return _with_step(traced, self._step(node, target.info.name, "call_return"))

    def _import_flow(
        self, node: ast.Name, seen: set[_SeenKey], depth: int
    ) -> FlowTrace | None:
        """Follow an imported module-level binding into the module defining it."""
        if self.project is None or node.id not in self.module.aliases:
            return None
        symbol = self.project.python_symbol(self.module, node.id)
        if symbol is None:
            return None
        bindings = symbol.module.assignments.get((None, symbol.name))
        if not bindings:
            return None
        binding = max(bindings, key=lambda item: item.line)
        target = self._spawn(symbol.module)
        traced = target._trace(binding.value, seen, depth + 1)
        return _with_step(traced, target._step(binding.value, node.id, "import_reference"))

    # -- sources ------------------------------------------------------------

    def _parameter_source(
        self, node: ast.Name
    ) -> tuple[str, str, str, bool | None] | None:
        function = self.module.enclosing_function(node)
        if function is None or function.entrypoint_kind not in _UNTRUSTED_ENTRYPOINTS:
            return None
        if node.id not in _function_parameters(function.node):
            return None
        kind, boundary = _UNTRUSTED_ENTRYPOINTS[function.entrypoint_kind]
        return kind, node.id, boundary, True

    def _source(
        self,
        node: ast.AST,
        kind: str,
        symbol: str,
        boundary: str,
        user_controlled: bool | None,
    ) -> FlowTrace:
        source = SourceRef(kind, _span(node), symbol, boundary, self.module.relative_path)
        return FlowTrace(
            user_controlled,
            (source,),
            (self._step(node, symbol, f"source:{kind}"),),
        )

    def _step(self, node: ast.AST, symbol: str | None, operation: str) -> ResolutionStep:
        return flow_step(self.module.relative_path, _span(node), symbol, operation)


def _with_step(trace: FlowTrace, step: ResolutionStep) -> FlowTrace:
    return FlowTrace(trace.user_controlled, trace.sources, (*trace.steps, step))


def _transparent_call(node: ast.Call, qualified: str) -> bool:
    if qualified in _TRANSPARENT_CALLS:
        return True
    return isinstance(node.func, ast.Attribute) and node.func.attr in _TRANSPARENT_METHODS


def _constant_call(node: ast.Call, qualified: str) -> bool:
    """Whether constant arguments are known to give a harmless result."""
    return (
        _transparent_call(node, qualified)
        or qualified in _VALUE_CALLS
        or qualified.startswith(_VALUE_MODULES)
    )


def _argument_for(
    call: ast.Call,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    parameter: str,
) -> ast.AST | None:
    """The expression ``call`` binds to ``parameter``, including its default."""
    args = function.args
    for keyword in call.keywords:
        if keyword.arg == parameter:
            return keyword.value
    positional = [*args.posonlyargs, *args.args]
    names = [item.arg for item in positional]
    if parameter in names:
        index = names.index(parameter)
        if index < len(call.args) and not any(
            isinstance(item, ast.Starred) for item in call.args[: index + 1]
        ):
            return call.args[index]
        defaults = args.defaults
        offset = len(positional) - len(defaults)
        if index >= offset:
            return defaults[index - offset]
        return None
    for item, default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        if item.arg == parameter:
            return default
    return None


def _provider_for_call(
    module: PythonModule, call: ast.Call, project: ProjectIndex | None = None
) -> str | None:
    qualified = module.qualified_name(call.func) or ""
    if module.has_import("agents") and (
        qualified in _OPENAI_AGENT_CONSTRUCTORS or qualified in _OPENAI_AGENT_RUNS
    ):
        return "openai-agents"
    imported = imported_client_provider(module, call.func, project)
    if (
        module.has_import("openai", "langchain_openai") or imported == "openai"
    ) and qualified.endswith(_OPENAI_SUFFIXES):
        return "openai"
    if (
        module.has_import("anthropic", "langchain_anthropic") or imported == "anthropic"
    ) and qualified.endswith(_ANTHROPIC_SUFFIXES):
        return "anthropic"
    return None


_CLIENT_CONSTRUCTORS = {
    "openai.OpenAI": "openai",
    "openai.AsyncOpenAI": "openai",
    "openai.AzureOpenAI": "openai",
    "openai.AsyncAzureOpenAI": "openai",
    "anthropic.Anthropic": "anthropic",
    "anthropic.AsyncAnthropic": "anthropic",
}


def imported_client_provider(
    module: PythonModule, func: ast.AST, project: ProjectIndex | None
) -> str | None:
    """The provider of an SDK client created in *another* module and imported here.

    ``from app.clients import client; client.chat.completions.create(...)``:
    this file never imports ``openai``, but the binding it calls was created
    with ``openai.OpenAI()`` where it is defined.
    """
    if project is None:
        return None
    root = func
    while isinstance(root, ast.Attribute):
        root = root.value
    if not isinstance(root, ast.Name) or root.id not in module.aliases:
        return None
    symbol = project.python_symbol(module, root.id)
    if symbol is None:
        return None
    bindings = symbol.module.assignments.get((None, symbol.name))
    if not bindings:
        return None
    value = max(bindings, key=lambda item: item.line).value
    if not isinstance(value, ast.Call):
        return None
    return _CLIENT_CONSTRUCTORS.get(symbol.module.qualified_name(value.func) or "")


def _prompt_inputs(
    module: PythonModule,
    call: ast.Call,
    provider: str,
    resolver: ValueResolver,
) -> list[PromptInput]:
    qualified = module.qualified_name(call.func) or ""
    rel = module.relative_path

    if provider == "openai-agents" and qualified in _OPENAI_AGENT_CONSTRUCTORS:
        expression = argument_node(call, ("instructions",))
        if expression is None:
            return []
        return [
            PromptInput(
                expression,
                "system",
                f"agent-instructions@{rel}:{getattr(expression, 'lineno', call.lineno)}",
                "openai.agents.Agent.instructions",
            )
        ]

    if provider == "openai-agents" and qualified in _OPENAI_AGENT_RUNS:
        message = argument_node(call, ("input",), positional=1)
        if message is None:
            return []
        sink = "openai.agents.Runner.run.input"
        return _split_messages(module, message, sink, resolver) or [
            PromptInput(
                message,
                "user",
                f"user-prompt@{rel}:{getattr(message, 'lineno', call.lineno)}",
                sink,
            )
        ]

    if qualified.endswith(".beta.threads.messages.create"):
        content = argument_node(call, ("content",))
        if content is None:
            return []
        role_node = argument_node(call, ("role",))
        role = resolver.resolve(role_node) if role_node is not None else None
        kind = (
            str(role.value).lower()
            if role is not None and role.resolved and isinstance(role.value, str)
            else "user"
        )
        kind = kind if kind in {"user", "assistant"} else "template"
        return [
            PromptInput(
                content,
                kind,
                f"{kind}-prompt@{rel}:{getattr(content, 'lineno', call.lineno)}",
                "openai.beta.threads.messages.content",
            )
        ]

    if qualified.endswith(".beta.assistants.create"):
        expression = argument_node(call, ("instructions",))
        if expression is None:
            return []
        return [
            PromptInput(
                expression,
                "system",
                f"assistant-instructions@{rel}:{call.lineno}",
                "openai.beta.assistants.create.instructions",
            )
        ]

    if qualified.endswith(_RESPONSES_SUFFIXES):
        found: list[PromptInput] = []
        instructions = argument_node(call, ("instructions",))
        if instructions is not None:
            found.append(
                PromptInput(
                    instructions,
                    "system",
                    f"system-prompt@{rel}:{getattr(instructions, 'lineno', call.lineno)}",
                    "openai.responses.create.instructions",
                )
            )
        response_input = argument_node(call, ("input",))
        if response_input is not None:
            kind = _expression_kind(response_input, "user")
            found.append(
                PromptInput(
                    response_input,
                    kind,
                    f"{kind}-prompt@{rel}:{getattr(response_input, 'lineno', call.lineno)}",
                    "openai.responses.create.input",
                )
            )
        return found

    if qualified.endswith((*_CHAT_SUFFIXES, ".messages.create", ".messages.stream")):
        system = argument_node(call, ("system",))
        messages = argument_node(call, ("messages",))
        found = []
        if system is not None:
            found.append(
                PromptInput(
                    system,
                    "system",
                    f"system-prompt@{rel}:{getattr(system, 'lineno', call.lineno)}",
                    f"{provider}.messages.system",
                )
            )
        if messages is not None:
            split = _split_messages(module, messages, f"{provider}.messages", resolver)
            if split:
                found.extend(split)
            else:
                kind = _expression_kind(messages, "template")
                found.append(
                    PromptInput(
                        messages,
                        kind,
                        f"{kind}-prompt@{rel}:{getattr(messages, 'lineno', call.lineno)}",
                        f"{provider}.messages",
                    )
                )
        return found

    if qualified.endswith(".completions.create"):
        expression = argument_node(call, ("prompt",), positional=0)
        if expression is None:
            return []
        kind = _expression_kind(expression, "user")
        return [
            PromptInput(
                expression,
                kind,
                f"{kind}-prompt@{rel}:{getattr(expression, 'lineno', call.lineno)}",
                f"{provider}.completions.create.prompt",
            )
        ]
    return []


def _split_messages(
    module: PythonModule,
    expression: ast.AST,
    sink_prefix: str,
    resolver: ValueResolver,
) -> list[PromptInput]:
    sequences = _dereference_sequences(module, expression, set(), 0)
    items = [item for sequence in sequences for item in sequence.elts]
    # One literal list is all or nothing.  When the list is put together from
    # several pieces, a piece that is not a literal message must not hide the
    # ones that are.
    pieces = len(sequences) > 1
    found: list[PromptInput] = []
    for index, item in enumerate(items):
        if not isinstance(item, ast.Dict):
            if pieces:
                continue
            return []
        role_node = _dict_value(item, "role")
        content = _dict_value(item, "content")
        if content is None:
            if pieces:
                continue
            return []
        role_result = resolver.resolve(role_node) if role_node is not None else None
        role = (
            str(role_result.value).lower()
            if role_result is not None
            and role_result.resolved
            and isinstance(role_result.value, str)
            else "unknown"
        )
        kind = role if role in {"system", "developer", "user", "assistant"} else "template"
        line = getattr(item, "lineno", getattr(content, "lineno", 1))
        suffix = "" if kind in {"system", "developer"} else f":{index}"
        found.append(
            PromptInput(
                content,
                kind,
                f"{kind}-prompt@{module.relative_path}:{line}{suffix}",
                f"{sink_prefix}.{kind}.content",
            )
        )
    return found


def _dereference_sequences(
    module: PythonModule,
    expression: ast.AST,
    seen: set[Definition],
    depth: int,
) -> list[ast.List | ast.Tuple]:
    """Every literal list the expression can be, or can be built from."""
    if depth > _MAX_DEPTH:
        return []
    if isinstance(expression, (ast.List, ast.Tuple)):
        return [expression]
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
        return [
            *_dereference_sequences(module, expression.left, seen, depth + 1),
            *_dereference_sequences(module, expression.right, seen, depth + 1),
        ]
    if not isinstance(expression, ast.Name):
        return []
    found: list[ast.List | ast.Tuple] = []
    for definition in module.reaching(expression.id, expression).definitions:
        if definition in seen or definition.kind not in {ASSIGN, AUGMENT}:
            continue
        seen.add(definition)
        found.extend(_dereference_sequences(module, definition.value, seen, depth + 1))
    return found


def _dict_value(node: ast.Dict, key: str) -> ast.AST | None:
    for key_node, value_node in zip(node.keys, node.values, strict=True):
        if isinstance(key_node, ast.Constant) and key_node.value == key:
            return value_node
    return None


def _expression_kind(expression: ast.AST, default: str) -> str:
    if isinstance(expression, ast.Name):
        lowered = expression.id.lower()
        if "system" in lowered or "instruction" in lowered or "developer" in lowered:
            return "system"
    return default


def _model_refs(call: ast.Call, resolver: ValueResolver) -> list[str]:
    expression = argument_node(call, ("model", "model_name"))
    if expression is None:
        return []
    resolved = resolver.resolve(expression)
    if not resolved.resolved or not isinstance(resolved.value, str):
        return []
    value = resolved.value.strip()
    lowered = value.lower()
    sensitive_marker = any(
        marker in lowered
        for marker in ("password", "api_key", "api-key", "secret", "bearer ")
    )
    opaque_secret = len(value) >= 48 and value.isalnum()
    if (
        not value
        or len(value) > 160
        or lowered.startswith("sk-")
        or sensitive_marker
        or opaque_secret
    ):
        return []
    return [value]


@dataclass(frozen=True)
class _BoundTool:
    """A tool listed in an agent's ``tools=[...]``, resolved to its definition."""

    name: str
    module: PythonModule
    function: ast.FunctionDef | ast.AsyncFunctionDef | None


def _agent_binding(
    module: PythonModule, call: ast.Call, detector_id: str, project: ProjectIndex | None
) -> _AgentBinding:
    """Tools bound where the prompt is sent, or by the agent it is sent to."""
    owners = [(module, call)]
    runs_agent = (module.qualified_name(call.func) or "") in _OPENAI_AGENT_RUNS
    if runs_agent:
        agent = argument_node(call, ("starting_agent",), positional=0)
        owners = _agent_constructors(module, agent, project, 0)
    model_refs: list[str] = []
    tools: list[_BoundTool] = []
    ingestions: list[ToolIngestion] = []
    sdk_tools: list[ToolCapability] = []
    for owner, constructor in owners:
        model_refs.extend(_model_refs(constructor, ValueResolver(owner)))
        bound = _bound_tools(owner, constructor, project)
        known = {tool.name for tool in tools}
        tools.extend(tool for tool in bound if tool.name not in known)
        ingestions.extend(_ingestions(owner, constructor, bound, detector_id, project))
        sdk_tools.extend(_sdk_capabilities(owner, constructor, detector_id, project))
    site_module, site_call = owners[0] if len(owners) == 1 else (module, call)
    return _AgentBinding(
        model_refs=list(dict.fromkeys(model_refs)),
        tool_refs=list(
            dict.fromkeys(
                [*(tool.name for tool in tools), *(item.tool_name for item in sdk_tools)]
            )
        ),
        capabilities=[*_bound_tool_capabilities(tools, detector_id, project), *sdk_tools],
        ingestions=ingestions,
        site=call_site(site_module.relative_path, _span(site_call)),
        tool_approvals={
            **dict.fromkeys(
                name
                for owner, constructor in owners
                for name in other_sdk_tools(owner, constructor, project)
            ),
            **{item.tool_name: item.approval for item in sdk_tools},
            **{
                tool.name: tool_approval(tool.module, tool.function) if tool.function else None
                for tool in tools
            },
        },
        tools_unresolved=not owners
        or any(tools_unresolved(owner, constructor, project) for owner, constructor in owners),
        evidence=[
            binding_evidence(owner.relative_path, _span(constructor), detector_id)
            for owner, constructor in owners
            if runs_agent
        ],
    )


def _agent_constructors(
    module: PythonModule, node: ast.AST | None, project: ProjectIndex | None, depth: int
) -> list[tuple[PythonModule, ast.Call]]:
    """Every ``Agent(...)`` the expression can be; empty when not resolved."""
    return _constructions(module, node, project, _OPENAI_AGENT_CONSTRUCTORS, depth)


def _constructions(
    module: PythonModule,
    node: ast.AST | None,
    project: ProjectIndex | None,
    names: Collection[str],
    depth: int,
) -> list[tuple[PythonModule, ast.Call]]:
    """Every call of one of ``names`` the expression can be the result of."""
    if node is None or depth > _MAX_HELPER_DEPTH:
        return []
    found: list[tuple[PythonModule, ast.Call]] = []
    if isinstance(node, ast.Call):
        if (module.qualified_name(node.func) or "") in names:
            return [(module, node)]
        target = project.python_function(module, node.func) if project is not None else None
        if target is not None:
            for item in python_returns(target.info.node) or ():
                found.extend(_constructions(target.module, item, project, names, depth + 1))
    elif isinstance(node, ast.Name):
        for definition in module.reaching(node.id, node).definitions:
            if definition.kind == ASSIGN:
                found.extend(
                    _constructions(module, definition.value, project, names, depth + 1)
                )
        if not found and project is not None and node.id in module.aliases:
            symbol = project.python_symbol(module, node.id)
            bindings = (
                symbol.module.assignments.get((None, symbol.name)) if symbol is not None else None
            )
            if symbol is not None and bindings:
                value = max(bindings, key=lambda item: item.line).value
                found.extend(_constructions(symbol.module, value, project, names, depth + 1))
    unique: dict[int, tuple[PythonModule, ast.Call]] = {id(item[1]): item for item in found}
    return list(unique.values())


def _bound_tools(
    module: PythonModule, call: ast.Call, project: ProjectIndex | None
) -> list[_BoundTool]:
    """Return explicit tools from an agent constructor's ``tools`` list.

    A tool may be defined in this file or imported from another module of the
    project; ``tools=TOOLS`` may name a list defined elsewhere.  A name that
    cannot be resolved keeps its place (so ``tool_refs`` stays complete) but
    carries no definition, and therefore never yields a capability.
    """
    expression = argument_node(call, ("tools",))
    if expression is None:
        return []
    located = _dereference_sequence_anywhere(module, expression, project)
    if located is None:
        return []
    owner, sequence = located
    found: list[_BoundTool] = []
    for item in sequence.elts:
        qualified = owner.qualified_name(item)
        if qualified is None:
            # `WebSearchTool()` has no name to resolve; the tools next to it do.
            continue
        if _constructions(owner, item, project, _SDK_TOOLS, 0):
            continue  # named after the SDK tool, not after the variable holding it
        name = qualified.rsplit(".", 1)[-1]
        if any(existing.name == name for existing in found):
            continue
        found.append(_resolve_tool(owner, item, name, project))
    return found


def tools_unresolved(
    module: PythonModule, call: ast.Call, project: ProjectIndex | None
) -> bool:
    """Whether ``call`` may bind tools that :func:`_bound_tools` does not return."""
    expression = argument_node(call, ("tools",))
    if expression is None:
        return any(keyword.arg is None for keyword in call.keywords)
    if isinstance(expression, ast.Constant) and expression.value is None:
        return False
    located = _dereference_sequence_anywhere(module, expression, project)
    if located is None:
        return True
    owner, sequence = located
    for item in sequence.elts:
        if owner.qualified_name(item) is not None:
            continue
        if isinstance(item, ast.Call):
            name = owner.qualified_name(item.func) or ""
            # The SDK's own tools, and another agent offered as a tool.
            if name.startswith("agents.") or name.endswith(".as_tool"):
                continue
        return True
    return False


def other_sdk_tools(
    module: PythonModule, call: ast.Call, project: ProjectIndex | None
) -> list[str]:
    """SDK tools given to ``call`` whose effect is not known, such as ``HostedMCPTool``."""
    located = _dereference_sequence_anywhere(
        module, argument_node(call, ("tools",)) or ast.Constant(value=None), project
    )
    if located is None:
        return []
    owner, sequence = located
    names = [
        owner.qualified_name(item.func) or ""
        for item in sequence.elts
        if isinstance(item, ast.Call)
    ]
    return [
        name.rsplit(".", 1)[-1]
        for name in names
        if name.startswith("agents.") and name not in _WEB_SEARCH_TOOLS and name not in _SDK_TOOLS
    ]


def _resolve_tool(
    module: PythonModule, item: ast.AST, name: str, project: ProjectIndex | None
) -> _BoundTool:
    local = [info for info in module.functions.values() if info.name == name]
    if isinstance(item, ast.Name) and item.id not in module.aliases:
        node = local[0].node if len(local) == 1 else None
        return _BoundTool(name, module, node)
    if project is not None:
        target = project.python_function(module, item)
        if target is not None:
            return _BoundTool(name, target.module, target.info.node)
    return _BoundTool(name, module, None)


def _dereference_sequence_anywhere(
    module: PythonModule, expression: ast.AST, project: ProjectIndex | None
) -> tuple[PythonModule, ast.List | ast.Tuple] | None:
    sequences = _dereference_sequences(module, expression, set(), 0)
    if len(sequences) == 1:
        return module, sequences[0]
    if sequences:
        return module, ast.List(
            elts=[item for sequence in sequences for item in sequence.elts], ctx=ast.Load()
        )
    if project is None or not isinstance(expression, ast.Name):
        return None
    symbol = project.python_symbol(module, expression.id)
    if symbol is None:
        return None
    bindings = symbol.module.assignments.get((None, symbol.name))
    if not bindings:
        return None
    value = max(bindings, key=lambda item: item.line).value
    if isinstance(value, (ast.List, ast.Tuple)):
        return symbol.module, value
    return None


def _bound_tool_capabilities(
    tools: list[_BoundTool],
    detector_id: str,
    project: ProjectIndex | None,
) -> list[ToolCapability]:
    """Classify high-impact calls only inside explicitly bound decorated tools.

    Operations are searched in the tool body and, through resolvable project
    calls, in helpers the tool passes its parameters to (bounded depth).  A
    capability is only reported when a tool parameter provably reaches the
    operation's arguments; a fixed command is not model-controlled.
    """
    found: list[ToolCapability] = []
    for tool in tools:
        if tool.function is None or not _is_recognized_tool(tool.module, tool.function):
            continue
        parameters = _function_parameters(tool.function)
        controlled = {parameter: {parameter} for parameter in parameters}
        capabilities = _capabilities_in(
            tool,
            tool.module,
            tool.function,
            controlled,
            detector_id,
            project,
            chain=[],
            visited=set(),
        )
        approval = tool_approval(tool.module, tool.function)
        for capability in capabilities:
            capability.approval = approval
            capability.approval_required = approval == REQUIRED
        found.extend(capabilities)
    return found


def _sdk_capabilities(
    module: PythonModule,
    call: ast.Call,
    detector_id: str,
    project: ProjectIndex | None,
) -> list[ToolCapability]:
    """What the SDK's own shell, computer and patch tools in ``tools=[...]`` can do."""
    expression = argument_node(call, ("tools",))
    located = (
        _dereference_sequence_anywhere(module, expression, project)
        if expression is not None
        else None
    )
    if located is None:
        return []
    owner, sequence = located
    found: list[ToolCapability] = []
    for item in sequence.elts:
        for tool_module, constructor in _constructions(owner, item, project, _SDK_TOOLS, 0):
            qualified = tool_module.qualified_name(constructor.func) or ""
            name = qualified.rsplit(".", 1)[-1]
            if name == "ShellTool" and not _runs_on_this_host(tool_module, constructor):
                continue
            found.append(
                sdk_capability(
                    tool_module.relative_path,
                    _span(constructor),
                    detector_id,
                    tool_name=name,
                    operation=qualified,
                    action=_SDK_TOOLS[qualified],
                    approval=_sdk_approval(tool_module, constructor),
                )
            )
    return found


def _runs_on_this_host(module: PythonModule, call: ast.Call) -> bool:
    """``ShellTool`` runs here or in a container at OpenAI.

    Only the local mode takes an executor.  Without one, the environment has to
    say so: one that cannot be read supports no claim.
    """
    if argument_node(call, ("executor",), positional=0) is not None:
        return True
    environment = argument_node(call, ("environment",))
    if isinstance(environment, ast.Name):
        only = module.reaching(environment.id, environment).only
        environment = only.value if only is not None else environment
    if not isinstance(environment, ast.Dict):
        return False
    kind = _dict_value(environment, "type")
    return isinstance(kind, ast.Constant) and kind.value == "local"


def _always_asks(module: PythonModule, call: ast.Call) -> bool:
    """``needs_approval=True`` and no callback that may answer in place of a person."""
    resolver = ValueResolver(module, exact=True)

    def constant(name: str, value: object) -> bool:
        node = argument_node(call, (name,))
        if node is None:
            return False
        resolved = resolver.resolve(node)
        return resolved.resolved and resolved.value is value

    if any(keyword.arg is None for keyword in call.keywords):
        return False
    answered = argument_node(call, ("on_approval",)) is not None
    return constant("needs_approval", True) and (
        not answered or constant("on_approval", None)
    )


def _sdk_approval(module: PythonModule, call: ast.Call) -> str | None:
    """The approval setting of an SDK tool that is constructed here."""
    if _always_asks(module, call):
        return REQUIRED
    if any(keyword.arg is None for keyword in call.keywords):
        return None
    state = _approval_setting(module, argument_node(call, ("needs_approval",)))
    # Required, but ``on_approval`` may answer in place of a person.
    return CONDITIONAL if state == REQUIRED else state


def tool_approval(
    module: PythonModule, function: ast.FunctionDef | ast.AsyncFunctionDef
) -> str | None:
    """``@function_tool(needs_approval=True)``; a callable may still say no."""
    for decorator in function.decorator_list:
        call = decorator if isinstance(decorator, ast.Call) else None
        if module.qualified_name(call.func if call else decorator) not in _OPENAI_TOOL_DECORATORS:
            continue
        if call is None:
            return NOT_REQUIRED
        if any(keyword.arg is None for keyword in call.keywords):
            return None
        return _approval_setting(module, argument_node(call, ("needs_approval",)))
    return None


def _approval_setting(module: PythonModule, node: ast.AST | None) -> str | None:
    if node is None:
        return NOT_REQUIRED
    resolved = ValueResolver(module, exact=True).resolve(node)
    if resolved.resolved:
        if resolved.value is True:
            return REQUIRED
        return NOT_REQUIRED if resolved.value in (False, None) else None
    if isinstance(node, ast.Lambda) or (
        isinstance(node, ast.Name)
        and any(info.name == node.id for info in module.functions.values())
    ):
        return CONDITIONAL
    return None


def _ingestions(
    module: PythonModule,
    call: ast.Call,
    tools: list[_BoundTool],
    detector_id: str,
    project: ProjectIndex | None,
) -> list[ToolIngestion]:
    """Bound tools that return a page the model chose, or search the web."""
    found: list[ToolIngestion] = []

    def add(owner: PythonModule, node: ast.Call, name: str, kind: str) -> None:
        operation = owner.qualified_name(node.func) or name
        found.append(
            ToolIngestion(
                tool_name=name,
                kind=kind,
                operation=operation,
                source_evidence=[
                    ingestion_evidence(
                        owner.relative_path,
                        _span(node),
                        detector_id,
                        tool_name=name,
                        kind=kind,
                        operation=operation,
                    )
                ],
            )
        )

    expression = argument_node(call, ("tools",))
    located = (
        _dereference_sequence_anywhere(module, expression, project)
        if expression is not None
        else None
    )
    if located is not None:
        owner, sequence = located
        for item in sequence.elts:
            for tool_module, search in _constructions(owner, item, project, _WEB_SEARCH_TOOLS, 0):
                name = (tool_module.qualified_name(search.func) or "").rsplit(".", 1)[-1]
                add(tool_module, search, name, "web_search")
    for tool in tools:
        if tool.function is None or not _is_recognized_tool(tool.module, tool.function):
            continue
        page = _returned_page(
            tool.module, tool.function, _function_parameters(tool.function), project, 0
        )
        if page is not None:
            add(*page, tool.name, "web_page")
    return found


def _returned_page(
    module: PythonModule,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    parameters: set[str],
    project: ProjectIndex | None,
    depth: int,
) -> tuple[PythonModule, ast.Call] | None:
    """The fetch whose page ``function`` returns, when a parameter picks the host."""
    if depth >= _MAX_HELPER_DEPTH:
        return None
    stack: list[ast.AST] = list(python_returns(function) or ())
    seen: set[Definition] = set()
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Name):
            for definition in module.reaching(node.id, node).definitions:
                if definition.value is not None and definition not in seen:
                    seen.add(definition)
                    stack.append(definition.value)
            continue
        if isinstance(node, ast.Compare) or (
            isinstance(node, ast.Attribute) and node.attr in _RESPONSE_STATUS
        ):
            continue
        if isinstance(node, ast.IfExp):
            stack.extend((node.body, node.orelse))
            continue
        if isinstance(node, ast.Call):
            if (module.qualified_name(node.func) or "") in _VALUE_CALLS:
                continue
            if _is_fetch(module, node):
                host = _host_expression(module, _fetched_url(module, node))
                if host is not None and any(
                    _expression_uses_parameter(module, host, name, set(), 0)
                    for name in parameters
                ):
                    return module, node
                continue
            helper = project.python_function(module, node.func) if project is not None else None
            if helper is not None:
                passed = {
                    name
                    for name in _function_parameters(helper.info.node)
                    if (argument := _argument_for(node, helper.info.node, name)) is not None
                    and any(
                        _expression_uses_parameter(module, argument, own, set(), 0)
                        for own in parameters
                    )
                }
                page = _returned_page(
                    helper.module, helper.info.node, passed, project, depth + 1
                )
                if page is not None:
                    return page
        stack.extend(ast.iter_child_nodes(node))
    return None


def _is_fetch(module: PythonModule, call: ast.Call) -> bool:
    """Whether the call reads a URL: a known function, or a method of a client."""
    if (module.qualified_name(call.func) or "") in _FETCH_CALLS:
        return True
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _FETCH_METHODS:
        return False
    client = call.func.value
    values: list[ast.AST | None] = [client]
    if isinstance(client, ast.Name):
        values = [item.value for item in module.reaching(client.id, client).definitions]
    return any(
        isinstance(value, ast.Call)
        and (module.qualified_name(value.func) or "") in _FETCH_CLIENTS
        for value in values
    )


def _fetched_url(module: PythonModule, call: ast.Call) -> ast.AST | None:
    name = (module.qualified_name(call.func) or "").rsplit(".", 1)[-1]
    return argument_node(call, ("url",), positional=1 if name in {"request", "stream"} else 0)


def _host_expression(module: PythonModule, url: ast.AST | None) -> ast.AST | None:
    """The part of a URL expression that decides its host; None when it is fixed.

    ``f"https://api.example/{q}"`` always asks the same server, whatever ``q``
    is; in ``f"https://{q}/"`` and ``url`` the value picks the server.
    """
    text = ""
    for piece in _url_pieces(module, url, 0) if url is not None else ():
        if not isinstance(piece, ast.Constant):
            return piece
        text += str(piece.value)
        if FIXED_HOST.match(text):
            return None
    return None


def _url_pieces(module: PythonModule, node: ast.AST, depth: int) -> list[ast.AST]:
    """The URL expression from left to right, as constants and other values."""
    if depth > _MAX_DEPTH:
        return [node]
    if isinstance(node, ast.JoinedStr):
        return [
            piece for value in node.values for piece in _url_pieces(module, value, depth + 1)
        ]
    if isinstance(node, ast.FormattedValue):
        return _url_pieces(module, node.value, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [
            *_url_pieces(module, node.left, depth + 1),
            *_url_pieces(module, node.right, depth + 1),
        ]
    template: ast.AST | None = None
    values: list[ast.AST] = []
    marker = "{"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        template, values, marker = node.left, [node.right], "%"
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        template = node.func.value
        values = [*node.args, *(item.value for item in node.keywords)]
    if template is not None:
        head = _url_pieces(module, template, depth + 1)
        if len(head) == 1 and isinstance(head[0], ast.Constant):
            return [ast.Constant(str(head[0].value).split(marker, 1)[0]), *values]
        return [node]
    if isinstance(node, ast.Name):
        reaching = module.reaching(node.id, node)
        if len(reaching.definitions) == 1 and not reaching.entry:
            [definition] = reaching.definitions
            if definition.kind == ASSIGN and definition.value is not None:
                return _url_pieces(module, definition.value, depth + 1)
    return [node]


def _capabilities_in(
    tool: _BoundTool,
    module: PythonModule,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    controlled: dict[str, set[str]],
    detector_id: str,
    project: ProjectIndex | None,
    *,
    chain: list[Evidence],
    visited: set[tuple[str, int]],
) -> list[ToolCapability]:
    """Operations in ``function`` reached by the tool parameters in ``controlled``.

    ``controlled`` maps a local parameter to the *tool* parameters that flow
    into it, so a capability always names the model-controlled tool inputs.
    """
    key = (module.relative_path, function.lineno)
    if key in visited or len(chain) >= _MAX_HELPER_DEPTH:
        return []
    visited = {*visited, key}
    found: list[ToolCapability] = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        qualified = module.qualified_name(node.func) or ""
        classified = _classify_capability(qualified, node)
        if classified is not None:
            reached = sorted(
                {
                    tool_parameter
                    for local, tool_parameters in controlled.items()
                    if _call_uses_parameter(module, node, local, set(), 0)
                    for tool_parameter in tool_parameters
                }
            )
            if not reached:
                continue
            kind, impact, severity = classified
            evidence = capability_evidence(
                module.relative_path,
                _span(node),
                detector_id,
                tool_name=tool.name,
                kind=kind,
                operation=qualified,
            )
            found.append(
                ToolCapability(
                    tool_name=tool.name,
                    kind=kind,
                    operation=qualified,
                    impact=impact,
                    severity=severity,
                    controlled_parameters=reached,
                    source_evidence=[*(item.model_copy() for item in chain), evidence],
                )
            )
            continue
        if project is None:
            continue
        helper = project.python_function(module, node.func)
        if helper is None:
            continue
        mapped: dict[str, set[str]] = {}
        for parameter in _function_parameters(helper.info.node):
            argument = _argument_for(node, helper.info.node, parameter)
            if argument is None:
                continue
            reached_by = {
                tool_parameter
                for local, tool_parameters in controlled.items()
                if _expression_uses_parameter(module, argument, local, set(), 0)
                for tool_parameter in tool_parameters
            }
            if reached_by:
                mapped[parameter] = reached_by
        if not mapped:
            continue
        hop = capability_evidence(
            module.relative_path,
            _span(node),
            detector_id,
            tool_name=tool.name,
            kind="helper_call",
            operation=helper.info.name,
        )
        hop.matched_pattern = f"bound-tool-helper:{helper.info.name}"
        found.extend(
            _capabilities_in(
                tool,
                helper.module,
                helper.info.node,
                mapped,
                detector_id,
                project,
                chain=[*chain, hop],
                visited=visited,
            )
        )
    return found


def cross_file_reachability(
    module: PythonModule, node: ast.AST, project: ProjectIndex | None
) -> tuple[Reachability, list[str]]:
    """Same-file reachability, extended through resolved cross-file callers.

    A sink in ``agents/main.py`` with no entrypoint of its own is reachable
    when a route in another module calls the function containing it.  The
    returned path names each hop as ``file:function``.  Without a resolved
    caller the same-file verdict stands, so ``unknown`` is never upgraded to
    ``false``.
    """
    verdict, path = module.reachability(node)
    if verdict is Reachability.TRUE or project is None:
        return verdict, path
    function = module.enclosing_function(node)
    if function is None:
        return verdict, path
    queue: list[tuple[PythonModule, FunctionInfo, list[str]]] = [
        (module, function, [f"{module.relative_path}:{function.name}"])
    ]
    seen: set[tuple[str, str]] = set()
    while queue:
        current_module, current, trail = queue.pop(0)
        key = (current_module.relative_path, current.qualified_name)
        if key in seen or len(trail) > MAX_CALL_DEPTH + 1:
            continue
        seen.add(key)
        for caller_module, call in project.python_callers(current_module, current)[
            :MAX_CALL_SITES
        ]:
            caller_verdict, caller_path = caller_module.reachability(call)
            if caller_verdict is Reachability.TRUE:
                return Reachability.TRUE, [*caller_path, *trail]
            caller = caller_module.enclosing_function(call)
            if caller is not None:
                hop = f"{caller_module.relative_path}:{caller.name}"
                queue.append((caller_module, caller, [hop, *trail]))
    return verdict, path


def _is_recognized_tool(
    module: PythonModule,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    return tool_framework(module, node) is not None


def tool_framework(
    module: PythonModule,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> str | None:
    """The framework a decorator registers ``node`` with as a tool, if any."""
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        qualified = module.qualified_name(target) or ""
        if qualified in _OPENAI_TOOL_DECORATORS:
            return "openai-agents"
        if qualified in {"langchain_core.tools.tool", "langchain.tools.tool"}:
            return "langchain"
        if qualified in {"mcp.tool", "fastmcp.tool"}:
            return "mcp"
        if qualified.endswith(".tool") and module.has_import("mcp", "fastmcp"):
            return "mcp"
    return None


def _classify_capability(
    qualified: str,
    call: ast.Call,
) -> tuple[str, str, str] | None:
    lowered = qualified.lower()
    if lowered in {
        "subprocess.run",
        "subprocess.popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "os.system",
        "os.popen",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
    }:
        return ("command_execution", "execute operating-system commands", "critical")
    if lowered in {
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "shutil.rmtree",
        "pathlib.path.unlink",
        "pathlib.path.rmdir",
        "unlink",
        "rmdir",
    }:
        return ("destructive_filesystem", "delete files or directories", "high")
    if lowered in {
        "pathlib.path.write_text",
        "pathlib.path.write_bytes",
        "write_text",
        "write_bytes",
    } or (lowered in {"open", "builtins.open"} and _open_can_write(call)):
        return ("filesystem_write", "write or overwrite local files", "medium")
    if lowered.endswith((".sendmail", ".send_message")) and any(
        marker in lowered for marker in ("smtp", "mail", "email")
    ):
        return ("external_action", "send messages to an external recipient", "high")
    if lowered in {
        "requests.post",
        "requests.put",
        "requests.patch",
        "requests.delete",
        "httpx.post",
        "httpx.put",
        "httpx.patch",
        "httpx.delete",
        "urllib.request.urlopen",
    }:
        return ("network_egress", "send data or state-changing requests off host", "medium")
    return None


def _open_can_write(call: ast.Call) -> bool:
    mode: ast.AST | None = call.args[1] if len(call.args) > 1 else None
    for keyword in call.keywords:
        if keyword.arg == "mode":
            mode = keyword.value
            break
    return (
        isinstance(mode, ast.Constant)
        and isinstance(mode.value, str)
        and any(flag in mode.value for flag in ("w", "a", "x", "+"))
    )


def _function_parameters(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    args = node.args
    parameters = {
        item.arg for item in (*args.posonlyargs, *args.args, *args.kwonlyargs)
    }
    if args.vararg is not None:
        parameters.add(args.vararg.arg)
    if args.kwarg is not None:
        parameters.add(args.kwarg.arg)
    return parameters


def _call_uses_parameter(
    module: PythonModule,
    call: ast.Call,
    parameter: str,
    seen: set[Definition],
    depth: int,
) -> bool:
    expressions: list[ast.AST] = [*call.args, *(item.value for item in call.keywords)]
    if isinstance(call.func, ast.Attribute):
        expressions.append(call.func.value)
    return any(
        _expression_uses_parameter(module, item, parameter, seen, depth)
        for item in expressions
    )


def _expression_uses_parameter(
    module: PythonModule,
    node: ast.AST,
    parameter: str,
    seen: set[Definition],
    depth: int,
) -> bool:
    if depth > _MAX_DEPTH:
        return False
    if isinstance(node, ast.Name):
        if node.id == parameter:
            return True
        for definition in module.reaching(node.id, node).definitions:
            if definition.value is None or definition in seen:
                continue
            seen.add(definition)
            if _expression_uses_parameter(module, definition.value, parameter, seen, depth + 1):
                return True
        return False
    return any(
        _expression_uses_parameter(module, child, parameter, seen, depth + 1)
        for child in ast.iter_child_nodes(node)
    )


def _named_source(name: str) -> tuple[str, str, str, bool | None] | None:
    lowered = name.lower()
    if lowered == "sys.argv" or lowered.startswith("sys.argv"):
        return "cli_argument", name, "local_user_to_application", True
    if "websocket" in lowered:
        return "websocket_message", name, "network_to_application", True
    request_markers = (
        "request.",
        ".request.",
    )
    if lowered == "request" or any(marker in lowered for marker in request_markers):
        return "http_request", name, "network_to_application", True
    if any(marker in lowered for marker in ("retrieved_doc", "retrieved_context", "rag_context")):
        return "retrieved_document", name, "retrieval_to_prompt", None
    return None


def _call_source(name: str) -> tuple[str, str, str, bool | None] | None:
    lowered = name.lower()
    if lowered in {"input", "builtins.input"}:
        return "cli_argument", name, "local_user_to_application", True
    if lowered in {"os.getenv", "os.environ.get"}:
        return "environment", name, "environment_to_application", None
    named = _named_source(name)
    if named is not None:
        return named
    if lowered.endswith((".read", ".read_text", ".read_bytes")):
        return "file", name, "filesystem_to_application", None
    if any(marker in lowered for marker in ("retriever.invoke", "similarity_search", ".retrieve")):
        return "retrieved_document", name, "retrieval_to_prompt", None
    if lowered.endswith((".fetchone", ".fetchall")):
        return "database", name, "database_to_application", None
    return None
