"""AST detector for OpenAI SDK and LangChain OpenAI model invocations."""

from __future__ import annotations

import ast
from collections.abc import Iterable

from aibom.detectors.base import ScanContext
from aibom.detectors.python.common import (
    argument_node,
    assigned_name,
    imported_roots,
    model_entity,
    require_python,
    resolve_argument,
    root_name,
    service_entity,
)
from aibom.detectors.python.parser import PythonModule
from aibom.detectors.python.prompt_flow import imported_client_provider
from aibom.detectors.python.value_resolver import ValueResolver
from aibom.detectors.result import Detection
from aibom.redaction import safe_endpoint

_ROOTS = {"openai", "langchain_openai"}
_CONSTRUCTORS = {
    "openai.OpenAI",
    "openai.AsyncOpenAI",
    "openai.AzureOpenAI",
    "openai.AsyncAzureOpenAI",
    "langchain_openai.ChatOpenAI",
    "langchain_openai.AzureChatOpenAI",
}
_AZURE_CLIENTS = {"openai.AzureOpenAI", "openai.AsyncAzureOpenAI"}
_DEPLOYMENT_ARGS = ("azure_deployment", "deployment_name")
_API_SUFFIXES = (
    ".responses.create",
    ".responses.parse",
    ".responses.stream",
    ".chat.completions.create",
    ".chat.completions.parse",
    ".chat.completions.stream",
    ".completions.create",
    ".embeddings.create",
    ".images.generate",
    ".audio.transcriptions.create",
    ".beta.assistants.create",
)


class OpenAIPythonDetector:
    detector_id = "python.openai.ast"

    def supports(self, path: str) -> bool:
        return path.lower().endswith(".py")

    def detect(self, context: ScanContext) -> Iterable[Detection]:
        module = require_python(context)
        resolver = ValueResolver(module)
        for node in module.import_nodes:
            if imported_roots(node) & _ROOTS:
                yield Detection(
                    service_entity(
                        context,
                        node,
                        detector_id=self.detector_id,
                        name="openai",
                        endpoint="https://api.openai.com",
                        state="imported",
                        pattern="openai-import",
                        confidence=0.75,
                    )
                )

        clients: set[str] = set()
        # Azure client -> the deployment it is bound to, if it names one.
        azure: dict[str, str | None] = {}
        for call in module.calls:
            qualified = module.qualified_name(call.func) or ""
            if qualified in _CONSTRUCTORS:
                bound = assigned_name(module, call)
                if bound:
                    clients.add(bound)
                    if qualified in _AZURE_CLIENTS:
                        azure[bound] = _deployment(call, resolver)
                state = "invoked" if qualified.startswith("langchain_openai.") else "instantiated"
                yield Detection(
                    service_entity(
                        context,
                        call,
                        detector_id=self.detector_id,
                        name="openai",
                        endpoint="https://api.openai.com",
                        state=state,
                        pattern=f"openai-{state}",
                        confidence=0.95,
                    )
                )
                endpoint_arg = argument_node(call, ("base_url", "azure_endpoint"))
                if endpoint_arg is not None:
                    endpoint = safe_endpoint(resolver.resolve(endpoint_arg).value)
                    if endpoint is not None:
                        yield Detection(
                            service_entity(
                                context,
                                call,
                                detector_id=self.detector_id,
                                name=endpoint,
                                endpoint=endpoint,
                                state="instantiated",
                                pattern="openai-custom-endpoint",
                                confidence=0.98,
                            )
                        )
                deployment = (
                    _deployment(call, resolver)
                    if qualified == "langchain_openai.AzureChatOpenAI"
                    else None
                )
                model_arg = argument_node(call, ("model", "model_name"))
                if model_arg is None and deployment is not None:
                    # Nothing says which model it serves; the deployment is all there is.
                    model_arg = argument_node(call, _DEPLOYMENT_ARGS)
                if model_arg is not None:
                    for resolved in resolve_argument(module, call, model_arg, resolver):
                        yield Detection(
                            model_entity(
                                context,
                                call,
                                resolved,
                                detector_id=self.detector_id,
                                provider="openai",
                                pattern="openai-model-argument",
                                deployment_id=deployment,
                            )
                        )

        if _uses_openai_agents_sdk(context):
            yield from self._agents_sdk(context, resolver)

        for call in module.calls:
            qualified = module.qualified_name(call.func) or ""
            root = root_name(call.func)
            client_call = root in clients and qualified.endswith(_API_SUFFIXES)
            direct_call = qualified.startswith("openai.") and qualified.endswith(_API_SUFFIXES)
            factory_call = module.has_import(*_ROOTS) and qualified.endswith(_API_SUFFIXES)
            imported_call = qualified.endswith(_API_SUFFIXES) and (
                imported_client_provider(module, call.func, context.project) == "openai"
            )
            if not (client_call or direct_call or factory_call or imported_call):
                continue
            yield Detection(
                service_entity(
                    context,
                    call,
                    detector_id=self.detector_id,
                    name="openai",
                    endpoint="https://api.openai.com",
                    state="invoked",
                    pattern="openai-api-call",
                    confidence=0.99,
                )
            )
            model_arg = argument_node(call, ("model", "model_name"))
            if model_arg is None:
                continue
            on_azure, client_deployment = _azure_client(module, call, azure, resolver)
            for resolved in resolve_argument(module, call, model_arg, resolver):
                yield Detection(
                    model_entity(
                        context,
                        call,
                        resolved,
                        detector_id=self.detector_id,
                        provider="openai",
                        pattern="openai-model-argument",
                        # Azure reads `model=` as the name of a deployment.
                        deployment_id=(
                            client_deployment or _text(resolved.value.value) if on_azure else None
                        ),
                    )
                )

    def _agents_sdk(self, context: ScanContext, resolver: ValueResolver) -> Iterable[Detection]:
        """OpenAI Agents SDK: ``Agent(model="gpt-4.1", ...)`` names an OpenAI model.

        Constructing the agent is instantiation; the API is called when a runner
        executes it, which is not tracked, so the service is not marked invoked.
        """
        module = require_python(context)
        for call in module.calls:
            if (module.qualified_name(call.func) or "") != "agents.Agent":
                continue
            model_arg = argument_node(call, ("model",))
            if model_arg is None:
                continue
            yield Detection(
                service_entity(
                    context,
                    call,
                    detector_id=self.detector_id,
                    name="openai",
                    endpoint="https://api.openai.com",
                    state="instantiated",
                    pattern="openai-agents-agent",
                    confidence=0.9,
                )
            )
            for resolved in resolve_argument(module, call, model_arg, resolver):
                yield Detection(
                    model_entity(
                        context,
                        call,
                        resolved,
                        detector_id=self.detector_id,
                        provider="openai",
                        pattern="openai-agents-model-argument",
                    )
                )


def _text(value: object) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _deployment(call: ast.Call, resolver: ValueResolver) -> str | None:
    argument = argument_node(call, _DEPLOYMENT_ARGS)
    return _text(resolver.resolve(argument).value) if argument is not None else None


def _azure_client(
    module: PythonModule, call: ast.Call, azure: dict[str, str | None], resolver: ValueResolver
) -> tuple[bool, str | None]:
    """Whether the call goes to an Azure client, and the client's deployment."""
    root = root_name(call.func)
    if root in azure:
        return True, azure[root]
    receiver: ast.AST = call.func
    while isinstance(receiver, ast.Attribute):
        receiver = receiver.value
    if (
        isinstance(receiver, ast.Call)
        and module.qualified_name(receiver.func) in _AZURE_CLIENTS
    ):
        return True, _deployment(receiver, resolver)
    return False, None


def _uses_openai_agents_sdk(context: ScanContext) -> bool:
    """``from agents import Agent`` — unless ``agents`` is the project's own package."""
    module = require_python(context)
    if not module.has_import("agents"):
        return False
    project = context.project
    return project is None or project.python_module(module, "agents", 0) is None
