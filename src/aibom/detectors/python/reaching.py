"""Lower a Python function or module body for the reaching-definitions analysis."""

from __future__ import annotations

import ast
from collections.abc import Iterator

from aibom.detectors.reaching import (
    ASSIGN,
    AUGMENT,
    BIND,
    WRITE,
    Block,
    Definition,
    Place,
    Reaching,
    ReachingIndex,
    Step,
)

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_CONTAINERS = (*_FUNCTIONS, ast.ClassDef, ast.Module)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
# Calls that grow the list they are made on; value: whether the argument is a
# list of new items (`extend`) rather than one item.
_LIST_MUTATORS = {"append": False, "insert": False, "extend": True}


class PythonReaching:
    """Reaching definitions of one parsed module."""

    def __init__(self, tree: ast.Module, parents: dict[int, ast.AST]) -> None:
        self._parents = parents
        self._nodes: dict[int, ast.AST] = {id(tree): tree}
        self._found: dict[tuple[str, int], Reaching] = {}
        self._index = ReachingIndex(self._lower, self._parameters)

    def lookup(self, name: str, node: ast.AST) -> Reaching:
        """The definitions of ``name`` visible at ``node``."""
        key = (name, id(node))
        found = self._found.get(key)
        if found is None:
            found = self._found[key] = self._locate(name, node)
        return found

    def _locate(self, name: str, node: ast.AST) -> Reaching:
        places: list[Place] = []
        statements: list[int] = []
        child, parent = node, self._parents.get(id(node))
        if isinstance(node, ast.stmt):
            statements.append(id(node))
        while parent is not None:
            if not places:
                shadow = _expression_binding(name, child, parent)
                if shadow is not None:
                    return shadow
            if isinstance(parent, _CONTAINERS) and isinstance(child, ast.stmt):
                # A class body is not an enclosing scope of its methods.
                if not (places and isinstance(parent, ast.ClassDef)):
                    self._nodes[id(parent)] = parent
                    places.append(Place(id(parent), tuple(statements)))
                statements = []
            if isinstance(parent, ast.stmt):
                self._nodes[id(parent)] = parent
                statements.append(id(parent))
            child, parent = parent, self._parents.get(id(parent))
        return self._index.lookup(name, tuple(places))

    def _parameters(self, container: int) -> frozenset[str]:
        node = self._nodes[container]
        return _argument_names(node.args) if isinstance(node, _FUNCTIONS) else frozenset()

    def _lower(self, container: int) -> Block:
        return _block(getattr(self._nodes[container], "body", []))


def _argument_names(args: ast.arguments) -> frozenset[str]:
    named = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
    return frozenset(item.arg for item in named if item is not None)


def _expression_binding(name: str, child: ast.AST, parent: ast.AST) -> Reaching | None:
    """A lambda argument or comprehension variable that shadows ``name``."""
    if isinstance(parent, ast.Lambda) and name in _argument_names(parent.args):
        return Reaching(entry=False)
    if not isinstance(parent, _COMPREHENSIONS):
        return None
    if parent.generators and child is parent.generators[0]:
        # The first iterable is evaluated outside the comprehension.  Only that
        # generator's conditions would be misread here, and they carry no data.
        return None
    for generator in parent.generators:
        if name in _names(generator.target):
            return Reaching((_define(name, generator.iter, generator.target, BIND),), entry=False)
    return None


def _define(name: str, value: ast.AST, statement: ast.AST, kind: str) -> Definition:
    return Definition(
        name,
        value,
        getattr(value, "lineno", 1),
        id(statement),
        kind,
        local=kind != WRITE,
    )


def _names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Starred):
        return _names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for item in target.elts for name in _names(item)]
    return []


def _targets(target: ast.AST, value: ast.AST, statement: ast.stmt) -> Iterator[Definition]:
    if isinstance(target, ast.Name):
        yield _define(target.id, value, statement, ASSIGN)
    elif isinstance(target, (ast.Tuple, ast.List)):
        pairs = (
            zip(target.elts, value.elts, strict=True)
            if isinstance(value, (ast.Tuple, ast.List))
            and len(value.elts) == len(target.elts)
            and not any(isinstance(item, ast.Starred) for item in [*target.elts, *value.elts])
            else None
        )
        if pairs is not None:
            for item, part in pairs:
                yield from _targets(item, part, statement)
        else:
            for name in _names(target):
                yield _define(name, value, statement, BIND)
    elif isinstance(target, ast.Subscript):
        root: ast.AST = target
        while isinstance(root, ast.Subscript):
            root = root.value
        if isinstance(root, ast.Name):
            yield _define(root.id, value, statement, WRITE)


def _expressions(node: ast.AST) -> Iterator[ast.AST]:
    """The expressions evaluated by one statement itself, not by its body."""
    stack = [
        child
        for child in ast.iter_child_nodes(node)
        if not isinstance(child, (ast.stmt, ast.excepthandler, ast.match_case))
    ]
    while stack:
        item = stack.pop()
        if isinstance(item, ast.Lambda):
            continue
        yield item
        stack.extend(ast.iter_child_nodes(item))


def _simple(node: ast.stmt) -> list[Definition]:
    """Definitions made by the statement's own expressions and targets."""
    found: list[Definition] = []
    for item in _expressions(node):
        if isinstance(item, ast.NamedExpr):
            found.append(_define(item.target.id, item.value, node, ASSIGN))
    if isinstance(node, ast.Assign):
        for target in node.targets:
            found.extend(_targets(target, node.value, node))
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        found.extend(_targets(node.target, node.value, node))
    elif isinstance(node, ast.AugAssign):
        if isinstance(node.target, ast.Name):
            found.append(_define(node.target.id, node.value, node, AUGMENT))
        else:
            found.extend(_targets(node.target, node.value, node))
    elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
        mutation = _list_mutation(node.value, node)
        if mutation is not None:
            found.append(mutation)
    return found


def _list_mutation(call: ast.Call, statement: ast.stmt) -> Definition | None:
    func = call.func
    if (
        not isinstance(func, ast.Attribute)
        or func.attr not in _LIST_MUTATORS
        or not isinstance(func.value, ast.Name)
        or not call.args
    ):
        return None
    value: ast.AST = call.args[-1]
    if not _LIST_MUTATORS[func.attr]:
        value = ast.copy_location(ast.List(elts=[call.args[-1]], ctx=ast.Load()), call.args[-1])
    return Definition(
        func.value.id, value, call.lineno, id(statement), AUGMENT, local=False
    )


def _block(body: list[ast.stmt]) -> Block:
    return Block([_step(node) for node in body]).seal()


def _step(node: ast.stmt) -> Step:
    step = Step("plain", id(node))
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
        return step.seal()
    step.definitions = _simple(node)
    if isinstance(node, (ast.Return, ast.Raise)):
        step.kind = "exit"
    elif isinstance(node, ast.Break):
        step.kind = "break"
    elif isinstance(node, ast.Continue):
        step.kind = "continue"
    elif isinstance(node, ast.If):
        step.kind = "branch"
        step.blocks = [_block(node.body)]
        otherwise = node.orelse
        # `elif` chains are nested in the tree; flatten them, or a long one
        # would exhaust the interpreter stack.  A walrus in a later test is
        # treated as made by the first.
        while len(otherwise) == 1 and isinstance(otherwise[0], ast.If):
            inner = otherwise[0]
            step.definitions.extend(_simple(inner))
            step.blocks.append(_nested(inner))
            otherwise = inner.orelse
        step.always = bool(otherwise)
        if otherwise:
            step.blocks.append(_block(otherwise))
    elif isinstance(node, (ast.For, ast.AsyncFor)):
        step.kind = "loop"
        step.definitions.extend(
            _define(name, node.iter, node, BIND) for name in _names(node.target)
        )
        step.blocks = [_block(node.body), _block(node.orelse)]
    elif isinstance(node, ast.While):
        step.kind = "loop"
        step.blocks = [_block(node.body), _block(node.orelse)]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        for item in node.items:
            if item.optional_vars is not None:
                step.definitions.extend(
                    _define(name, item.context_expr, node, BIND)
                    for name in _names(item.optional_vars)
                )
        step.blocks = [_block(node.body)]
    elif isinstance(node, (ast.Try, *_TRY_STAR)):
        step.kind = "try"
        handlers: list[ast.ExceptHandler] = getattr(node, "handlers", [])
        step.blocks = [
            *(_block(getattr(node, part, [])) for part in ("body", "orelse", "finalbody")),
            *(_block(handler.body) for handler in handlers),
        ]
    elif isinstance(node, ast.Match):
        step.kind = "branch"
        step.blocks = [_block(case.body) for case in node.cases]
    return step.seal()


def _nested(node: ast.If) -> Block:
    """An ``elif`` branch, keeping the statement so a use in its test is found."""
    return Block([Step("plain", id(node), blocks=[_block(node.body)]).seal()]).seal()


#: ``try``/``except*`` exists from Python 3.11.
_TRY_STAR: tuple[type, ...] = tuple(filter(None, [getattr(ast, "TryStar", None)]))
