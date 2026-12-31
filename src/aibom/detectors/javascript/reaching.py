"""Lower a JS/TS function or module body for the reaching-definitions analysis."""

from __future__ import annotations

from collections.abc import Iterator

from aibom.detectors.javascript.nodes import (
    ArrayExpr,
    AssignExpr,
    AwaitExpr,
    Block,
    CallExpr,
    ExpressionStmt,
    FunctionNode,
    Identifier,
    MemberExpr,
    Node,
    Program,
    ReturnStmt,
    SequenceExpr,
    VarDecl,
    children,
)
from aibom.detectors.reaching import (
    ASSIGN,
    AUGMENT,
    BIND,
    EMPTY,
    WRITE,
    Definition,
    Place,
    Reaching,
    ReachingIndex,
    Step,
)
from aibom.detectors.reaching import Block as Body

_LIST_MUTATORS = frozenset({"push", "unshift"})
# Roots whose properties are not data the function builds up.
_AMBIENT_ROOTS = frozenset({"exports", "global", "globalThis", "module", "process", "window"})


class JavaScriptReaching:
    """Reaching definitions of one parsed module."""

    def __init__(self, program: Program) -> None:
        self._program = program
        self._parents: dict[int, Node] = {}
        self._functions: dict[int, FunctionNode] = {}
        stack: list[Node] = [program]
        while stack:
            node = stack.pop()
            if isinstance(node, FunctionNode):
                self._functions[id(node)] = node
            for child in children(node):
                self._parents[id(child)] = node
                stack.append(child)
        self._found: dict[tuple[str, int], Reaching] = {}
        self._index = ReachingIndex(self._lower, self._parameters)

    def lookup(self, name: str, node: Node) -> Reaching:
        """The definitions of ``name`` visible at ``node``."""
        key = (name, id(node))
        found = self._found.get(key)
        if found is None:
            found = self._found[key] = self._locate(name, node)
        return found

    def _locate(self, name: str, node: Node) -> Reaching:
        places: list[Place] = []
        statements: list[int] = []
        child, parent = node, self._parents.get(id(node))
        while parent is not None:
            if isinstance(parent, (Block, FunctionNode, Program)):
                statements.append(id(child))
            if isinstance(parent, (FunctionNode, Program)):
                places.append(Place(id(parent), tuple(statements)))
                statements = []
            child, parent = parent, self._parents.get(id(parent))
        return self._index.lookup(name, tuple(places))

    def _parameters(self, container: int) -> frozenset[str]:
        function = self._functions.get(container)
        return frozenset(item.name for item in function.params) if function else frozenset()

    def _lower(self, container: int) -> Body:
        function = self._functions.get(container)
        if function is None:
            return _body(self._program.body)
        if function.expression_body is not None:
            return _body([*function.body, function.expression_body])
        return _body(function.body)


def _body(nodes: list[Node], *, scoped: bool = False) -> Body:
    steps: list[Step] = []
    flat = list(_flatten(nodes))
    index = 0
    while index < len(flat):
        node = flat[index]
        index += 1
        if not isinstance(node, Block):
            steps.append(_statement(node))
            continue
        # `else`, `catch` and `finally` are siblings of the block they belong to.
        followers: list[Block] = []
        wanted = {"if": {"elif", "else"}, "try": {"catch", "finally"}}.get(node.kind, set())
        while index < len(flat):
            following = flat[index]
            if not isinstance(following, Block) or following.kind not in wanted:
                break
            followers.append(following)
            index += 1
        steps.extend(_compound(node, followers))
    local = frozenset(
        item.name
        for item in flat
        if scoped and isinstance(item, VarDecl) and item.kind != "var"
    )
    return Body(steps, local).seal()


def _flatten(nodes: list[Node]) -> Iterator[Node]:
    """Undo the wrapper around ``let a = 1, b = 2;``, which opens no scope."""
    for node in nodes:
        if isinstance(node, Block) and not node.kind:
            yield from _flatten(node.body)
        else:
            yield node


def _compound(node: Block, followers: list[Block]) -> list[Step]:
    key = id(node)
    merged = tuple(id(item) for item in followers)
    header, body = node.body[: node.header], node.body[node.header :]
    if node.kind == "if":
        blocks = [_body(body, scoped=True)]
        blocks.extend(
            Body(
                [Step("plain", id(item), blocks=[_body(item.body, scoped=True)]).seal()]
            ).seal()
            for item in followers
        )
        always = bool(followers) and followers[-1].kind == "else"
        return [
            Step(
                "plain",
                key,
                blocks=[
                    Body(
                        [
                            *_body(header).steps,
                            Step(
                                "branch", key, blocks=blocks, always=always, merged=merged
                            ).seal(),
                        ]
                    ).seal()
                ],
                merged=merged,
            ).seal()
        ]
    if node.kind == "try":
        final = [item for item in followers if item.kind == "finally"]
        handlers = [item for item in followers if item.kind == "catch"]
        return [
            Step(
                "try",
                key,
                blocks=[
                    _body(body, scoped=True),
                    Body(),
                    _wrapped(final),
                    *(_wrapped([item]) for item in handlers),
                ],
                merged=merged,
            ).seal()
        ]
    if node.kind in {"for", "while", "do"}:
        # `for (let i = 0; ...)` runs its declaration once; the element of a
        # `for...of`, the test and the update belong to every iteration.
        once = [item for item in header if isinstance(item, VarDecl) and item.kind != "of"]
        each = [item for item in header if item not in once]
        loop = Step(
            "loop",
            key,
            blocks=[_body([*each, *body], scoped=True)],
            always=node.kind == "do",
        ).seal()
        prepared = _body(list(once), scoped=True)
        return [
            Step(
                "plain", key, blocks=[Body([*prepared.steps, loop], prepared.local).seal()]
            ).seal()
        ]
    if node.kind == "switch":
        return [
            Step(
                "plain",
                key,
                blocks=[
                    Body(
                        [
                            *_body(header).steps,
                            Step("switch", key, blocks=[_body(body, scoped=True)]).seal(),
                        ]
                    ).seal()
                ],
            ).seal()
        ]
    return [Step("plain", key, blocks=[_body(node.body, scoped=True)]).seal()]


def _wrapped(blocks: list[Block]) -> Body:
    """Keep each block's own identity so a use inside it can be located."""
    return Body(
        [
            Step("plain", id(item), blocks=[_body(item.body, scoped=True)]).seal()
            for item in blocks
        ]
    ).seal()


def _statement(node: Node) -> Step:
    kind = "plain"
    if isinstance(node, ReturnStmt) or (isinstance(node, ExpressionStmt) and node.jump == "throw"):
        kind = "exit"
    elif isinstance(node, ExpressionStmt) and node.jump in {"break", "continue"}:
        kind = node.jump
    step = Step(kind, id(node))
    maybe: list[Definition] = []
    for definition, certain in _definitions(node, id(node), True):
        (step.definitions if certain else maybe).append(definition)
    if maybe and kind == "plain":
        # `ready && (s = q)`: an assignment that may not run overrides nothing.
        step.blocks = [
            Body(
                [
                    Step(
                        "branch",
                        id(node),
                        blocks=[
                            Body([Step("plain", id(item), [item]).seal()]).seal()
                            for item in maybe
                        ],
                    ).seal()
                ]
            ).seal()
        ]
    return step.seal()


def _definitions(node: Node, statement: int, certain: bool) -> Iterator[tuple[Definition, bool]]:
    if isinstance(node, FunctionNode):
        return
    if isinstance(node, VarDecl):
        if node.init is None:
            yield Definition(node.name, None, node.line, statement, EMPTY), certain
            return
        yield from _definitions(node.init, statement, certain)
        kind = BIND if node.properties or node.kind == "of" else ASSIGN
        value = node.member or node.init
        yield Definition(node.name, value, node.init.line, statement, kind), certain
        return
    if isinstance(node, AssignExpr):
        yield from _definitions(node.value, statement, certain)
        target = node.target
        kind = ASSIGN if node.op == "=" else AUGMENT
        if isinstance(target, MemberExpr):
            kind = WRITE
            while isinstance(target, MemberExpr):
                target = target.obj
        if isinstance(target, Identifier) and not (
            kind == WRITE and target.name in _AMBIENT_ROOTS
        ):
            yield (
                Definition(target.name, node.value, node.value.line, statement, kind, local=False),
                certain,
            )
        return
    if (
        isinstance(node, CallExpr)
        and isinstance(node.callee, MemberExpr)
        and isinstance(node.callee.obj, Identifier)
        and isinstance(node.callee.prop, Identifier)
        and node.callee.prop.name in _LIST_MUTATORS
    ):
        items = ArrayExpr(
            line=node.line, column=node.column, end_line=node.end_line, elements=list(node.args)
        )
        yield (
            Definition(node.callee.obj.name, items, node.line, statement, AUGMENT, local=False),
            certain,
        )
    # Only a statement, a comma list and `await` always evaluate their parts.
    passes = isinstance(node, (ExpressionStmt, ReturnStmt, SequenceExpr, AwaitExpr))
    for child in children(node):
        yield from _definitions(child, statement, certain and passes)
