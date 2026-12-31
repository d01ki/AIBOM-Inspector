"""Which assignments can reach a use, shared by the Python and JS/TS front ends.

Taking the assignment nearest above a use answers a different question: after
``if admin: p = q  else: p = "Help"`` the nearest one is the safe branch, and a
real path disappears without a trace.  This module answers the question the
tracers need -- *every* definition some execution can still see -- with a small
flow analysis over a normalized statement tree.

Front ends lower their syntax tree into :class:`Block`/:class:`Step`; nothing
here knows about a language.  The analysis is path-insensitive (branch tests
are not evaluated) and bounded: when the bound is hit every definition of the
name is returned, which can only add definitions, never hide one.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

#: The definition replaces the previous value.
ASSIGN = "assign"
#: The new value is built from the previous one (``p += q``, ``messages.append(m)``).
AUGMENT = "augment"
#: One element of the previous value is replaced (``config["system"] = q``).
WRITE = "write"
#: Bound to *part of* the value (``for x in items``, ``with f() as x``).
BIND = "bind"
#: Declared without a value (``let s;``).
EMPTY = "empty"

_ACCUMULATING = frozenset({AUGMENT, WRITE})
_FUEL = 20_000


@dataclass(frozen=True, eq=False)
class Definition:
    """One place that gives ``name`` a value.  Compared by identity."""

    name: str
    value: Any
    line: int
    #: identity of the statement that makes the definition
    statement: int
    kind: str = ASSIGN
    #: whether it makes the name local to its function (a mutation does not)
    local: bool = True


@dataclass(frozen=True)
class Reaching:
    """The definitions a use can see.

    ``entry`` is True when the value the name had *before* any of them can
    still be seen: a parameter, an import, or a name nothing here defines.
    """

    definitions: tuple[Definition, ...] = ()
    entry: bool = True

    @property
    def only(self) -> Definition | None:
        """The single plain assignment every execution sees, if there is one."""
        if self.entry or len(self.definitions) != 1:
            return None
        definition = self.definitions[0]
        return definition if definition.kind == ASSIGN else None


@dataclass
class Block:
    steps: list[Step] = field(default_factory=list)
    #: names that exist only inside this block (``let``/``const``)
    local: frozenset[str] = frozenset()
    names: frozenset[str] = frozenset()

    def seal(self) -> Block:
        """Record which names are defined anywhere below, to skip the rest."""
        self.names = frozenset().union(*(step.names for step in self.steps))
        return self


@dataclass
class Step:
    """One statement.

    ``blocks`` by kind: ``branch`` -- the alternatives; ``loop`` -- body, then
    the optional ``else``; ``try`` -- body, else, finally, then the handlers;
    ``switch`` and ``plain`` -- one body.
    """

    kind: str
    key: int
    definitions: list[Definition] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)
    #: branch: some alternative always runs.  loop: the body runs at least once.
    always: bool = False
    #: statements merged into this one (an ``else`` that is a sibling node)
    merged: tuple[int, ...] = ()
    names: frozenset[str] = frozenset()

    def seal(self) -> Step:
        own = frozenset(item.name for item in self.definitions)
        self.names = own.union(*(block.names for block in self.blocks))
        return self


_State = frozenset[Definition]
_DEAD: _State = frozenset()
_ENTRY = Definition("<entry>", None, 0, 0, kind=EMPTY, local=False)


class _Exhausted(Exception):
    """The analysis bound was reached."""


class _Flow:
    """Run one name through one function body, watching one statement."""

    def __init__(self, name: str, target: int | None, path: frozenset[int]) -> None:
        self.name = name
        self.target = target
        self.path = path
        self.seen: set[Definition] = set()
        #: what each accumulating definition was built on
        self.before: dict[Definition, set[Definition]] = {}
        self.exits: set[Definition] = set()
        self.breaks: set[Definition] = set()
        self.continues: set[Definition] = set()
        self.fuel = _FUEL

    def run(self, block: Block, state: _State) -> _State:
        if self.name not in block.local:
            return self._steps(block.steps, state)
        # The block declares its own variable of this name: nothing it does to
        # that variable is visible outside, and nothing outside is visible here.
        outer = (self.breaks, self.continues, self.exits)
        self.breaks, self.continues, self.exits = set(), set(), set()
        after = self._steps(block.steps, frozenset({_ENTRY}))
        for saved, inner in zip(
            outer, (self.breaks, self.continues, self.exits), strict=True
        ):
            if inner:
                saved |= state
        self.breaks, self.continues, self.exits = outer
        return state if after else _DEAD

    def _steps(self, steps: Sequence[Step], state: _State) -> _State:
        for step in steps:
            self.fuel -= 1
            if self.fuel < 0:
                raise _Exhausted
            if not state:
                return _DEAD
            if step.key == self.target:
                self.seen |= state
            if step.kind in {"exit", "break", "continue"}:
                {"exit": self.exits, "break": self.breaks, "continue": self.continues}[
                    step.kind
                ].update(state)
                return _DEAD
            if self.name in step.names or not self.path.isdisjoint((step.key, *step.merged)):
                state = self._step(step, state)
        return state

    def _own(self, step: Step, state: _State) -> _State:
        for definition in step.definitions:
            if definition.name == self.name:
                if definition.kind in _ACCUMULATING:
                    self.before.setdefault(definition, set()).update(state)
                state = frozenset({definition})
        return state

    def _step(self, step: Step, state: _State) -> _State:
        if step.kind == "loop":
            return self._loop(step, state)
        if step.kind == "try":
            return self._try(step, state)
        state = self._own(step, state)
        if step.kind == "branch":
            outs = [self.run(block, state) for block in step.blocks]
            return frozenset().union(*outs, _DEAD if step.always else state)
        if step.kind == "switch":
            # Cases are not separated, so nothing in the body overrides.
            for block in step.blocks:
                outer, self.breaks = self.breaks, set()
                for inner in block.steps:
                    state |= self._steps([inner], state)
                state |= self.breaks
                self.breaks = outer
            return state
        for block in step.blocks:
            state = self.run(block, state) if state else _DEAD
        return state

    def _loop(self, step: Step, state: _State) -> _State:
        outer = (self.breaks, self.continues)
        self.breaks, self.continues = set(), set()
        head, last = state, _DEAD
        # The second pass feeds the end of the body back to its start; one name
        # needs no third, because a pass only forwards what it was given.
        for _ in range(2):
            if step.key == self.target:
                self.seen |= head
            last = self.run(step.blocks[0], self._own(step, head)) | self.continues
            head = head | last
        after = last if step.always else head
        if len(step.blocks) > 1 and after:
            after = self.run(step.blocks[1], after)
        after = after | self.breaks
        self.breaks, self.continues = outer
        return after

    def _try(self, step: Step, state: _State) -> _State:
        body, otherwise, final, *handlers = step.blocks
        after = self.run(body, state)
        # An exception can leave the body after any of its statements.
        raised = state | {
            item for item in _definitions(body) if item.name == self.name
        }
        if after:
            after = self.run(otherwise, after)
        for handler in handlers:
            after = after | self.run(handler, raised)
        if final.steps:
            self.run(final, after | raised)
            after = self.run(final, after) if after else _DEAD
        return after


def _definitions(block: Block) -> Iterator[Definition]:
    for step in block.steps:
        yield from step.definitions
        for inner in step.blocks:
            yield from _definitions(inner)


@dataclass(frozen=True)
class Place:
    """Where a use sits inside one enclosing function or module."""

    #: identity of the function or module node
    container: int
    #: the innermost statement of the container holding the use, then its parents
    statements: tuple[int, ...]


class ReachingIndex:
    """Answers "what can ``name`` hold here?" for one parsed file.

    ``lower`` turns a container into a :class:`Block` (called once each) and
    ``parameters`` names the container's parameters.
    """

    def __init__(
        self,
        lower: Callable[[int], Block],
        parameters: Callable[[int], frozenset[str]],
    ) -> None:
        self._lower = lower
        self._parameters = parameters
        self._blocks: dict[int, Block] = {}
        self._cache: dict[tuple[str, tuple[Place, ...]], Reaching] = {}

    def lookup(self, name: str, places: tuple[Place, ...]) -> Reaching:
        """Resolve ``name`` from the innermost place outward.

        An accumulating definition is returned together with everything it was
        built on, so a caller only has to consider the listed values.
        """
        key = (name, places)
        cached = self._cache.get(key)
        if cached is None:
            cached = self._cache[key] = self._lookup(name, places)
        return cached

    def _lookup(self, name: str, places: tuple[Place, ...]) -> Reaching:
        found: dict[Definition, None] = {}
        for depth, place in enumerate(places):
            block = self._block(place.container)
            parameter = name in self._parameters(place.container)
            if name not in block.names and not parameter:
                continue
            state = self._at(name, block, place, outer=depth > 0)
            local = parameter or any(
                item.name == name and item.local for item in _definitions(block)
            )
            entry = _ENTRY in state
            found.update(dict.fromkeys(item for item in state if item is not _ENTRY))
            if local or not entry:
                return _result(found, entry and parameter)
        return _result(found, True)

    def _block(self, container: int) -> Block:
        block = self._blocks.get(container)
        if block is None:
            block = self._blocks[container] = self._lower(container)
        return block

    def _at(self, name: str, block: Block, place: Place, *, outer: bool) -> _State:
        target = place.statements[0] if place.statements else None
        flow = _Flow(name, target, frozenset(place.statements))
        try:
            after = flow.run(block, frozenset({_ENTRY}))
        except _Exhausted:
            return frozenset({_ENTRY, *(d for d in _definitions(block) if d.name == name)})
        if not outer:
            # Nothing seen means the use is unreachable (code after a return).
            return _expand(flow.seen or {_ENTRY}, flow.before)
        # A nested function runs later: it can see the value where it was
        # created or the one its enclosing function finished with.
        state = _expand(flow.seen | after | flow.exits, flow.before)
        if any(item is not _ENTRY for item in state):
            state -= {_ENTRY} if name not in self._parameters(place.container) else set()
        return state


def _expand(state: set[Definition], before: dict[Definition, set[Definition]]) -> _State:
    """Add what the accumulating definitions in ``state`` were built on."""
    result = set(state)
    queue = list(state)
    while queue:
        fresh = before.get(queue.pop(), set()) - result
        result |= fresh
        queue.extend(fresh)
    return frozenset(result)


def _result(found: dict[Definition, None], entry: bool) -> Reaching:
    valued = [item for item in found if item.kind != EMPTY]
    return Reaching(tuple(sorted(valued, key=lambda item: item.line)), entry)
