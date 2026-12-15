"""Search for a gadget sequence that reaches a goal, then solve its words.

The search is breadth first on the number of gadgets. A node holds a symbolic
register file: every value is either a constant or a chain word. When a node
reaches the goal, z3 picks concrete words that satisfy the goal and avoid the
bad bytes. The chain is then handed to the verifier, which runs it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from z3 import And, BitVec, BitVecVal, Or, Solver, sat

from .model import MASK64, apply_full

MAX_STATES = 400_000
# A real DLL has thousands of gadgets. Only the shortest ones that write a goal
# register are expanded, plus their dependencies, up to this many candidates.
MAX_POOL = 200
# The search is a beam search: at each depth only the states that satisfy the
# most goals are kept. Without this a 2 MB DLL with thousands of distinct
# gadgets never finishes.
MAX_LEVEL_STATES = 3000


@dataclass
class Goal:
    """What the chain must achieve.

    regs maps a register name to an int, or ("data", index) for a pointer to a
    blob in `data`. writes maps a target address to the 64-bit value that must
    be stored there. end is "syscall" or "jmp"; for "jmp" the chain ends with a
    register branch through `end_reg`.
    """

    regs: dict[str, object]
    data: list[bytes] = field(default_factory=list)
    end: str = "syscall"
    end_reg: str | None = None
    writes: dict[int, int] = field(default_factory=dict)

    @property
    def names(self) -> set[str]:
        return set(self.regs)


@dataclass
class Chain:
    base: int
    words: list[int]
    gadgets: list
    data: bytes
    data_base: int
    goal: Goal

    @property
    def size(self) -> int:
        return len(self.words) * 8

    @property
    def payload_bytes(self) -> int:
        return len(self.words) * 8 + len(self.data)

    def python(self) -> str:
        body = 'payload = b"".join(p64(w) for w in [\n'
        body += "".join(f"    0x{word:016x},\n" for word in self.words)
        body += "])"
        if self.data:
            body += f"\n# data at 0x{self.data_base:016x}: {self.data!r}"
        return body


@dataclass
class _State:
    regs: dict
    words: tuple
    used: tuple
    stores: tuple = ()


def _key(value) -> str:
    return repr(value)


def _sig(state: _State) -> tuple:
    return (
        tuple(sorted((name, _key(value)) for name, value in state.regs.items())),
        state.words,
        state.stores,
    )


def _goal_int(value: object) -> int:
    """The integer a goal asks for; 0 for a value that is not a number."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return 0
    return 0


def _useless_constant(gadget, goal: Goal) -> bool:
    """True when a gadget only writes a goal register with the wrong constant.

    `mov eax, 0x10 ; ret` cannot help a goal that asks for rax = 0x3b.
    """
    constants = {}
    for step in gadget.effect.steps:
        if step[0] == "set" and isinstance(step[2], tuple) and step[2][0] == "const":
            constants[step[1]] = step[2][1]
    writes = gadget.effect.writes
    for name, target in goal.regs.items():
        if isinstance(target, tuple) or name not in constants:
            continue
        if writes == {name} and constants[name] != (_goal_int(target) & MASK64):
            return True
    return False


def _loses_progress(parent: dict, child: dict, goals: set[str], original: dict) -> bool:
    """True when a gadget destroys a goal value the chain already had."""
    for name in goals:
        if name not in original:
            continue
        before = parent.get(name)
        if before is None:
            continue
        if child.get(name) != before:
            return True
    return False


def _relevant(gadgets: list, goals: set[str], want_stores: bool = False) -> list:
    """Keep gadgets that can write a goal register or store, and their inputs."""
    wanted = set(goals)
    keep: list = []
    changed = True
    while changed:
        changed = False
        for gadget in gadgets:
            if gadget.effect.terminator != "ret" or gadget in keep:
                continue
            if (gadget.effect.writes & wanted) or (want_stores and gadget.effect.stores):
                keep.append(gadget)
                wanted |= gadget.effect.reads
                changed = True
    return keep


def _target_value(goal: Goal, pointer: int) -> int:
    return pointer


def _z3(expr, slots):
    kind = expr[0]
    if kind == "const":
        return BitVecVal(expr[1] & MASK64, 64)
    if kind == "slot":
        return slots[expr[1]]
    if kind in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar"):
        left, right = _z3(expr[1], slots), _z3(expr[2], slots)
        return {
            "add": left + right,
            "sub": left - right,
            "and": left & right,
            "or": left | right,
            "xor": left ^ right,
            "shl": left << right,
            "shr": left >> right,
            "sar": left >> right,
        }[kind]
    if kind == "neg":
        return -_z3(expr[1], slots)
    if kind == "not":
        return ~_z3(expr[1], slots)
    raise ValueError(f"cannot encode {kind!r} as a word")


def _bad_byte_constraints(variable, badbytes: frozenset[int]) -> list:
    """One constraint per byte: that byte is not one of the bad ones.

    Byte masks are used instead of Extract(). z3-solver 5.5.0 reports unsat for
    Extract() over a sum term on assignments that do satisfy the constraints.
    The mask form has the same meaning and is handled correctly.
    """
    constraints = []
    for byte in range(8):
        mask = 0xFF << (8 * byte)
        allowed = [value for value in range(256) if value not in badbytes]
        if not allowed:
            constraints.append(False)
            continue
        constraints.append((variable & mask) != 0)
    return constraints


def _eval(expr, values: dict[int, int]) -> int:
    """Evaluate a solved expression, to check the model before using it."""
    kind = expr[0]
    if kind == "const":
        return expr[1]
    if kind == "slot":
        return values[expr[1]]
    if kind in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar"):
        return _fold_op(kind, _eval(expr[1], values), _eval(expr[2], values))
    if kind == "neg":
        return (-_eval(expr[1], values)) & MASK64
    if kind == "not":
        return (~_eval(expr[1], values)) & MASK64
    raise ValueError(f"cannot evaluate {kind!r}")


def _fold_op(kind: str, left: int, right: int) -> int:
    if kind == "add":
        return (left + right) & MASK64
    if kind == "sub":
        return (left - right) & MASK64
    if kind == "and":
        return left & right
    if kind == "or":
        return left | right
    if kind == "xor":
        return left ^ right
    if kind == "shl":
        return (left << (right & 63)) & MASK64
    if kind in ("shr", "sar"):
        return left >> (right & 63)
    raise ValueError(f"unknown operation {kind!r}")


def _solve_words(
    state: _State, goal: Goal, data_base: int, badbytes: frozenset[int]
) -> tuple[list[int] | None, str]:
    slots = {}
    for word in state.words:
        if isinstance(word, tuple):
            slots[word[1]] = BitVec(f"w{word[1]}", 64)
    solver = Solver()
    for variable in slots.values():
        if badbytes:
            for constraint in _bad_byte_constraints(variable, badbytes):
                solver.add(constraint)
    for name, expected in goal.regs.items():
        if name not in state.regs:
            return None, f"{name} is not set"
        target = data_base if isinstance(expected, tuple) else _goal_int(expected)
        try:
            solver.add(_z3(state.regs[name], slots) == BitVecVal(target & MASK64, 64))
        except ValueError:
            return None, f"{name} depends on a memory load"
    for address, expected in goal.writes.items():
        candidates = [store for store in state.stores if store[1] == 8]
        if not candidates:
            return None, f"no 8-byte store writes memory at 0x{address:x}"
        clauses = []
        for store_address, _size, store_value in candidates:
            try:
                clauses.append(
                    And(
                        _z3(store_address, slots) == BitVecVal(address & MASK64, 64),
                        _z3(store_value, slots) == BitVecVal(expected & MASK64, 64),
                    )
                )
            except ValueError:
                continue
        if not clauses:
            return None, f"the store for 0x{address:x} depends on a memory load"
        solver.add(Or(*clauses))
    if solver.check() != sat:
        suffix = " and the bad bytes" if badbytes else ""
        return None, f"no value assignment satisfies the goal{suffix}"
    model = solver.model()
    values = {}
    for index, variable in slots.items():
        if model[variable] is None:
            values[index] = 0
        else:
            values[index] = model[variable].as_long()
    if badbytes:
        for value in values.values():
            if badbytes.intersection(value.to_bytes(8, "little")):
                return None, "a solved word contains a bad byte"
    for name, expected in goal.regs.items():
        target = data_base if isinstance(expected, tuple) else _goal_int(expected)
        if _eval(state.regs[name], values) != (target & MASK64):
            return None, f"the model for {name} does not reach the goal"
    for address, expected in goal.writes.items():
        matched = False
        for store_address, size, store_value in state.stores:
            if size != 8:
                continue
            try:
                actual_address = _eval(store_address, values) & MASK64
                actual_value = _eval(store_value, values) & MASK64
            except ValueError:
                continue
            if actual_address == (address & MASK64) and actual_value == (expected & MASK64):
                matched = True
                break
        if not matched:
            return None, f"the model does not write memory at 0x{address:x}"
    out = []
    for word in state.words:
        out.append(values[word[1]] if isinstance(word, tuple) else word)
    return out, "ok"


def _emit(gadget, slot_base: int) -> tuple:
    """The words a gadget adds: its address, its pop slots, its filler words."""
    effect = gadget.effect
    pops = tuple(("slot", slot_base + index) for index in range(effect.pops))
    gap = tuple(("slot", slot_base + effect.pops + index) for index in range(effect.gap))
    return (gadget.addr, *pops, *gap)


def _pick_reason(reasons: list[str]) -> str:
    """Prefer a precise failure reason over a generic one."""
    for marker in ("bad bytes", "verification", "solver"):
        for reason in reasons:
            if marker in reason:
                return reason
    return reasons[-1] if reasons else "no chain within the limit"


def _data_layout(goal: Goal, base: int, chain_words: int) -> tuple[bytes, int, dict]:
    blob = b"".join(goal.data)
    data_base = base + ((chain_words * 8 + 15) // 16) * 16
    offsets: dict[int, int] = {}
    cursor = 0
    for index, part in enumerate(goal.data):
        offsets[index] = cursor
        cursor += len(part)
    return blob, data_base, offsets


def synthesise(
    gadgets: list,
    goal: Goal,
    *,
    max_gadgets: int = 4,
    base: int = 0x400000,
    badbytes: frozenset[int] = frozenset(),
    allow_stores: bool = False,
    filter_addresses: bool = False,
    verifier=None,
) -> tuple[Chain | None, str]:
    """Return (chain, message). The message explains a failure."""
    if max_gadgets < 1:
        return None, "max_gadgets must be at least 1"
    if goal.end not in ("syscall", "jmp", "call", "pivot", "ret"):
        return None, f"unknown chain ending {goal.end!r}"

    usable = [
        g for g in gadgets if g.effect.ok and (allow_stores or goal.writes or not g.effect.stores)
    ]
    finals = [g for g in usable if g.effect.terminator == goal.end]
    if goal.end in ("jmp", "call"):
        finals = [g for g in finals if g.effect.jump == goal.end_reg]
    elif goal.end == "syscall":
        finals = [g for g in finals if g.effect.terminator == "syscall"]
    elif goal.end == "pivot":
        finals = [g for g in finals if g.effect.terminator == "pivot"]
    elif goal.end == "ret":
        finals = [g for g in finals if g.effect.terminator == "ret"]
    if not finals:
        return None, f"no gadget ends in {goal.end}" + (
            f" through {goal.end_reg}" if goal.end_reg else ""
        )

    if badbytes and filter_addresses:
        finals = [g for g in finals if not badbytes.intersection(g.addr.to_bytes(8, "little"))]
        usable = [g for g in usable if not badbytes.intersection(g.addr.to_bytes(8, "little"))]
        if not finals:
            return None, "every gadget address contains a bad byte"

    pool = [
        g
        for g in _relevant(usable, goal.names, bool(goal.writes))
        if not _useless_constant(g, goal)
    ]
    pool.sort(
        key=lambda g: (
            0 if (g.effect.writes & goal.names) or (goal.writes and g.effect.stores) else 1,
            g.size,
            g.addr,
        )
    )
    pool = pool[:MAX_POOL]

    start = _State({}, (), ())
    frontier = [start]
    seen = set()
    attempts = 0
    reasons: list[str] = []
    # All chains that reach the goal at the first depth that has one. We keep
    # them so the cheapest one (fewest words, then fewest gadgets) wins,
    # instead of the first one found by traversal order.
    solutions: list[tuple[Chain, str, int]] = []
    found_depth: int | None = None

    def _try_final(state: _State, ending, depth: int) -> None:
        nonlocal attempts, found_depth
        if ending in state.used:
            return
        if len(state.used) + 1 > max_gadgets:
            return
        if ending.effect.terminator in ("jmp", "call") and goal.end_reg not in state.regs:
            return
        slot = len(state.words) + 1
        applied = apply_full(ending.effect, state.regs, slot, state.stores)
        if applied is None:
            return
        final_regs, final_stores = applied
        if _loses_progress(state.regs, final_regs, goal.names, start.regs):
            return
        final_words = state.words + _emit(ending, slot)
        final_state = _State(final_regs, final_words, (*state.used, ending), final_stores)
        if not goal.names.issubset(final_state.regs):
            missing = sorted(goal.names - set(final_state.regs))
            reasons.append(f"cannot set {', '.join(missing)} from the gadgets found")
            return
        attempts += 1
        blob, data_base, offsets = _data_layout(goal, base, len(final_words))
        solved_goal = Goal(
            {
                name: (data_base + offsets[value[1]] if isinstance(value, tuple) else value)
                for name, value in goal.regs.items()
            },
            goal.data,
            goal.end,
            goal.end_reg,
            goal.writes,
        )
        words_out, why = _solve_words(final_state, solved_goal, data_base, badbytes)
        if words_out is None:
            reasons.append(f"solver: {why}")
            return
        chain = Chain(base, words_out, list(final_state.used), blob, data_base, goal)
        if verifier is not None:
            ok, why = verifier(chain, solved_goal)
            if not ok:
                reasons.append(f"chain failed verification: {why}")
                return
        message = (
            f"verified {len(chain.gadgets)} gadgets"
            if verifier
            else f"{len(chain.gadgets)} gadgets"
        )
        if found_depth is None:
            found_depth = depth
        if found_depth == depth:
            solutions.append((chain, message, attempts))

    # A chain may be a single final gadget.
    for ending in finals:
        _try_final(start, ending, 0)
    if solutions:
        solutions.sort(key=lambda item: (len(item[0].words), len(item[0].gadgets)))
        chain, message, _ = solutions[0]
        return chain, message

    for _depth in range(max_gadgets):
        following: list[_State] = []
        for state in frontier:
            for gadget in pool:
                if len(state.used) + 1 > max_gadgets:
                    continue
                slot_base = len(state.words) + 1
                applied = apply_full(gadget.effect, state.regs, slot_base, state.stores)
                if applied is None:
                    continue
                regs, stores = applied
                # A gadget that destroys a value the chain already set only
                # wastes a slot. Do not expand it.
                if _loses_progress(state.regs, regs, goal.names, start.regs):
                    continue
                words = state.words + _emit(gadget, slot_base)
                candidate = _State(regs, words, (*state.used, gadget), stores)
                key = _sig(candidate)
                if key in seen:
                    continue
                seen.add(key)
                following.append(candidate)
                if len(seen) > MAX_STATES:
                    return None, "state limit reached; lower --max-gadgets or --depth"
                for ending in finals:
                    _try_final(candidate, ending, _depth)
                    if found_depth is not None and found_depth < _depth:
                        break
        if len(following) > MAX_LEVEL_STATES:
            following.sort(key=lambda item: (-len(goal.names & set(item.regs)), len(item.words)))
            del following[MAX_LEVEL_STATES:]
        # Once a depth has produced at least one solution, do not go deeper:
        # BFS already guarantees that no shorter (in gadgets) chain exists.
        # Pick the cheapest solution found at this depth and return it.
        if found_depth is not None and _depth == found_depth:
            best = min(
                solutions,
                key=lambda item: (
                    len(item[0].gadgets),
                    len(item[0].words),
                    sum(g.size for g in item[0].gadgets),
                    len(item[0].words) * 8 + len(item[0].data),
                ),
            )
            return best[0], best[1]
        frontier = following
        if not frontier:
            break
    if attempts:
        return None, _pick_reason(reasons)
    return None, _pick_reason(reasons)
