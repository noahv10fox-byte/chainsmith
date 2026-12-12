"""A catalogue of chain recipes.

A recipe is a known chain shape: the registers it must set, the value each of
them needs, how the chain ends, and the steps that get there. Each step says
which requirement it satisfies and why that step fits the requirement, so
`chainsmith explain <id>` can show more than a list of gadget names.

A recipe also says whether a real chain fires it: `match` compares a chain JSON
(what `synth --json` writes) with the registers, the values and the ending.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# A register requirement of "any" accepts every value, for example a pointer
# to a string the chain itself places in the payload.
ANY = "any"


@dataclass(frozen=True)
class Step:
    """One step of a recipe."""

    gadget: str
    need: str  # the requirement this step satisfies
    why: str  # why this step fits that requirement


@dataclass(frozen=True)
class Recipe:
    """A known chain shape and the requirements it satisfies."""

    id: str
    summary: str
    requires: dict[str, str]
    end: str = "syscall"
    steps: tuple[Step, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Match:
    """The result of comparing a chain with a recipe."""

    fires: bool
    missing: tuple[str, ...] = ()


_POP_STEPS = {
    "rax": "a pop sets rax in one gadget and does not disturb the other arguments",
    "rdi": "pop rdi takes the address from the next chain word, so a str: goal can place the bytes",
    "rsi": "pop rsi takes the value from the next chain word, and the empty value is zero",
    "rdx": "pop rdx takes the value from the next chain word, and the empty value is zero",
}


def _pop(register: str, need: str) -> Step:
    return Step(
        gadget=f"pop {register} ; ret",
        need=need,
        why=_POP_STEPS[register],
    )


CATALOG: dict[str, Recipe] = {
    "execve": Recipe(
        id="execve",
        summary="execve('/bin/sh', NULL, NULL)",
        requires={"rax": "0x3b", "rdi": ANY, "rsi": "0", "rdx": "0"},
        steps=(
            _pop("rax", "rax must hold the execve syscall number, 0x3b"),
            _pop("rdi", "rdi must point to the '/bin/sh' string"),
            _pop("rsi", "rsi must be NULL because this call passes no argv"),
            _pop("rdx", "rdx must be NULL because this call passes no envp"),
            Step(
                gadget="syscall",
                need="the chain must end on the syscall with rax = 0x3b",
                why="the syscall enters the kernel and reads the arguments from the registers",
            ),
        ),
    ),
    "write": Recipe(
        id="write",
        summary="write(1, buf, len) to standard output",
        requires={"rax": "0x1", "rdi": "1", "rsi": ANY, "rdx": ANY},
        steps=(
            _pop("rax", "rax must hold the write syscall number, 0x1"),
            _pop("rdi", "rdi must be 1, the file descriptor of standard output"),
            _pop("rsi", "rsi must point to the bytes to write"),
            _pop("rdx", "rdx must hold the length of those bytes"),
            Step(
                gadget="syscall",
                need="the chain must end on the syscall with rax = 0x1",
                why="the syscall enters the kernel and reads the arguments from the registers",
            ),
        ),
    ),
    "mprotect": Recipe(
        id="mprotect",
        summary="mprotect(page, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC)",
        requires={"rax": "0xa", "rdi": ANY, "rsi": "0x1000", "rdx": "0x7"},
        steps=(
            _pop("rax", "rax must hold the mprotect syscall number, 0xa"),
            _pop("rdi", "rdi must point to a page boundary"),
            _pop("rsi", "rsi must hold the length to change, at least one page (0x1000)"),
            _pop("rdx", "rdx must be 0x7, the bits for read, write and execute"),
            Step(
                gadget="syscall",
                need="the chain must end on the syscall with rax = 0xa",
                why="the kernel changes the page permissions and returns to the chain",
            ),
        ),
    ),
    "exit": Recipe(
        id="exit",
        summary="exit(0): stop the process without a return",
        requires={"rax": "0x3c", "rdi": "0"},
        steps=(
            _pop("rax", "rax must hold the exit syscall number, 0x3c"),
            _pop("rdi", "rdi must hold the exit status, 0 for a clean stop"),
            Step(
                gadget="syscall",
                need="the chain must end on the syscall with rax = 0x3c",
                why="the process stops here, so the chain needs no return address",
            ),
        ),
    ),
}


def recipe_ids() -> list[str]:
    """Every valid id, sorted."""
    return sorted(CATALOG)


def get_recipe(recipe_id: str) -> Recipe | None:
    """The recipe with this id, or None."""
    return CATALOG.get(recipe_id)


def _number(value: object) -> int | None:
    """A goal value as an int, or None when it is not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.lower().startswith("str:"):
            return None
        try:
            return int(text, 0)
        except ValueError:
            return None
    return None


def match(recipe: Recipe, chain: dict) -> Match:
    """Return whether `chain` fires `recipe`, and what it misses.

    `chain` is the payload `synth --json` writes: a "goals" map from register to
    value and an "end". A missing key counts as a missed requirement.
    """
    goals = chain.get("goals") or {}
    missing: list[str] = []
    for name, wanted in recipe.requires.items():
        if name not in goals:
            missing.append(f"{name} is not set (needs {wanted})")
            continue
        if wanted == ANY:
            continue
        actual = _number(goals[name])
        if actual is None:
            missing.append(f"{name} is not a number (needs {wanted})")
            continue
        if actual != int(wanted, 0):
            missing.append(f"{name} is 0x{actual:x} (needs {wanted})")
    end = str(chain.get("end") or "syscall")
    if end != recipe.end:
        missing.append(f"the chain ends in {end} (needs {recipe.end})")
    return Match(not missing, tuple(missing))
