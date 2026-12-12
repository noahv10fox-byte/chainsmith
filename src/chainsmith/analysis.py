"""Find steps of a chain that repeat the same primitive on the same register.

In this tool a chain step is a gadget. Two adjacent steps that apply the same
primitive to the same register repeat work:

* `pop rax ; ret` twice: the second pop overwrites the first value, so the
  first step and its word are dead.
* `add rax, 4` twice: the two steps are one `add rax, 8`.

Both cases can be merged into one step, which makes the chain shorter. The
check only looks at adjacent primitives: a step in between could read the value
that the first primitive wrote.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

_REGISTER = r"(?:r(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:[89]|1[0-5]))"
_PRIMITIVE = re.compile(rf"^(?P<op>[a-z]+)\s+(?P<target>{_REGISTER})\b")

# A pop also consumes its value word, so dropping it saves two words.
_WORDS = {"pop": 2}
_OVERWRITE = frozenset({"pop", "mov", "movabs", "xor", "or", "and", "xchg"})
_ACCUMULATE = frozenset({"add", "sub", "inc", "dec"})


@dataclass(frozen=True)
class Duplicate:
    """Two adjacent steps that repeat one primitive on one register."""

    first: int
    second: int
    primitive: str
    target: str
    words_saved: int

    def warning(self) -> str:
        return (
            f"chainsmith: warning: steps {self.first} and {self.second} repeat the primitive "
            f"'{self.primitive}' on {self.target}; the two steps can be merged into one "
            f"and save {self.words_saved} word(s)"
        )


def primitive_of(text: str) -> tuple[str, str] | None:
    """The (operation, register) a gadget text applies, or None.

    A value word ("value for slot 3"), a terminator and an instruction that
    does not name a 64-bit register give None.
    """
    head = text.split(";")[0].strip()
    found = _PRIMITIVE.match(head)
    if found is None:
        return None
    op = found.group("op")
    if op not in _OVERWRITE and op not in _ACCUMULATE:
        return None
    return op, found.group("target")


def duplicate_primitives(texts: Sequence[str]) -> list[Duplicate]:
    """Every pair of adjacent steps that repeats one primitive on one register."""
    found: list[Duplicate] = []
    previous: tuple[int, tuple[str, str]] | None = None
    for index, text in enumerate(texts):
        primitive = primitive_of(text)
        if primitive is None:
            # A value word or the terminator does not break a repeat: the pair
            # still applies the same primitive to the same register.
            continue
        if previous is not None and previous[1] == primitive:
            op, target = primitive
            found.append(Duplicate(previous[0], index, f"{op} {target}", target, _WORDS.get(op, 1)))
        previous = (index, primitive)
    return found
