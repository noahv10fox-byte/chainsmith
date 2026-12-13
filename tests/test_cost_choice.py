"""Tests for choosing the cheapest chain among same-depth solutions."""

from chainsmith.loader import Gadget
from chainsmith.model import build
from chainsmith.solve import Goal, synthesise


def _gadget(code: bytes, addr: int, text: str) -> Gadget:
    effect = build(code, addr)
    assert effect.ok, effect.reason
    return Gadget(addr, code, text, effect)


def test_picks_cheapest_when_two_solutions_exist():
    """Two gadgets can set rax; the one with fewer stack words must win."""
    cheap = _gadget(b"\x58\xc3", 0x1000, "pop rax ; ret")  # 1 pop
    costly = _gadget(b"\x58\x5b\xc3", 0x2000, "pop rax ; pop rbx ; ret")  # 2 pops
    end = _gadget(b"\x0f\x05", 0x3000, "syscall")

    chain, message = synthesise(
        [costly, cheap, end], Goal({"rax": 5}), max_gadgets=3, base=0x500000
    )

    assert chain is not None
    assert "gadgets" in message
    texts = [g.text for g in chain.gadgets]
    assert texts == ["pop rax ; ret", "syscall"]
    assert len(chain.words) == 3  # addr, value, syscall
    assert chain.words[0] == 0x1000
    assert chain.words[1] == 5
    assert chain.words[2] == 0x3000


def test_gadget_for_wrong_register_is_not_used():
    """A gadget that sets only rdi must not satisfy a goal that asks for rax."""
    wrong = _gadget(b"\x5f\xc3", 0x1000, "pop rdi ; ret")
    end = _gadget(b"\x0f\x05", 0x3000, "syscall")

    chain, message = synthesise([wrong, end], Goal({"rax": 5}), max_gadgets=3, base=0x500000)

    assert chain is None
    assert message == "no chain within the limit"


def test_no_solution_when_goal_impossible():
    """No gadget can produce the needed register, so synthesis must fail clearly."""
    wrong = _gadget(b"\x5f\xc3", 0x1000, "pop rdi ; ret")
    end = _gadget(b"\x0f\x05", 0x3000, "syscall")

    chain, message = synthesise(
        [wrong, end], Goal({"rax": 1, "rdi": 2}), max_gadgets=3, base=0x500000
    )

    assert chain is None
    assert message == "cannot set rax from the gadgets found"


def test_two_solutions_different_cost_prefers_fewer_words():
    """When gadget count ties, the chain with fewer total words wins."""
    # Both are 2 gadgets total (pop + syscall) but one wastes a gap word.
    cheap = _gadget(b"\x58\xc3", 0x1000, "pop rax ; ret")  # 1 word slot
    # add rsp,8; pop rax; ret consumes 1 gap + 1 pop = 2 slots
    costly = _gadget(b"\x48\x83\xc4\x08\x58\xc3", 0x2000, "add rsp, 8 ; pop rax ; ret")
    end = _gadget(b"\x0f\x05", 0x3000, "syscall")

    chain, _ = synthesise([costly, cheap, end], Goal({"rax": 7}), max_gadgets=3, base=0x500000)

    assert chain is not None
    assert [g.text for g in chain.gadgets] == ["pop rax ; ret", "syscall"]
    assert len(chain.words) == 3
