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
    assert message == "cannot set rax from the gadgets found"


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


def test_no_chain_possible():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))
    chain, message = synthesise([end], Goal({"rax": 1}), max_gadgets=3, base=0x500000)
    assert chain is None
    assert "no chain" in message or "cannot set" in message or "no gadget" in message


def test_equal_cost():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    g1 = Gadget(0x1000, b"\x58\xc3", "pop rax ; ret", build(b"\x58\xc3", 0x1000))
    g2 = Gadget(0x2000, b"\x58\xc3", "pop rax ; ret", build(b"\x58\xc3", 0x2000))
    end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))

    chain, _ = synthesise([g2, g1, end], Goal({"rax": 5}), max_gadgets=3, base=0x500000)
    assert chain is not None
    assert chain.gadgets[0].addr == 0x1000


def test_start_no_output():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))
    chain, _message = synthesise([end], Goal({"rax": 1}), max_gadgets=1, base=0x500000)
    assert chain is None


def test_incomplete_data():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    g = Gadget(0x1000, b"\x58\xc3", "pop rax ; ret", build(b"\x58\xc3", 0x1000))
    end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))
    goal = Goal(regs={"rax": ("data", 0)}, data=[b"hello"])
    chain, _ = synthesise([g, end], goal, max_gadgets=3, base=0x500000)
    assert chain is not None
    assert chain.data == b"hello"
    assert chain.payload_bytes == len(chain.words) * 8 + 5
