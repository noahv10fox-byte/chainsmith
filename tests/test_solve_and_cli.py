def test_synthesise_single_gadget_syscall_empty_goal():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))
    chain, _msg = synthesise([end], Goal({}, end="syscall"), max_gadgets=1, base=0x500000)
    assert chain is not None
    assert len(chain.gadgets) == 1
    assert chain.words == [0x3000]


def test_synthesise_single_gadget_does_not_match_goal():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))
    chain, msg = synthesise([end], Goal({"rax": 59}, end="syscall"), max_gadgets=1, base=0x500000)
    assert chain is None
    assert "cannot set rax" in msg or "no chain" in msg.lower()


def test_synthesise_no_gadgets():
    from chainsmith.solve import Goal, synthesise

    chain, msg = synthesise([], Goal({"rdi": 0}), max_gadgets=3)
    assert chain is None
    assert "no gadget" in msg


def test_synthesise_gadget_without_ret_is_not_final():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise

    # jmp gadget needs end_reg satisfied; with empty goal it cannot be used as a final ret chain.
    bad = Gadget(0x1000, b"\xff\xe0", "jmp rax", build(b"\xff\xe0", 0x1000))
    chain, _msg = synthesise([bad], Goal({"rdi": 0}), max_gadgets=2)
    assert chain is None
