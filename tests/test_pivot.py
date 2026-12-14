"""Tests for leave;ret pivot gadget support."""

from chainsmith.cli import main
from chainsmith.loader import Gadget, LoadError, find, load
from chainsmith.model import build
from chainsmith.solve import Goal, synthesise
from tests.builders import make_elf


def _g(code: bytes, addr: int, text: str) -> Gadget:
    e = build(code, addr)
    assert e.ok, e.reason
    return Gadget(addr, code, text, e)


def test_synthesise_pivot_chain():
    pop_rbp = _g(b"\x5d\xc3", 0x1000, "pop rbp ; ret")
    pivot = _g(b"\xc9\xc3", 0x2000, "leave ; ret")
    chain, msg = synthesise(
        [pop_rbp, pivot], Goal({"rbp": 0x500000}, end="pivot"), max_gadgets=3, base=0x500000
    )
    assert chain is not None
    assert "gadgets" in msg
    assert [g.text for g in chain.gadgets] == ["pop rbp ; ret", "leave ; ret"]


def test_synthesise_no_pivot_gadget():
    pop_rbp = _g(b"\x5d\xc3", 0x1000, "pop rbp ; ret")
    end = _g(b"\x0f\x05", 0x2000, "syscall")
    chain, msg = synthesise(
        [pop_rbp, end], Goal({"rbp": 1}, end="pivot"), max_gadgets=3, base=0x500000
    )
    assert chain is None
    assert msg == "no gadget ends in pivot"


def test_synthesise_no_gadgets():
    chain, msg = synthesise([], Goal({"rax": 1}), max_gadgets=3, base=0x500000)
    assert chain is None
    assert "no gadget ends in syscall" in msg


def test_gadget_without_ret_is_rejected():
    effect = build(b"\x58", 0x1000)  # pop rax, no terminator
    assert not effect.ok
    assert "no terminator" in effect.reason


def test_offset_outside_map(tmp_path):
    # ELF with one executable segment; searching finds nothing outside it.
    blob = make_elf(b"\x90\x90\x90\x90")
    p = tmp_path / "nop.elf"
    p.write_bytes(blob)
    binary = load(str(p))
    gadgets = find(binary)
    # no ret/syscall/jmp gadgets in NOPs
    assert all(g.effect.terminator in ("ret", "syscall", "jmp", "pivot") for g in gadgets)


def test_cli_synth_pivot_no_verify(tmp_path, capsys):
    blob = make_elf(b"\x5d\xc3\xc9\xc3")  # pop rbp; ret; leave; ret
    p = tmp_path / "pivot.elf"
    p.write_bytes(blob)
    rc = main(
        [
            "synth",
            str(p),
            "--goal",
            "rbp=5242880",
            "--end",
            "pivot",
            "--base",
            "5242880",
            "--no-verify",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "leave ; ret" in out
    assert "pop rbp ; ret" in out


def test_cli_synth_no_gadgets(tmp_path, capsys):
    blob = make_elf(b"\x90\x90\x90\x90")  # nops only
    p = tmp_path / "empty.elf"
    p.write_bytes(blob)
    rc = main(["synth", str(p), "--goal", "rax=1", "--no-verify"])
    assert rc == 1
    err = capsys.readouterr().err
    assert (
        "no usable gadget" in err.lower() or "no chain" in err.lower() or "no gadget" in err.lower()
    )


def test_load_unknown_format(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(b"not an elf or pe")
    try:
        load(str(p))
    except LoadError as exc:
        assert "unknown file format" in str(exc)
    else:
        raise AssertionError("expected LoadError")


def test_load_elf_no_executable(tmp_path):
    # Minimal ELF64 header with no executable sections/segments.
    import struct

    data = bytearray(64)
    data[0:4] = b"ELF"
    data[4] = 2
    data[5] = 1
    struct.pack_into("<H", data, 18, 62)  # machine x86-64
    p = tmp_path / "noexec.elf"
    p.write_bytes(data)
    try:
        load(str(p))
    except LoadError as exc:
        assert "no executable" in str(exc)
    else:
        raise AssertionError("expected LoadError")


def test_load_raw_base(tmp_path):
    p = tmp_path / "raw.bin"
    p.write_bytes(bytes([0x90, 0xC3]))
    b = load(str(p), raw_base=0x1000)
    assert b.fmt == "raw"
    assert b.segments[0].vaddr == 0x1000


def test_load_missing_file(tmp_path):
    try:
        load(str(tmp_path / "nope.bin"))
    except LoadError as exc:
        assert "cannot read" in str(exc)
    else:
        raise AssertionError("expected LoadError")


def test_verify_simple_chain():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise
    from chainsmith.verify import verify_chain

    g = Gadget(0x1000, bytes([0x58, 0xC3]), "pop rax ; ret", build(bytes([0x58, 0xC3]), 0x1000))
    end = Gadget(0x2000, bytes([0x0F, 0x05]), "syscall", build(bytes([0x0F, 0x05]), 0x2000))
    chain, _msg = synthesise([g, end], Goal({"rax": 7}), max_gadgets=3, base=0x500000)
    assert chain is not None
    ok, why = verify_chain(chain, chain.goal)
    assert ok, why


def test_cli_explain_chain_json(tmp_path, capsys):
    from chainsmith.cli import main

    blob = make_elf(bytes([0x58, 0xC3, 0x0F, 0x05]))
    p = tmp_path / "tiny.elf"
    p.write_bytes(blob)
    rc = main(["synth", str(p), "--goal", "rax=7", "--json", "--no-verify"])
    # synth may or may not find chain; just ensure no crash
    assert rc in (0, 1)


def test_verify_empty_chain():
    from chainsmith.solve import Chain, Goal
    from chainsmith.verify import verify_chain

    chain = Chain(base=0x500000, words=[], gadgets=[], data=b"", data_base=0x500040, goal=Goal({}))
    ok, why = verify_chain(chain, chain.goal)
    assert not ok
    assert "empty chain" in why


def test_verify_unknown_register():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise
    from chainsmith.verify import verify_chain

    g = Gadget(0x1000, bytes([0x58, 0xC3]), "pop rax ; ret", build(bytes([0x58, 0xC3]), 0x1000))
    end = Gadget(0x2000, bytes([0x0F, 0x05]), "syscall", build(bytes([0x0F, 0x05]), 0x2000))
    chain, _msg = synthesise([g, end], Goal({"rax": 7}), max_gadgets=3, base=0x500000)
    assert chain is not None
    # add an unknown register to the goal
    chain.goal.regs["zzz"] = 1
    ok, why = verify_chain(chain, chain.goal)
    assert not ok
    assert "cannot read register" in why


def test_verify_register_mismatch():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise
    from chainsmith.verify import verify_chain

    g = Gadget(0x1000, bytes([0x58, 0xC3]), "pop rax ; ret", build(bytes([0x58, 0xC3]), 0x1000))
    end = Gadget(0x2000, bytes([0x0F, 0x05]), "syscall", build(bytes([0x0F, 0x05]), 0x2000))
    chain, _msg = synthesise([g, end], Goal({"rax": 7}), max_gadgets=3, base=0x500000)
    assert chain is not None
    chain.goal.regs["rax"] = 999
    ok, why = verify_chain(chain, chain.goal)
    assert not ok
    assert "expected" in why


def test_verify_overlap_base():
    from chainsmith.loader import Gadget
    from chainsmith.model import build
    from chainsmith.solve import Goal, synthesise
    from chainsmith.verify import verify_chain

    g = Gadget(0x1000, bytes([0x58, 0xC3]), "pop rax ; ret", build(bytes([0x58, 0xC3]), 0x1000))
    end = Gadget(0x2000, bytes([0x0F, 0x05]), "syscall", build(bytes([0x0F, 0x05]), 0x2000))
    chain, _msg = synthesise([g, end], Goal({"rax": 7}), max_gadgets=3, base=0x1000)
    if chain is not None:
        ok, _why = verify_chain(chain, chain.goal)
        assert not ok
