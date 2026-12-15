"""Tests for memory-write goals (--goal mem:ADDR=VALUE)."""

import json

from chainsmith.cli import main
from chainsmith.loader import Gadget, find, load
from chainsmith.model import apply_full, build
from chainsmith.solve import Goal, synthesise
from chainsmith.verify import verify_chain

POPS = b"\x58\xc3" + b"\x5b\xc3"  # pop rax ; ret | pop rbx ; ret
STORE_QWORD = b"\x48\x89\x18\xc3"  # mov qword ptr [rax], rbx ; ret
STORE_DWORD = b"\x89\x18\xc3"  # mov dword ptr [rax], ebx ; ret
STORE_DISP = b"\x48\x89\x58\x08\xc3"  # mov qword ptr [rax + 8], rbx ; ret
SYSCALL = b"\x0f\x05"


def _g(code: bytes, addr: int, text: str) -> Gadget:
    effect = build(code, addr)
    assert effect.ok, effect.reason
    return Gadget(addr, code, text, effect)


def _blob(tmp_path, code: bytes, name: str = "mem.bin"):
    path = tmp_path / name
    path.write_bytes(code)
    return path


def _args(blob, *extra):
    return [
        "synth",
        str(blob),
        "--raw",
        "--code-base",
        "0x400000",
        "--base",
        "0x500000",
        "--max-gadgets",
        "4",
        *extra,
    ]


def test_apply_full_records_store_address_size_and_value():
    effect = build(STORE_QWORD, 0x400004)
    result = apply_full(effect, {"rax": ("const", 0x600000), "rbx": ("const", 42)}, 0)
    assert result is not None
    _regs, stores = result
    assert stores == ((("const", 0x600000), 8, ("const", 42)),)


def test_synthesise_memory_goal_and_verify():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_QWORD, 0x400004, "mov qword ptr [rax], rbx ; ret"),
        _g(SYSCALL, 0x400009, "syscall"),
    ]
    goal = Goal(regs={}, writes={0x600000: 0x1122334455667788})
    chain, msg = synthesise(
        gadgets,
        goal,
        max_gadgets=4,
        base=0x500000,
        verifier=verify_chain,
    )
    assert chain is not None, msg
    assert [g.text for g in chain.gadgets] == [
        "pop rax ; ret",
        "pop rbx ; ret",
        "mov qword ptr [rax], rbx ; ret",
        "syscall",
    ]
    assert 0x600000 in chain.words
    assert 0x1122334455667788 in chain.words
    ok, why = verify_chain(chain, goal)
    assert ok, why


def test_verifier_reports_wrong_memory_value():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_QWORD, 0x400004, "mov qword ptr [rax], rbx ; ret"),
        _g(SYSCALL, 0x400009, "syscall"),
    ]
    goal = Goal(regs={}, writes={0x600000: 42})
    chain, msg = synthesise(gadgets, goal, max_gadgets=4, base=0x500000, verifier=verify_chain)
    assert chain is not None, msg
    ok, why = verify_chain(chain, Goal(regs={}, writes={0x600000: 43}))
    assert not ok
    assert "memory at 0x600000" in why


def test_memory_goal_accepts_computed_store_address():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_DISP, 0x400004, "mov qword ptr [rax + 8], rbx ; ret"),
        _g(SYSCALL, 0x40000A, "syscall"),
    ]
    goal = Goal(regs={}, writes={0x600008: 0xABCDEF})
    chain, msg = synthesise(gadgets, goal, max_gadgets=4, base=0x500000, verifier=verify_chain)
    assert chain is not None, msg
    assert 0x600000 in chain.words
    assert "mov qword ptr [rax + 8], rbx ; ret" in [g.text for g in chain.gadgets]
    ok, why = verify_chain(chain, goal)
    assert ok, why


def test_memory_goal_rejects_four_byte_store():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_DWORD, 0x400004, "mov dword ptr [rax], ebx ; ret"),
        _g(SYSCALL, 0x400008, "syscall"),
    ]
    chain, msg = synthesise(
        gadgets,
        Goal(regs={}, writes={0x600000: 1}),
        max_gadgets=4,
        base=0x500000,
    )
    assert chain is None
    assert "no 8-byte store writes memory at 0x600000" in msg


def test_memory_goal_combines_with_register_goal():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_QWORD, 0x400004, "mov qword ptr [rax], rbx ; ret"),
        _g(SYSCALL, 0x400009, "syscall"),
    ]
    goal = Goal(regs={"rax": 0x600000}, writes={0x600000: 0xCAFEBABE})
    chain, msg = synthesise(gadgets, goal, max_gadgets=4, base=0x500000, verifier=verify_chain)
    assert chain is not None, msg
    ok, why = verify_chain(chain, goal)
    assert ok, why


def test_memory_goal_unaligned_write_across_page_boundary():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_QWORD, 0x400004, "mov qword ptr [rax], rbx ; ret"),
        _g(SYSCALL, 0x400009, "syscall"),
    ]
    goal = Goal(regs={}, writes={0x600FFC: 0x0102030405060708})
    chain, msg = synthesise(gadgets, goal, max_gadgets=4, base=0x500000, verifier=verify_chain)
    assert chain is not None, msg
    ok, why = verify_chain(chain, goal)
    assert ok, why


def test_memory_goal_respects_bad_bytes():
    gadgets = [
        _g(b"\x58\xc3", 0x400000, "pop rax ; ret"),
        _g(b"\x5b\xc3", 0x400002, "pop rbx ; ret"),
        _g(STORE_QWORD, 0x400004, "mov qword ptr [rax], rbx ; ret"),
        _g(SYSCALL, 0x400009, "syscall"),
    ]
    chain, msg = synthesise(
        gadgets,
        Goal(regs={}, writes={0x600000: 0x1122334455667788}),
        max_gadgets=4,
        base=0x500000,
        badbytes=frozenset({0}),
    )
    assert chain is None
    assert "bad bytes" in msg


def test_cli_memory_goal_json_without_allow_stores(tmp_path, capsys):
    blob = _blob(tmp_path, POPS + STORE_QWORD + SYSCALL)
    rc = main(
        _args(
            blob,
            "--goal",
            "mem:0x600000=0x1122334455667788",
            "--json",
        )
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["verified"] is True
    assert payload["goals"] == {}
    assert payload["memory_goals"] == [{"addr": "0x600000", "value": "0x1122334455667788"}]
    assert "0x0000000000600000" in payload["words"]
    assert "0x1122334455667788" in payload["words"]
    assert any("mov qword ptr [rax], rbx" in g["text"] for g in payload["gadgets"])


def test_cli_json_has_empty_memory_goals_for_register_goal(tmp_path, capsys):
    blob = _blob(tmp_path, POPS + SYSCALL)
    rc = main(_args(blob, "--goal", "rax=59", "--json"))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    payload = json.loads(captured.out)
    assert payload["memory_goals"] == []


def test_cli_memory_goal_bad_syntax(tmp_path, capsys):
    blob = _blob(tmp_path, POPS + STORE_QWORD + SYSCALL)
    bad_goals = [
        "mem:0x600000",
        "mem:zz=1",
        "mem:0x600000=nope",
        "mem:0x600000=str:/bin/sh",
        "mem:-1=1",
        "mem:0x600000=0x10000000000000000",
    ]
    for value in bad_goals:
        rc = main(_args(blob, "--goal", value, "--no-verify", "--quiet"))
        captured = capsys.readouterr()
        assert rc == 2, value
        assert "invalid --goal format" in captured.err


def test_cli_memory_goal_failure_message(tmp_path, capsys):
    blob = _blob(tmp_path, POPS + STORE_DWORD + SYSCALL)
    rc = main(_args(blob, "--goal", "mem:0x600000=1"))
    captured = capsys.readouterr()
    assert rc == 1
    assert "no chain: solver: no 8-byte store writes memory at 0x600000" in captured.err


def test_memory_goal_from_real_loader(tmp_path):
    blob = _blob(tmp_path, POPS + STORE_QWORD + SYSCALL)
    chain, msg = synthesise(
        find(load(str(blob), raw_base=0x400000)),
        Goal(regs={}, writes={0x600000: 0x1234}),
        max_gadgets=4,
        base=0x500000,
        verifier=verify_chain,
    )
    assert chain is not None, msg
    ok, why = verify_chain(chain, Goal(regs={}, writes={0x600000: 0x1234}))
    assert ok, why
