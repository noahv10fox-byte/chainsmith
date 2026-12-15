"""Tests for JOP chains that end with call REG."""

import json

from chainsmith.cli import main
from chainsmith.loader import Gadget
from chainsmith.model import build
from chainsmith.solve import Goal, synthesise


def _g(code: bytes, addr: int, text: str) -> Gadget:
    effect = build(code, addr)
    assert effect.ok, effect.reason
    return Gadget(addr, code, text, effect)


def _blob(tmp_path, code: bytes):
    path = tmp_path / "call.bin"
    path.write_bytes(code)
    return path


def test_synthesise_chain_ending_in_call():
    pop_rax = _g(b"\x58\xc3", 0x1000, "pop rax ; ret")
    call_rax = _g(b"\xff\xd0", 0x3000, "call rax")
    chain, msg = synthesise(
        [pop_rax, call_rax],
        Goal({"rax": 0x401000}, end="call", end_reg="rax"),
        max_gadgets=2,
        base=0x500000,
    )
    assert chain is not None
    assert "gadgets" in msg
    assert [g.text for g in chain.gadgets] == ["pop rax ; ret", "call rax"]
    assert chain.words == [0x1000, 0x401000, 0x3000]
    assert chain.gadgets[-1].effect.terminator == "call"
    assert chain.gadgets[-1].effect.jump == "rax"


def test_synthesise_no_call_gadget():
    pop_rax = _g(b"\x58\xc3", 0x1000, "pop rax ; ret")
    ret = _g(b"\xc3", 0x2000, "ret")
    chain, msg = synthesise(
        [pop_rax, ret],
        Goal({"rax": 1}, end="call", end_reg="rax"),
        max_gadgets=2,
        base=0x500000,
    )
    assert chain is None
    assert msg == "no gadget ends in call through rax"


def test_synthesise_call_ending_checks_target_register():
    pop_rbx = _g(b"\x5b\xc3", 0x1000, "pop rbx ; ret")
    call_rbx = _g(b"\xff\xd3", 0x3000, "call rbx")
    chain, msg = synthesise(
        [pop_rbx, call_rbx],
        Goal({"rbx": 0x401000}, end="call", end_reg="rax"),
        max_gadgets=2,
        base=0x500000,
    )
    assert chain is None
    assert msg == "no gadget ends in call through rax"


def test_cli_end_call_json_and_verified(tmp_path, capsys):
    blob = _blob(tmp_path, b"\x58\xc3\xff\xd0")  # pop rax ; ret ; call rax
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=0x401000",
            "--end",
            "call:rax",
            "--max-gadgets",
            "2",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["verified"] is True
    assert payload["words"] == [
        "0x0000000000400000",
        "0x0000000000401000",
        "0x0000000000400002",
    ]
    assert payload["gadgets"][-1]["text"] == "call rax"


def test_cli_end_call_register_is_case_insensitive(tmp_path, capsys):
    blob = _blob(tmp_path, b"\x58\xc3\xff\xd0")
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=1",
            "--end",
            "call:RAX",
            "--max-gadgets",
            "2",
            "--no-verify",
            "--quiet",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "call rax" in captured.out


def test_cli_end_call_without_gadget_fails(tmp_path, capsys):
    blob = _blob(tmp_path, b"\x58\xc3")  # pop rax ; ret
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=1",
            "--end",
            "call:rax",
            "--max-gadgets",
            "2",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "no gadget ends in call through rax" in captured.err
