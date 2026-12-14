"""Tests for chainsmith. Run with: python -m pytest -q"""

import json

import pytest
from builders import make_elf

from chainsmith.cli import main
from chainsmith.loader import find, load
from chainsmith.model import apply, build
from chainsmith.solve import Goal, synthesise
from chainsmith.verify import verify_chain

# pop rax ; ret | pop rdi ; ret | pop rsi ; ret | pop rdx ; ret | pop rbx ; ret
POPS = b"\x58\xc3" + b"\x5f\xc3" + b"\x5e\xc3" + b"\x5a\xc3" + b"\x5b\xc3"
ADD_RAX_RBX = b"\x48\x01\xd8\xc3"  # add rax, rbx ; ret
SYSCALL = b"\x0f\x05"
JMP_RAX = b"\xff\xe0"  # jmp rax
MOV_EAX_59 = b"\xb8\x3b\x00\x00\x00\xc3"  # mov eax, 0x3b ; ret


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def sample(tmp_path, extra=b""):
    return write(tmp_path, "target.elf", make_elf(POPS + ADD_RAX_RBX + SYSCALL + JMP_RAX + extra))


def text_of(path, depth=6):
    return {g.text: g for g in find(load(str(path)), depth=depth)}


def test_finds_expected_gadgets(tmp_path):
    gadgets = text_of(sample(tmp_path))
    assert "pop rax ; ret" in gadgets
    assert "syscall" in gadgets
    assert "jmp rax" in gadgets


def test_model_marks_syscall_terminator(tmp_path):
    gadget = text_of(sample(tmp_path))["syscall"]
    assert gadget.effect.terminator == "syscall"
    assert gadget.effect.term_addr == gadget.addr


def test_model_rejects_unmodelled_instruction():
    effect = build(b"\xfc\xc3", 0x1000)  # cld ; ret
    assert not effect.ok


def test_model_supports_leave_pivot():
    effect = build(bytes([0xC9, 0xC3]), 0x1000)  # leave ; ret
    assert effect.ok
    assert effect.terminator == "pivot"
    assert effect.pivot


def test_model_zero_extends_32bit_write():
    effect = build(b"\xb8\x3b\x00\x00\x00\xc3", 0x1000)
    assert effect.ok
    state = apply(effect, {}, 0)
    assert state["rax"] == ("const", 59)


def test_model_pop_is_a_slot():
    effect = build(b"\x5f\xc3", 0x1000)
    assert effect.pops == 1
    state = apply(effect, {}, 7)
    assert state["rdi"] == ("slot", 7)


def test_chain_satisfies_goal_and_verifies(tmp_path):
    path = sample(tmp_path)
    chain, message = synthesise(
        find(load(str(path))),
        Goal({"rax": 59, "rdi": ("data", 0), "rsi": 0, "rdx": 0}, [b"/bin/sh\x00"]),
        max_gadgets=5,
        verifier=verify_chain,
    )
    assert chain is not None, message
    assert len(chain.gadgets) == 5
    assert chain.gadgets[-1].effect.terminator == "syscall"
    assert any(word == 59 for word in chain.words)


def test_cli_prints_chain(tmp_path, capsys):
    path = sample(tmp_path)
    assert (
        main(["synth", str(path), "--goal", "rax=59", "--goal", "rdi=0", "--max-gadgets", "5"]) == 0
    )
    out = capsys.readouterr()
    assert "pop rax ; ret" in out.out
    assert "syscall" in out.out
    assert "verified" in out.err


def test_cli_json(tmp_path, capsys):
    path = sample(tmp_path)
    assert main(["synth", str(path), "--goal", "rax=59", "--max-gadgets", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verified"] is True
    assert payload["words"][-1] == "0x000000000000100e"  # syscall gadget address
    assert payload["size"] == len(payload["words"]) * 8


def test_cli_python_payload(tmp_path, capsys):
    path = sample(tmp_path)
    assert main(["synth", str(path), "--goal", "rax=59", "--max-gadgets", "2", "--python"]) == 0
    out = capsys.readouterr().out
    assert "p64(" in out


def test_cli_no_chain_exit_code(tmp_path, capsys):
    path = sample(tmp_path)
    assert main(["synth", str(path), "--goal", "r15=1", "--max-gadgets", "2"]) == 1
    assert "no chain" in capsys.readouterr().err


def test_badbytes_make_simple_chain_unsatisfiable(tmp_path):
    # rax=0x10 contains a null byte, and every word must avoid 0x00.
    path = sample(tmp_path)
    chain, reason = synthesise(
        find(load(str(path))), Goal({"rax": 0x10}), max_gadgets=2, badbytes=frozenset({0})
    )
    assert chain is None
    assert "bad bytes" in reason


def test_z3_solves_a_register_sum(tmp_path):
    path = sample(tmp_path)
    chain, reason = synthesise(
        find(load(str(path))),
        Goal({"rax": 0x20}),
        max_gadgets=4,
        badbytes=frozenset({0}),
        verifier=verify_chain,
    )
    assert chain is not None, reason
    values = [word for word in chain.words if word not in {g.addr for g in chain.gadgets}]
    used = [g.text for g in chain.gadgets]
    assert any(text.startswith("add ") for text in used), used
    # The shortest route uses the unaligned 32-bit "add eax, ebx" gadget.
    assert (sum(values[:2]) & 0xFFFFFFFF) == 0x20, values
    assert all(b != 0 for word in values for b in word.to_bytes(8, "little"))


def test_jmp_ending(tmp_path):
    path = sample(tmp_path)
    goal = Goal({"rax": 0x40}, end="jmp", end_reg="rax")
    chain, reason = synthesise(find(load(str(path))), goal, max_gadgets=3, verifier=verify_chain)
    assert chain is not None, reason
    assert chain.gadgets[-1].effect.terminator == "jmp"


def test_gadget_that_skips_stack_words(tmp_path):
    # add rsp, 0x10 ; pop rbp ; ret  ->  the chain needs two filler words
    code = b"\x48\x83\xc4\x10\x5d\xc3" + b"\x58\xc3" + b"\x0f\x05"
    path = write(tmp_path, "skip.elf", make_elf(code))
    gadget = next(g for g in find(load(str(path))) if "add rsp" in g.text)
    assert gadget.effect.gap == 2
    assert gadget.effect.pops == 1
    chain, message = synthesise(
        find(load(str(path))), Goal({"rax": 59}), max_gadgets=3, verifier=verify_chain
    )
    assert chain is not None, message


def test_gadget_that_moves_rsp_backwards_is_rejected():
    # sub rsp, 8 ; ret
    effect = build(b"\x48\x83\xec\x08\xc3", 0x1000)
    assert not effect.ok


def test_jmp_goal_needs_the_register(tmp_path):
    path = sample(tmp_path)
    goal = Goal({"rdi": 0x40}, end="jmp", end_reg="rax")
    chain, _reason = synthesise(find(load(str(path))), goal, max_gadgets=2)
    assert chain is None


def test_verifier_rejects_a_tampered_chain(tmp_path):
    path = sample(tmp_path)
    goal = Goal({"rax": 59, "rsi": 0}, [])
    chain, message = synthesise(find(load(str(path))), goal, max_gadgets=3, verifier=verify_chain)
    assert chain is not None, message
    chain.words[1] = 0x41  # the popped rax no longer matches the goal
    ok, why = verify_chain(chain, goal)
    assert not ok
    assert "rax" in why


def test_raw_blob(tmp_path, capsys):
    path = write(tmp_path, "code.bin", POPS + SYSCALL)
    assert (
        main(
            [
                "synth",
                str(path),
                "--raw",
                "--code-base",
                "0x400000",
                "--base",
                "0x500000",
                "--goal",
                "rax=59",
                "--max-gadgets",
                "2",
            ]
        )
        == 0
    )
    assert "pop rax ; ret" in capsys.readouterr().out


def test_unknown_format_reports_error(tmp_path, capsys):
    path = write(tmp_path, "note.txt", b"not a binary at all" * 4)
    assert main(["synth", str(path), "--goal", "rax=1"]) == 2
    assert "unknown file format" in capsys.readouterr().err


def test_bad_goal_rejected(tmp_path):
    path = sample(tmp_path)
    with pytest.raises(SystemExit):
        main([str(path), "--goal", "nope=1"])
    with pytest.raises(SystemExit):
        main([str(path), "--goal", "rax=notanumber"])


def test_depth_bounds(tmp_path):
    path = sample(tmp_path)
    with pytest.raises(SystemExit):
        main([str(path), "--goal", "rax=1", "--depth", "0"])
    with pytest.raises(SystemExit):
        main([str(path), "--goal", "rax=1", "--max-gadgets", "0"])


def test_help_and_version():
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
