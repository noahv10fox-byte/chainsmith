"""Tests for chainsmith CLI failure messages and performance."""

import json
import time

from chainsmith.cli import main
from tests.builders import make_elf


def _elf(tmp_path, code, name="t.elf"):
    path = tmp_path / name
    path.write_bytes(make_elf(code))
    return path


def test_synth_missing_register_exits_one(tmp_path, capsys):
    """A goal register that no gadget sets is reported and exits 1."""
    path = _elf(tmp_path, b"\x58\xc3\x0f\x05\xc3")  # pop rax; ret; syscall
    rc = main(["synth", str(path), "--goal", "rax=59", "--goal", "rdi=0", "--no-verify"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "chainsmith: no chain: cannot set rdi from the gadgets found" in err


def test_synth_wrong_value_exits_one(tmp_path, capsys):
    """A gadget whose constant cannot reach the goal is reported and exits 1."""
    path = _elf(tmp_path, b"\xb8\x10\x00\x00\x00\xc3\x0f\x05\xc3")  # mov eax, 0x10; ret; syscall
    rc = main(["synth", str(path), "--goal", "rax=59", "--no-verify"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "chainsmith: no chain: solver: no value assignment satisfies the goal" in err


def test_synth_impossible_goal_exits_one(tmp_path, capsys):
    """A binary with no terminator cannot build a chain and exits 1."""
    path = _elf(tmp_path, b"\x58\xc3")  # pop rax; ret (no syscall)
    rc = main(["synth", str(path), "--goal", "rax=59", "--no-verify"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "chainsmith: no chain: no gadget ends in syscall" in err


def test_explain_chain_not_firing(tmp_path, capsys):
    """explain --chain on a chain that does not fire prints the miss and exits 0."""
    chain = {
        "gadgets": [{"addr": "0x1000", "text": "pop rax ; ret"}],
        "goals": {"rax": "1"},
        "end": "syscall",
    }
    path = tmp_path / "chain.json"
    path.write_text(json.dumps(chain), encoding="utf-8")
    rc = main(["explain", "execve", "--chain", str(path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "does not fire execve: rax is 0x1 (needs 0x3b)" in out


def test_perf_100_chains_under_20s(tmp_path, capsys):
    """A synthetic corpus of 100 chains finishes well under 20 seconds."""
    path = _elf(tmp_path, b"\x58\xc3\x0f\x05\xc3")  # pop rax; ret; syscall
    start = time.perf_counter()
    for _ in range(100):
        rc = main(["synth", str(path), "--goal", "rax=59", "--no-verify", "-q"])
        assert rc == 0
    elapsed = time.perf_counter() - start
    assert elapsed < 20.0, f"100 chains took {elapsed:.2f}s"
    # keep stdout captured
    capsys.readouterr()
