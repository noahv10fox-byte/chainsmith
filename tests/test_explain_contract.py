"""Contract tests for `chainsmith explain`: exact text, exact JSON, exact exits."""

import json

from chainsmith.cli import main

VALID_IDS = "execve, exit, mprotect, write"

EXIT_TEXT = """\
chainsmith: explain chain recipe exit: exit(0): stop the process without a return
Requirements: rax=0x3c, rdi=0, end=syscall

  [0] pop rax ; ret
      requirement: rax must hold the exit syscall number, 0x3c
      why: a pop sets rax in one gadget and does not disturb the other arguments
  [1] pop rdi ; ret
      requirement: rdi must hold the exit status, 0 for a clean stop
      why: pop rdi takes the address from the next chain word, so a str: goal can place the bytes
  [2] syscall
      requirement: the chain must end on the syscall with rax = 0x3c
      why: the process stops here, so the chain needs no return address
"""


def test_explain_exit_prints_exact_text(capsys):
    """The whole of `explain exit` is compared, not just a substring."""
    assert main(["explain", "exit"]) == 0
    out, err = capsys.readouterr()
    assert out == EXIT_TEXT
    assert err == ""


def test_explain_exit_json_is_exact(capsys):
    """`explain exit --json` produces exactly this object."""
    assert main(["explain", "exit", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {
        "kind": "recipe",
        "id": "exit",
        "summary": "exit(0): stop the process without a return",
        "requires": {"rax": "0x3c", "rdi": "0"},
        "end": "syscall",
        "steps": [
            {
                "index": 0,
                "gadget": "pop rax ; ret",
                "requirement": "rax must hold the exit syscall number, 0x3c",
                "why": "a pop sets rax in one gadget and does not disturb the other arguments",
            },
            {
                "index": 1,
                "gadget": "pop rdi ; ret",
                "requirement": "rdi must hold the exit status, 0 for a clean stop",
                "why": "pop rdi takes the address from the next chain word, so a str: goal can place the bytes",
            },
            {
                "index": 2,
                "gadget": "syscall",
                "requirement": "the chain must end on the syscall with rax = 0x3c",
                "why": "the process stops here, so the chain needs no return address",
            },
        ],
    }


def test_explain_unknown_id_exits_2(capsys):
    """An id that is no recipe and no file gives exit 2 and the valid ids."""
    assert main(["explain", "nope"]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err == (
        "chainsmith: error: no chain recipe or chain file named: nope\n"
        f"chainsmith: valid ids: {VALID_IDS}\n"
    )


def test_explain_without_a_target_exits_2(capsys):
    """`explain` alone says what it needs, and lists the ids."""
    assert main(["explain"]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err == (
        "chainsmith: error: give a catalogue id or a chain file when not using --reason\n"
        f"chainsmith: valid ids: {VALID_IDS}\n"
    )


def write_chain(tmp_path, goals, end="syscall", name="chain.json"):
    """Write a small chain file with these goals."""
    path = tmp_path / name
    path.write_text(
        json.dumps(
            {
                "gadgets": [{"addr": "0x1000", "text": "pop rax ; ret"}],
                "goals": goals,
                "end": end,
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def test_explain_id_with_a_chain_that_fires(tmp_path, capsys):
    """A chain with every requirement of execve fires the recipe."""
    path = write_chain(tmp_path, {"rax": "0x3b", "rdi": "data", "rsi": "0x0", "rdx": "0x0"})
    assert main(["explain", "execve", "--chain", path]) == 0
    out, err = capsys.readouterr()
    assert "Requirements: rax=0x3b, rdi=any, rsi=0, rdx=0, end=syscall\n" in out
    assert out.endswith(f"\n{path} fires execve: every requirement is met\n")
    assert err == ""


def test_explain_id_with_a_chain_that_misses_registers(tmp_path, capsys):
    """The message names every register the chain does not set."""
    path = write_chain(tmp_path, {"rax": "0x3b"})
    assert main(["explain", "execve", "--chain", path]) == 0
    out, err = capsys.readouterr()
    assert out.endswith(
        f"\n{path} does not fire execve: rdi is not set (needs any), "
        "rsi is not set (needs 0), rdx is not set (needs 0)\n"
    )
    assert err == ""


def test_explain_id_with_a_wrong_value(tmp_path, capsys):
    """A register with the wrong value is named with both numbers."""
    path = write_chain(tmp_path, {"rax": "0x1", "rdi": "0x0", "rsi": "0x0", "rdx": "0x0"})
    assert main(["explain", "execve", "--chain", path]) == 0
    out, _err = capsys.readouterr()
    assert out.endswith(f"\n{path} does not fire execve: rax is 0x1 (needs 0x3b)\n")


def test_explain_chain_json_has_exact_shape(tmp_path, capsys):
    """A chain explanation has five keys, and each step has five keys."""
    path = tmp_path / "chain.json"
    path.write_text(
        json.dumps(
            {
                "gadgets": [{"addr": "0x1000", "text": "pop rax ; ret"}],
                "goals": {"rax": "59"},
            }
        ),
        encoding="utf-8",
    )
    assert main(["explain", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"kind", "file", "goals", "steps", "mergeable"}
    assert payload["kind"] == "chain"
    assert payload["file"] == str(path)
    assert payload["goals"] == {"rax": "59"}
    assert payload["mergeable"] == []
    assert payload["steps"] == [
        {
            "index": 0,
            "address": "0x1000",
            "text": "pop rax ; ret",
            "requirement": "set rax to 0x3b",
            "why": "pops the next chain word into rax, which the goal requires",
        }
    ]


def test_explain_chain_json_lists_a_repeated_primitive(tmp_path, capsys):
    """Two adjacent `pop rax` steps are one mergeable pair, worth two words."""
    path = tmp_path / "chain.json"
    path.write_text(
        json.dumps(
            {
                "gadgets": [
                    {"addr": "0x1000", "text": "pop rax ; ret"},
                    {"addr": "0x1000", "text": "pop rax ; ret"},
                    {"addr": "0x1006", "text": "syscall"},
                ],
                "goals": {"rax": "0x3b"},
            }
        ),
        encoding="utf-8",
    )
    assert main(["explain", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mergeable"] == [
        {"first": 0, "second": 1, "primitive": "pop rax", "register": "rax", "words_saved": 2}
    ]
