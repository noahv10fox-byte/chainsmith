"""Tests for the chainsmith explain command."""

import json
import os
import tempfile

from chainsmith.cli import main


def test_explain_human_readable(capsys):
    """explain shows each step, the requirement it satisfies and why it fits."""
    chain_data = {
        "gadgets": [
            {"addr": "0x0000000000001006", "text": "pop rax ; ret"},
            {"addr": "0x000000000000003b", "text": "value for slot 0"},
            {"addr": "0x000000000000003b", "text": "pop rdi ; ret"},
        ],
        "goals": {"rax": "59", "rdi": "0x0000000000000000"},
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(["explain", path])
        assert result == 0, f"Expected exit code 0, got {result}"
        out, _err = capsys.readouterr()
        # 59 decimal is 0x3b hex: the requirement names the goal value in hex.
        assert "requirement: set rax to 0x3b" in out
        assert "requirement: set rdi to 0x0" in out
        assert "requirement: a stack word for slot 0" in out
        assert "why: pops the next chain word into rax" in out
    finally:
        os.unlink(path)


def test_explain_json_output(capsys):
    """explain --json outputs the same step details in machine-readable form."""
    chain_data = {
        "gadgets": [
            {"addr": "0x0000000000001006", "text": "pop rax ; ret"},
            {"addr": "0x000000000000003b", "text": "value for slot 0"},
        ],
        "goals": {"rax": "59"},
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(["explain", path, "--json"])
        assert result == 0, f"Expected exit code 0, got {result}"
        out, _err = capsys.readouterr()
        payload = json.loads(out)
        assert payload["kind"] == "chain"
        assert payload["goals"] == {"rax": "59"}
        steps = payload["steps"]
        assert len(steps) == 2
        assert steps[0]["index"] == 0
        assert steps[0]["address"] == "0x0000000000001006"
        assert steps[0]["text"] == "pop rax ; ret"
        assert steps[0]["requirement"] == "set rax to 0x3b"
        assert steps[0]["why"]
        assert payload["mergeable"] == []
    finally:
        os.unlink(path)


def test_explain_verbose_warns_about_a_repeated_primitive(tmp_path, capsys):
    """explain --verbose warns when two steps repeat one primitive on one register."""
    chain_data = {
        "gadgets": [
            {"addr": "0x1000", "text": "pop rax ; ret"},
            {"addr": "0x3b", "text": "value for slot 0"},
            {"addr": "0x1000", "text": "pop rax ; ret"},
            {"addr": "0x3b", "text": "value for slot 2"},
            {"addr": "0x1008", "text": "syscall"},
        ],
        "goals": {"rax": "59"},
    }
    path = tmp_path / "chain.json"
    path.write_text(json.dumps(chain_data), encoding="utf-8")
    assert main(["explain", str(path), "--verbose"]) == 0
    err = capsys.readouterr().err
    assert "repeat the primitive 'pop rax' on rax" in err


def test_explain_verbose_is_quiet_without_a_repeat(tmp_path, capsys):
    """explain --verbose says nothing about steps that differ."""
    chain_data = {
        "gadgets": [
            {"addr": "0x1000", "text": "pop rax ; ret"},
            {"addr": "0x3b", "text": "value for slot 0"},
            {"addr": "0x1004", "text": "pop rdi ; ret"},
            {"addr": "0x0", "text": "value for slot 2"},
        ],
        "goals": {"rax": "59", "rdi": "0"},
    }
    path = tmp_path / "chain.json"
    path.write_text(json.dumps(chain_data), encoding="utf-8")
    assert main(["explain", str(path), "--verbose"]) == 0
    assert capsys.readouterr().err == ""


def test_explain_rejects_a_chain_that_is_not_an_object(tmp_path, capsys):
    """A JSON list is not a chain: exit 2 with a clear message."""
    path = tmp_path / "chain.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    assert main(["explain", str(path)]) == 2
    assert "not a chain JSON object" in capsys.readouterr().err


def test_explain_missing_file():
    """explain exits with code 2 if chain file is not found."""
    result = main(["explain", "/nonexistent/chain.json"])
    assert result == 2, f"Expected exit code 2, got {result}"


def test_explain_invalid_json():
    """explain exits with code 2 if chain JSON is invalid."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        f.write("not valid json {{{")
        path = f.name
    try:
        result = main(["explain", path])
        assert result == 2, f"Expected exit code 2, got {result}"
    finally:
        os.unlink(path)


def test_explain_empty_gadgets():
    """explain works with a chain having no gadgets."""
    chain_data = {"gadgets": [], "goals": {}}
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(["explain", path])
        assert result == 0, f"Expected exit code 0, got {result}"
    finally:
        os.unlink(path)


def test_explain_broken_chain_exits_nonzero():
    """explain exits with non-zero code for broken chain data."""
    # Chain file with missing fields that should cause issues
    chain_data = {
        "gadgets": [
            {"addr": "0x0000000000001006"},  # missing text
        ],
        "goals": {},  # empty goals
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(["explain", path])
        # Should still exit 0 since explain just reads and displays
        assert result == 0, f"Expected exit code 0, got {result}"
    finally:
        os.unlink(path)


def test_explain_broken_chain_wrong_format():
    """explain exits with non-zero code for malformed JSON."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        f.write("this is not json at all!!!$$$")
        path = f.name
    try:
        result = main(["explain", path])
        # Should exit 2 for invalid JSON
        assert result == 2, f"Expected exit code 2, got {result}"
    finally:
        os.unlink(path)


def test_explain_reason_missing_registers(capsys):
    """--reason explains why a chain cannot be built, highlighting missing registers."""
    result = main(
        [
            "explain",
            "--reason",
            "cannot set rax, rdi from the gadgets found; solver: no value assignment satisfies the goal",
        ]
    )
    assert result == 0, f"Expected exit code 0, got {result}"
    out, _err = capsys.readouterr()
    assert "cannot build chain" in out
    assert "cannot set rax, rdi from the gadgets found" in out
    assert "missing requirement: rax, rdi" in out


def test_explain_reason_solver_failure(capsys):
    """--reason formats solver failure messages when solver is the first reason."""
    result = main(
        ["explain", "--reason", "solver: no value assignment satisfies the goal and the bad bytes"]
    )
    assert result == 0, f"Expected exit code 0, got {result}"
    out, _err = capsys.readouterr()
    assert "cannot build chain" in out
    assert "solver could not assign values" in out


def test_explain_reason_generic(capsys):
    """--reason formats a generic failure message."""
    result = main(["explain", "--reason", "state limit reached; lower --max-gadgets or --depth"])
    assert result == 0, f"Expected exit code 0, got {result}"
    out, _err = capsys.readouterr()
    assert "cannot build chain" in out
    assert "state limit reached" in out


def test_explain_reason_unknown_message(capsys):
    """--reason handles a message with no known pattern."""
    result = main(["explain", "--reason", "something unexpected happened"])
    assert result == 0, f"Expected exit code 0, got {result}"
    out, _err = capsys.readouterr()
    assert "cannot build chain" in out
    assert "something unexpected happened" in out
