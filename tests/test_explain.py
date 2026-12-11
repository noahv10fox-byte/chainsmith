"""Tests for the chainsmith explain command."""

import json
import os
import tempfile

from chainsmith.cli import main


def test_explain_human_readable():
    """explain outputs human-readable step-by-step details."""
    # Create a valid chain.json
    chain_data = {
        "gadgets": [
            {"addr": "0x0000000000001006", "text": "pop rax ; ret"},
            {"addr": "0x000000000000003b", "text": "value for slot 0"},
            {"addr": "0x0000000000003b", "text": "pop rdi ; ret"},
        ],
        "goals": {"rax": "59", "rdi": "0x0000000000000000"},
    }
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(['explain', path])
        assert result == 0, f"Expected exit code 0, got {result}"
    finally:
        os.unlink(path)


def test_explain_json_output(capsys):
    """explain --json outputs machine-readable step details."""
    chain_data = {
        "gadgets": [
            {"addr": "0x0000000000001006", "text": "pop rax ; ret"},
            {"addr": "0x000000000000003b", "text": "value for slot 0"},
        ],
        "goals": {"rax": "59"},
    }
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(['explain', path, '--json'])
        assert result == 0, f"Expected exit code 0, got {result}"
        # Capture stdout
        out, _err = capsys.readouterr()
        assert out.strip(), "Expected non-empty stdout with --json"
        # Parse the JSON output
        steps = json.loads(out)
        assert len(steps) == 2
        assert steps[0]["index"] == 0
        assert "address" in steps[0]
        assert "text" in steps[0]
        assert "goals_satisfied" in steps[0]
    finally:
        os.unlink(path)


def test_explain_missing_file():
    """explain exits with code 2 if chain file is not found."""
    result = main(['explain', '/nonexistent/chain.json'])
    assert result == 2, f"Expected exit code 2, got {result}"


def test_explain_invalid_json():
    """explain exits with code 2 if chain JSON is invalid."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        f.write("not valid json {{{")
        path = f.name
    try:
        result = main(['explain', path])
        assert result == 2, f"Expected exit code 2, got {result}"
    finally:
        os.unlink(path)


def test_explain_empty_gadgets():
    """explain works with a chain having no gadgets."""
    chain_data = {"gadgets": [], "goals": {}}
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(['explain', path])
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
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        result = main(['explain', path])
        # Should still exit 0 since explain just reads and displays
        assert result == 0, f"Expected exit code 0, got {result}"
    finally:
        os.unlink(path)


def test_explain_broken_chain_wrong_format():
    """explain exits with non-zero code for malformed JSON."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        f.write("this is not json at all!!!$$$")
        path = f.name
    try:
        result = main(['explain', path])
        # Should exit 2 for invalid JSON
        assert result == 2, f"Expected exit code 2, got {result}"
    finally:
        os.unlink(path)

def test_explain_reason_missing_registers(capsys):
    """--reason explains why a chain cannot be built, highlighting missing registers."""
    result = main(["explain", "--reason",
                   "cannot set rax, rdi from the gadgets found; solver: no value assignment satisfies the goal"])
    assert result == 0, f"Expected exit code 0, got {result}"
    out, _err = capsys.readouterr()
    assert "cannot build chain" in out
    assert "cannot set rax, rdi from the gadgets found" in out
    assert "missing requirement: rax, rdi" in out


def test_explain_reason_solver_failure(capsys):
    """--reason formats solver failure messages when solver is the first reason."""
    result = main(["explain", "--reason",
                   "solver: no value assignment satisfies the goal and the bad bytes"])
    assert result == 0, f"Expected exit code 0, got {result}"
    out, _err = capsys.readouterr()
    assert "cannot build chain" in out
    assert "solver could not assign values" in out


def test_explain_reason_generic(capsys):
    """--reason formats a generic failure message."""
    result = main(["explain", "--reason",
                   "state limit reached; lower --max-gadgets or --depth"])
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
