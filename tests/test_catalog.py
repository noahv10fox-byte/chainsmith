"""Tests for the chain catalogue and the recipe explain command."""

import json

from chainsmith.catalog import ANY, CATALOG, get_recipe, match, recipe_ids
from chainsmith.cli import main


def test_every_recipe_is_well_formed():
    """Each recipe has its own id, a summary and at least one step."""
    for key, recipe in CATALOG.items():
        assert recipe.id == key
        assert recipe.summary
        assert recipe.steps
        for step in recipe.steps:
            assert step.gadget and step.need and step.why


def test_recipe_ids_are_sorted():
    ids = recipe_ids()
    assert ids == sorted(ids)
    assert "execve" in ids


def test_new_recipes_are_in_the_catalogue():
    """v0.5.0 adds mprotect and exit."""
    assert get_recipe("mprotect") is not None
    assert get_recipe("exit") is not None


def test_get_recipe_unknown_returns_none():
    assert get_recipe("nope") is None


def test_explain_a_recipe_step_by_step(capsys):
    """explain <id> shows the requirement and the reason of every step."""
    assert main(["explain", "execve"]) == 0
    out = capsys.readouterr().out
    assert "explain chain recipe execve" in out
    assert "Requirements: rax=0x3b" in out
    assert "pop rdi ; ret" in out
    assert "requirement: rdi must point to the '/bin/sh' string" in out
    assert "why: pop rdi takes the address from the next chain word" in out


def test_explain_a_recipe_json_has_the_same_content(capsys):
    """explain --json prints the steps, their requirement and their reason."""
    assert main(["explain", "write", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "recipe"
    assert payload["id"] == "write"
    assert payload["requires"]["rax"] == "0x1"
    assert payload["end"] == "syscall"
    assert len(payload["steps"]) == 5
    first = payload["steps"][0]
    assert first["gadget"] == "pop rax ; ret"
    assert first["requirement"]
    assert first["why"]


def test_unknown_id_exits_two_and_lists_the_ids(capsys):
    """An id that is not in the catalogue exits 2 and shows the valid ids."""
    assert main(["explain", "no-such-chain"]) == 2
    err = capsys.readouterr().err
    assert "no chain recipe or chain file named: no-such-chain" in err
    assert "valid ids:" in err
    for recipe_id in recipe_ids():
        assert recipe_id in err


def test_explain_without_a_target_exits_two(capsys):
    """explain with no argument exits 2 and lists the ids."""
    assert main(["explain"]) == 2
    err = capsys.readouterr().err
    assert "valid ids:" in err


def test_mprotect_fires_on_a_matching_chain():
    """The new mprotect recipe fires on a chain that meets its requirements."""
    chain = {
        "goals": {"rax": "0xa", "rdi": "0x600000", "rsi": "0x1000", "rdx": "0x7"},
        "end": "syscall",
    }
    result = match(get_recipe("mprotect"), chain)
    assert result.fires
    assert result.missing == ()


def test_mprotect_does_not_fire_with_the_wrong_number():
    """A chain with rax = 0x3b does not fire mprotect."""
    chain = {
        "goals": {"rax": "0x3b", "rdi": "0x600000", "rsi": "0x1000", "rdx": "0x7"},
    }
    result = match(get_recipe("mprotect"), chain)
    assert not result.fires
    assert "rax is 0x3b (needs 0xa)" in result.missing


def test_exit_fires_on_a_matching_chain():
    """The new exit recipe fires on a chain that sets rax = 0x3c and rdi = 0."""
    chain = {"goals": {"rax": "60", "rdi": "0"}, "end": "syscall"}
    assert match(get_recipe("exit"), chain).fires


def test_exit_does_not_fire_on_a_register_branch():
    """A chain that ends on a register branch does not fire exit."""
    chain = {"goals": {"rax": "0x3c", "rdi": "0"}, "end": "jmp"}
    result = match(get_recipe("exit"), chain)
    assert not result.fires
    assert "the chain ends in jmp (needs syscall)" in result.missing


def test_a_missing_register_is_reported():
    """A chain that never sets rdi misses the execve requirement."""
    chain = {"goals": {"rax": "0x3b", "rdi": "0x600000", "rsi": "0", "rdx": "0"}}
    assert match(get_recipe("execve"), chain).fires
    result = match(get_recipe("execve"), {"goals": {"rax": "0x3b"}})
    assert not result.fires
    assert any(item.startswith("rsi is not set") for item in result.missing)


def test_explain_a_recipe_with_a_chain_that_fires(tmp_path, capsys):
    """explain <id> --chain says that the chain meets every requirement."""
    path = tmp_path / "chain.json"
    path.write_text(
        json.dumps({"goals": {"rax": "0x3b", "rdi": "0x700000", "rsi": "0", "rdx": "0"}}),
        encoding="utf-8",
    )
    assert main(["explain", "execve", "--chain", str(path)]) == 0
    out = capsys.readouterr().out
    assert "fires execve: every requirement is met" in out


def test_explain_a_recipe_with_a_chain_that_misses(tmp_path, capsys):
    """explain <id> --chain lists the requirements the chain misses."""
    path = tmp_path / "chain.json"
    path.write_text(
        json.dumps({"goals": {"rax": "0x1", "rdi": "0x700000", "rsi": "0", "rdx": "0"}}),
        encoding="utf-8",
    )
    assert main(["explain", "execve", "--chain", str(path)]) == 0
    out = capsys.readouterr().out
    assert "does not fire execve: rax is 0x1 (needs 0x3b)" in out


def test_explain_a_recipe_with_json_and_a_chain(tmp_path, capsys):
    """The JSON output carries the match result."""
    path = tmp_path / "chain.json"
    path.write_text(json.dumps({"goals": {"rax": "0x3c", "rdi": "0"}}), encoding="utf-8")
    assert main(["explain", "exit", "--chain", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["chain"]["fires"] is True
    assert payload["chain"]["missing"] == []


def test_explain_a_recipe_with_a_missing_chain_file(tmp_path, capsys):
    """A chain file that does not exist exits 2."""
    assert main(["explain", "execve", "--chain", str(tmp_path / "nope.json")]) == 2
    assert "chain file not found" in capsys.readouterr().err


def test_any_accepts_every_pointer():
    """A pointer requirement accepts any value, including a data pointer."""
    chain = {"goals": {"rax": "0x1", "rdi": "1", "rsi": "data", "rdx": "0x10"}}
    assert CATALOG["write"].requires["rsi"] == ANY
    assert match(get_recipe("write"), chain).fires
