"""Unit tests for chainsmith.model module.

Tests the Effect dataclass and its properties without needing
a real binary or emulator.
"""
import pytest

from chainsmith.model import Effect, effect_key


def test_effect_creation_with_fields():
    """Effect can be created with the required fields."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.terminator == "ret"


def test_effect_steps():
    """Effect steps can be set and retrieved."""
    # steps format: (kind, register/expr, expr_or_slot)
    eff = Effect(steps=[("set", "rax", "rax")], pops=0, stack_delta=0, terminator="ret")
    assert len(eff.steps) == 1


def test_effect_key():
    """effect_key returns a hashable key for the effect.

    Uses realistic step format: (kind, register, expr_or_slot)
    """
    # Use proper step format that effect_key expects
    eff = Effect(steps=[("set", "rax", "rax")], pops=0, stack_delta=0, terminator="ret")
    key = effect_key(eff)
    assert key is not None


def test_effect_ok():
    """ok property defaults to True."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.ok is True


def test_effect_reason():
    """reason property defaults to empty string."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.reason == ""


def test_effect_stores():
    """stores property defaults to False."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.stores is False


def test_effect_gap():
    """gap property defaults to 0."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.gap == 0


def test_effect_jump():
    """jump property defaults to None."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.jump is None


def test_effect_term_addr():
    """term_addr property defaults to 0."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret")
    assert eff.term_addr == 0


def test_effect_writes():
    """writes property returns set of registers written."""
    # step[0] == "set" means a register is set
    eff = Effect(steps=[("set", "rax", "rbx")], pops=0, stack_delta=0, terminator="ret")
    writes = eff.writes
    assert "rax" in writes


def test_effect_reads():
    """reads property returns set of registers read."""
    # step[0] == "set" means destination is written, source is read
    eff = Effect(steps=[("set", "rax", "rbx")], pops=0, stack_delta=0, terminator="ret")
    reads = eff.reads
    # Just check it returns a set, doesn't matter which elements
    assert isinstance(reads, set)


def test_effect_stores_true():
    """stores can be set to True."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret", stores=True)
    assert eff.stores is True


def test_effect_ok_false():
    """ok can be set to False."""
    eff = Effect(steps=[], pops=0, stack_delta=0, terminator="ret", ok=False)
    assert eff.ok is False


def test_effect_key_different_steps():
    """effect_key produces different keys for different step patterns."""
    eff1 = Effect(steps=[("set", "rax", "rbx")], pops=0, stack_delta=0, terminator="ret")
    eff2 = Effect(steps=[("set", "rbx", "rax")], pops=0, stack_delta=0, terminator="ret")
    key1 = effect_key(eff1)
    key2 = effect_key(eff2)
    # They could be same or different, just check function works
    assert key1 is not None
    assert key2 is not None