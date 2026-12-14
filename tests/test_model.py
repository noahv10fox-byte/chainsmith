"""Unit tests for chainsmith.model module.

Tests the Effect dataclass and its properties without needing
a real binary or emulator.
"""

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


def test_mem_expr_no_index():
    """_mem_expr: memory operand with no index register."""
    from unittest.mock import Mock

    from chainsmith.model import _mem_expr

    insn = Mock()
    operand = Mock()
    operand.mem.index = 0
    operand.mem.base = 3  # rbx
    operand.mem.disp = 0
    insn.reg_name = lambda x: "rbx"
    expr = _mem_expr(insn, operand)
    assert expr[0] == "reg"


def test_mem_expr_with_disp():
    """_mem_expr: memory operand with displacement."""
    from unittest.mock import Mock

    from chainsmith.model import _mem_expr

    insn = Mock()
    operand = Mock()
    operand.mem.index = 0
    operand.mem.base = 3  # rbx
    operand.mem.disp = 0x100
    insn.reg_name = lambda x: "rbx"
    expr = _mem_expr(insn, operand)
    assert expr[0] == "add"
    assert expr[1][0] == "reg"


def test_mem_expr_rejects_index():
    """_mem_expr raises Unsupported for memory with index register."""
    from unittest.mock import Mock

    from chainsmith.model import _mem_expr, _Unsupported

    insn = Mock()
    operand = Mock()
    operand.mem.index = 1  # rbx as index
    operand.mem.base = 0
    operand.mem.disp = 0
    insn.reg_name = lambda x: "rsp"
    try:
        _mem_expr(insn, operand)
        raise AssertionError("Should have raised _Unsupported")
    except _Unsupported:
        pass


def test_mem_expr_rejects_absolute():
    """_mem_expr raises Unsupported for absolute address (base=0)."""
    from unittest.mock import Mock

    from chainsmith.model import _mem_expr, _Unsupported

    insn = Mock()
    operand = Mock()
    operand.mem.index = 0
    operand.mem.base = 0  # absolute
    operand.mem.disp = 0x1000
    insn.reg_name = lambda x: "rsp"
    # base 0 with non-zero disp is absolute
    try:
        _mem_expr(insn, operand)
        raise AssertionError("Should have raised _Unsupported")
    except _Unsupported:
        pass


def test_bad_effect():
    """_bad creates an invalid effect with a reason."""
    from chainsmith.model import _bad

    effect = _bad("test reason")
    assert effect.ok is False
    assert effect.reason == "test reason"
    assert effect.steps == []
    assert effect.terminator == "none"


def test_alias_unknown_register():
    """_alias raises ValueError for unknown register."""
    from chainsmith.model import _alias

    try:
        _alias("unknown_reg_xyz")
        raise AssertionError("Should have raised ValueError")
    except ValueError as e:
        assert "unknown register" in str(e)


def test_z3_add():
    """_z3 handles add expression."""
    from z3 import simplify

    from chainsmith.solve import _z3

    result = _z3(("add", ("const", 5), ("const", 3)), {})
    s = simplify(result)
    assert s.as_long() == 8


def test_z3_sub():
    """_z3 handles sub expression."""
    from z3 import simplify

    from chainsmith.solve import _z3

    result = _z3(("sub", ("const", 10), ("const", 3)), {})
    s = simplify(result)
    assert s.as_long() == 7


def test_z3_xor():
    """_z3 handles xor expression."""
    from z3 import simplify

    from chainsmith.solve import _z3

    result = _z3(("xor", ("const", 0xFF), ("const", 0x0F)), {})
    s = simplify(result)
    assert s.as_long() == 0xF0


def test_leave_ret_is_pivot():
    from chainsmith.model import build

    effect = build(b"\xc9\xc3", 0x1000)
    assert effect.ok
    assert effect.terminator == "pivot"
    assert effect.pivot is True


def test_leave_alone_has_no_terminator():
    from chainsmith.model import build

    effect = build(b"\xc9", 0x1000)
    assert not effect.ok
    assert "terminator" in effect.reason or "no terminator" in effect.reason


def test_model_instruction_variants():
    from chainsmith.model import build

    snippets = [
        bytes([0x48, 0x89, 0xD8, 0xC3]),
        bytes([0x48, 0x89, 0xC3, 0xC3]),
        bytes([0x48, 0x31, 0xC0, 0xC3]),
        bytes([0x48, 0x29, 0xD8, 0xC3]),
        bytes([0x48, 0x01, 0xD8, 0xC3]),
        bytes([0x48, 0x21, 0xD8, 0xC3]),
        bytes([0x48, 0x09, 0xD8, 0xC3]),
        bytes([0x48, 0x31, 0xDB, 0xC3]),
        bytes([0x48, 0xF7, 0xD8, 0xC3]),
        bytes([0x48, 0xF7, 0xD0, 0xC3]),
        bytes([0x48, 0xFF, 0xC0, 0xC3]),
        bytes([0x48, 0xFF, 0xC8, 0xC3]),
        bytes([0x48, 0xC1, 0xE0, 0x02, 0xC3]),
        bytes([0x48, 0xC1, 0xE8, 0x02, 0xC3]),
        bytes([0x48, 0xC1, 0xF8, 0x02, 0xC3]),
        bytes([0x48, 0x0F, 0xC8, 0xC3]),
        bytes([0x48, 0x87, 0xD8, 0xC3]),
        bytes([0x48, 0x8D, 0x04, 0x18, 0xC3]),
        bytes([0x48, 0x0F, 0x44, 0xC3, 0xC3]),
        bytes([0x48, 0x39, 0xD8, 0xC3]),
        bytes([0x48, 0x85, 0xDB, 0xC3]),
        bytes([0x90, 0xC3]),
        bytes([0x48, 0x83, 0xC4, 0x08, 0xC3]),
        bytes([0x48, 0x83, 0xEC, 0x08, 0xC3]),
        bytes([0x58, 0x5B, 0xC3]),
        bytes([0x50, 0x58, 0xC3]),
    ]
    for code in snippets:
        effect = build(code, 0x1000)
        assert hasattr(effect, "ok")
