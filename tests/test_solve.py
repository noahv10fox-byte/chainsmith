"""Unit tests for chainsmith.solve module.

Tests the synthesis and solving components without needing
a real emulator or binary.
"""

from chainsmith.solve import Chain, Goal, synthesise


def test_goal_creation():
    """Goal can be created with register constraints via regs dict."""
    goal = Goal(regs={"rax": 59, "rdi": 0})
    assert goal.regs["rax"] == 59


def test_goal_defaults():
    """Goal has default values for unspecified registers."""
    goal = Goal(regs={})
    assert goal.regs == {}


def test_chain_creation():
    """Chain can be created with basic fields.
    chain.size = len(self.words) * 8, so 2 words = 16 bits
    """
    chain = Chain(base=0, words=[1, 2], gadgets=[], data=b"", data_base=0, goal=Goal(regs={}))
    assert chain.size == 16


def test_chain_with_goal():
    """Chain can be created with goal information."""
    goal = Goal(regs={"rax": 59})
    chain = Chain(base=0, words=[], gadgets=[], data=b"", data_base=0, goal=goal)
    assert chain.goal is not None


def test_synthesise_no_solution():
    """synthesise returns None when no chain satisfies the goal."""
    gadgets = []
    goal = Goal(regs={"rax": 0x100})  # impossible high value
    chain, _message = synthesise(gadgets, goal, max_gadgets=4, base=0x400000)
    assert chain is None


def test_synthesise_with_empty_gadgets():
    """synthesise handles empty gadget list."""
    goal = Goal(regs={"rax": 59})
    chain, _message = synthesise([], goal, max_gadgets=4, base=0x400000)
    assert chain is None


def test_chain_has_required_fields():
    """Chain stores all required fields correctly."""
    goal = Goal(regs={"rax": 59})
    # 2 words so size = 16
    chain = Chain(
        base=0x400000,
        words=[0xDEADBEEF, 0xCAFEBABE],
        gadgets=[],
        data=b"\x90\x90",
        data_base=0,
        goal=goal,
    )
    assert chain.base == 0x400000
    assert chain.words == [0xDEADBEEF, 0xCAFEBABE]
    assert chain.gadgets == []
    assert chain.data == b"\x90\x90"
    assert chain.data_base == 0
    assert chain.goal is not None
    assert chain.size == 16  # 2 words * 8 bits = 16


def test_synthesise_impossible_goal():
    """synthesise returns None for impossible goal with no gadgets."""
    gadgets = []
    goal = Goal(regs={"rax": 0xFFFFFFFFFFFFFFFF})  # max value
    chain, _message = synthesise(gadgets, goal, max_gadgets=4, base=0x400000)
    assert chain is None


def test_synthesise_with_goal_defaults():
    """synthesise works with goal having default register values."""
    gadgets = []
    goal = Goal(regs={})
    chain, _message = synthesise(gadgets, goal, max_gadgets=4, base=0x400000)
    assert chain is None


def test_load_raw_binary():
    """load raises LoadError for raw binary bytes (no ELF/PE magic)."""
    import tempfile

    from chainsmith.loader import LoadError, load

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(b"\x90\x90\x90\x90")  # NOP sled
        path = f.name
    try:
        load(path)
        raise AssertionError("Should have raised LoadError")
    except LoadError:
        pass  # expected for raw bytes without ELF/PE magic


def test_load_empty_file():
    """LoadError raised for empty file."""
    import tempfile

    from chainsmith.loader import LoadError, load

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        pass  # empty file
        path = f.name
    try:
        load(path)
        raise AssertionError("Should have raised LoadError")
    except LoadError:
        pass  # expected


def test_load_unknown_format():
    """LoadError raised for unknown format."""
    import tempfile

    from chainsmith.loader import LoadError, load

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(b"GARBAGE data here")
        path = f.name
    try:
        load(path)
        raise AssertionError("Should have raised LoadError")
    except LoadError:
        pass  # expected


def test_binary_creation():
    """Binary can be created with basic fields."""
    from chainsmith.loader import Binary, Segment

    seg = Segment(vaddr=0x1000, offset=0, size=4)
    binary = Binary("raw", "x86_64", [seg], data=b"\x90\x90\x90\x90")
    assert binary.fmt == "raw"
    assert len(binary.segments) == 1


def test_segment_creation():
    """Segment can be created with basic fields."""
    from chainsmith.loader import Segment

    seg = Segment(vaddr=0x1000, offset=0, size=16)
    assert seg.vaddr == 0x1000
    assert seg.offset == 0
    assert seg.size == 16


def test_load_nonexistent_file():
    """LoadError raised when file does not exist."""
    from chainsmith.loader import LoadError, load

    try:
        load("/nonexistent/path/binary.bin")
        raise AssertionError("Should have raised LoadError")
    except LoadError:
        pass  # expected


def test_load_invalid_elf():
    """LoadError raised for file that is not valid ELF/PE/raw."""
    import tempfile

    from chainsmith.loader import LoadError, load

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(b"MZ" + b"\x00" * 100)  # PE header start but invalid
        path = f.name
    try:
        load(path)
        raise AssertionError("Should have raised LoadError")
    except LoadError:
        pass  # expected for invalid format


def test_binary_has_correct_attributes():
    """Binary created with correct attributes."""
    from chainsmith.loader import Binary, Segment

    seg = Segment(vaddr=0x2000, offset=0, size=32)
    binary = Binary("elf", "x86_64", [seg], data=b"\x90" * 32)
    assert binary.fmt == "elf"
    assert binary.segments[0].vaddr == 0x2000
    assert len(binary.segments) == 1


def test_effect_writes_property():
    """Effect.writes returns the set of registers written by steps."""
    from chainsmith.model import Effect

    effect = Effect(
        steps=[
            ("pop", "rax", ("reg", "rsp"), None),
            ("set", "rbx", ("const", 0x41), None),
            ("swap", "rax", "rdx", None),
        ],
        pops=0,
        stack_delta=0,
        terminator="ret",
        jump=None,
        ok=True,
    )
    assert effect.writes == {"rax", "rbx", "rdx"}


def test_effect_reads_property():
    """Effect.reads returns registers read but not written."""
    from chainsmith.model import Effect

    effect = Effect(
        steps=[
            ("set", "rax", ("reg", "rsp"), None),  # writes rax, reads rsp
            ("set", "rbx", ("add", ("reg", "rsi"), ("const", 1)), None),  # writes rbx, reads rsi
        ],
        pops=0,
        stack_delta=0,
        terminator="ret",
        jump=None,
        ok=True,
    )
    assert effect.writes == {"rax", "rbx"}
    reads = effect.reads
    assert "rsp" in reads
    assert "rsi" in reads
    assert "rax" not in reads  # written, not read
    assert "rbx" not in reads


def test_effect_writes_empty():
    """Effect.writes is empty when there are no set/pop/swap steps."""
    from chainsmith.model import Effect

    effect = Effect(steps=[], pops=0, stack_delta=0, terminator="ret", jump=None, ok=True)
    assert effect.writes == set()


def test_useless_constant():
    """_useless_constant: gadget writes wrong constant to a goal register."""
    from chainsmith.model import Effect
    from chainsmith.solve import Goal, _useless_constant

    goal = Goal(regs={"rax": 0x3B})
    gadget_effect = Effect(
        steps=[
            ("set", "rax", ("const", 0x10), None),
        ],
        pops=0,
        stack_delta=0,
        terminator="ret",
        jump=None,
        ok=True,
    )

    # Create a simple gadget-like object
    class FakeGadget:
        effect = gadget_effect

    gadget = FakeGadget()
    assert _useless_constant(gadget, goal) is True


def test_useless_constant_not_useless():
    """_useless_constant: gadget writes correct constant, not useless."""
    from chainsmith.model import Effect
    from chainsmith.solve import Goal, _useless_constant

    goal = Goal(regs={"rax": 0x10})
    gadget_effect = Effect(
        steps=[
            ("set", "rax", ("const", 0x10), None),
        ],
        pops=0,
        stack_delta=0,
        terminator="ret",
        jump=None,
        ok=True,
    )

    class FakeGadget:
        effect = gadget_effect

    gadget = FakeGadget()
    assert _useless_constant(gadget, goal) is False


def test_useless_constant_multi_write():
    """_useless_constant: gadget writes multiple registers, not useless."""
    from chainsmith.model import Effect
    from chainsmith.solve import Goal, _useless_constant

    goal = Goal(regs={"rax": 0x3B})
    gadget_effect = Effect(
        steps=[
            ("set", "rax", ("const", 0x10), None),
            ("set", "rbx", ("const", 0x20), None),
        ],
        pops=0,
        stack_delta=0,
        terminator="ret",
        jump=None,
        ok=True,
    )

    class FakeGadget:
        effect = gadget_effect

    gadget = FakeGadget()
    assert _useless_constant(gadget, goal) is False


def test_loses_progress():
    """_loses_progress: child same as parent, no progress lost."""
    from chainsmith.solve import _loses_progress

    parent = {"rax": 0x3B, "rbx": 0x20}
    child = {"rax": 0x3B, "rbx": 0x20}
    goals = {"rax"}
    original = {"rax": 0x10}
    assert _loses_progress(parent, child, goals, original) is False  # rax unchanged


def test_loses_progress_true():
    """_loses_progress: child reg differs from parent for a goal reg."""
    from chainsmith.solve import _loses_progress

    parent = {"rax": 0x10, "rbx": 0x20}
    child = {"rax": 0x99, "rbx": 0x20}
    goals = {"rax"}
    original = {"rax": 0x10}
    # rax was 0x10 in parent, now 0x99 in child
    assert _loses_progress(parent, child, goals, original) is True


def test_z3_error_unsupported_kind():
    """_z3 raises ValueError for unsupported expression kinds."""
    from chainsmith.solve import _z3

    try:
        _z3(("unknown_kind",), {})
        raise AssertionError("Should have raised ValueError")
    except ValueError as e:
        assert "cannot encode" in str(e)
