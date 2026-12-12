"""Tests for the duplicate primitive check."""

from chainsmith.analysis import duplicate_primitives, primitive_of


def test_primitive_of_reads_the_first_instruction():
    assert primitive_of("pop rax ; ret") == ("pop", "rax")
    assert primitive_of("add rax, 4 ; ret") == ("add", "rax")


def test_primitive_of_ignores_words_and_terminators():
    assert primitive_of("value for slot 0") is None
    assert primitive_of("syscall") is None
    assert primitive_of("nop ; ret") is None
    assert primitive_of("") is None


def test_one_primitive_repeated_on_one_register_is_found():
    """pop rax twice: the second pop overwrites the first, so it is dead work."""
    found = duplicate_primitives(["pop rax ; ret", "pop rax ; ret", "syscall"])
    assert len(found) == 1
    assert (found[0].first, found[0].second) == (0, 1)
    assert found[0].primitive == "pop rax"
    assert found[0].words_saved == 2
    assert "steps 0 and 1 repeat the primitive 'pop rax' on rax" in found[0].warning()


def test_value_words_do_not_break_a_repeat():
    """The word between the two pops is still part of the repeated pair."""
    found = duplicate_primitives(
        ["pop rax ; ret", "value for slot 0", "pop rax ; ret", "value for slot 2"]
    )
    assert len(found) == 1
    assert found[0].first == 0
    assert found[0].second == 2


def test_two_accumulations_on_one_register_are_found():
    """add rax twice adds up into one step."""
    found = duplicate_primitives(["add rax, 4 ; ret", "add rax, 8 ; ret"])
    assert len(found) == 1
    assert found[0].words_saved == 1


def test_different_registers_are_not_a_repeat():
    """No warning when the two steps write different registers."""
    assert duplicate_primitives(["pop rax ; ret", "pop rdi ; ret"]) == []


def test_different_primitives_are_not_a_repeat():
    """No warning when the two steps use different operations."""
    assert duplicate_primitives(["pop rax ; ret", "add rax, 1 ; ret"]) == []


def test_a_step_in_between_ends_the_pair():
    """pop rax, pop rdi, pop rax: the pops are not adjacent."""
    assert duplicate_primitives(["pop rax ; ret", "pop rdi ; ret", "pop rax ; ret"]) == []


def test_an_empty_chain_has_no_duplicates():
    assert duplicate_primitives([]) == []
