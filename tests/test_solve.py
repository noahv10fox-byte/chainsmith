"""Unit tests for chainsmith.solve module.

Tests the synthesis and solving components without needing
a real emulator or binary.
"""
import pytest

from chainsmith.solve import Goal, Chain, Solver


def test_goal_creation():
    """Goal can be created with register constraints via regs dict."""
    goal = Goal(regs={"rax": 59, "rdi": 0})
    assert goal.regs["rax"] == 59


def test_goal_defaults():
    """Goal has default values for unspecified registers."""
    goal = Goal(regs={})
    assert goal.regs == {}


def test_chain_creation():
    """Chain can be created with basic fields."""
    # chain.size = len(self.words) * 8, so 2 words = 16 bits
    chain = Chain(base=0, words=[1, 2], gadgets=[], data=b'', data_base=0, goal=Goal(regs={}))
    assert chain.size == 16


def test_chain_with_goal():
    """Chain can be created with goal information."""
    goal = Goal(regs={"rax": 59})
    chain = Chain(base=0, words=[], gadgets=[], data=b'', data_base=0, goal=goal)
    assert chain.goal is not None


def test_solver_initialization():
    """Solver can be initialized."""
    solver = Solver()
    assert solver is not None