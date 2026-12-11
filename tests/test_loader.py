"""Unit tests for chainsmith.loader module.

Tests binary loading and error handling without needing a real binary.
"""
import pytest
import tempfile
import os

from chainsmith.loader import load, LoadError, Binary, Segment


def test_load_raw_binary():
    """load raises LoadError for raw binary bytes (no ELF/PE magic)."""
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as f:
        f.write(b'\x90\x90\x90\x90')  # NOP sled
        path = f.name
    try:
        binary = load(path)
        assert False, "Should have raised LoadError"
    except LoadError:
        pass  # expected for raw bytes without ELF/PE magic


def test_load_empty_file():
    """LoadError raised for empty file."""
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as f:
        pass  # empty file
        path = f.name
    try:
        binary = load(path)
        assert False, "Should have raised LoadError"
    except LoadError:
        pass  # expected


def test_load_unknown_format():
    """LoadError raised for unknown format."""
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as f:
        f.write(b'GARBAGE data here')
        path = f.name
    try:
        binary = load(path)
        assert False, "Should have raised LoadError"
    except LoadError:
        pass  # expected


def test_binary_creation():
    """Binary can be created with basic fields."""
    seg = Segment(vaddr=0x1000, offset=0, size=4)
    binary = Binary("raw", "x86_64", [seg], data=b'\x90\x90\x90\x90')
    assert binary.fmt == "raw"
    assert len(binary.segments) == 1


def test_segment_creation():
    """Segment can be created with basic fields."""
    seg = Segment(vaddr=0x1000, offset=0, size=16)
    assert seg.vaddr == 0x1000
    assert seg.offset == 0
    assert seg.size == 16