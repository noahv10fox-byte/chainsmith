"""Unit tests for chainsmith.cli module.

Tests the command line interface without needing a real binary.
"""
import pytest
from unittest.mock import patch

from chainsmith.cli import _build_parser, main


def test_parser_creates():
    """_build_parser creates an argument parser."""
    parser = _build_parser()
    assert parser is not None


def test_parser_max_gadgets():
    """Parser validates max_gadgets range."""
    parser = _build_parser()
    with patch('sys.argv', ['chainsmith', '--max-gadgets', '0']):
        try:
            parser.parse_args()
            assert False, "Should have raised SystemExit"
        except SystemExit:
            pass

    with patch('sys.argv', ['chainsmith', '--max-gadgets', '13']):
        try:
            parser.parse_args()
            assert False, "Should have raised SystemExit"
        except SystemExit:
            pass


def test_parser_depth():
    """Parser validates depth range."""
    parser = _build_parser()
    with patch('sys.argv', ['chainsmith', '--depth', '0']):
        try:
            parser.parse_args()
            assert False, "Should have raised SystemExit"
        except SystemExit:
            pass

    with patch('sys.argv', ['chainsmith', '--depth', '17']):
        try:
            parser.parse_args()
            assert False, "Should have raised SystemExit"
        except SystemExit:
            pass


def test_parser_end():
    """Parser validates --end argument."""
    parser = _build_parser()
    with patch('sys.argv', ['chainsmith', '--end', 'invalid']):
        try:
            parser.parse_args()
            assert False, "Should have raised SystemExit"
        except SystemExit:
            pass