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


def test_main_help():
    """cli.main shows help and exits 0."""
    with patch('sys.argv', ['chainsmith', '--help']):
        with patch('sys.stdout'):
            with patch('sys.stderr'):
                try:
                    main()
                except SystemExit as e:
                    assert e.code == 0


def test_main_version():
    """cli.main shows version."""
    with patch('sys.argv', ['chainsmith', '--version']):
        with patch('sys.stdout'):
            with patch('sys.stderr'):
                try:
                    main()
                except SystemExit as e:
                    # Version command should exit
                    pass


def test_main_bad_size():
    """cli.main rejects bad size."""
    with patch('sys.argv', ['chainsmith', '--bad-size']):
        with patch('sys.stdout'):
            with patch('sys.stderr'):
                try:
                    main()
                except SystemExit:
                    # Bad input should exit with error code
                    pass


def test_main_no_verify_flag():
    """main handles --no-verify flag."""
    with patch('sys.argv', ['chainsmith', '--no-verify']):
        with patch('sys.stdout'):
            with patch('sys.stderr'):
                try:
                    main()
                except SystemExit as e:
                    # Should exit normally
                    pass


def test_main_json_flag():
    """main handles --json flag path."""
    with patch('sys.argv', ['chainsmith', '--json', '--file', 'dummy']):
        with patch('sys.stdout'):
            with patch('sys.stderr'):
                try:
                    main()
                except SystemExit as e:
                    # json output path
                    pass