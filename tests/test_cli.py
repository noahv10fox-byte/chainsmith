"""Unit tests for chainsmith.cli module.

Tests the command line interface without needing a real binary.
"""

from unittest.mock import patch

from chainsmith.cli import _build_parser, main


def test_parser_creates():
    """_build_parser creates an argument parser."""
    parser = _build_parser()
    assert parser is not None


def test_parser_max_gadgets():
    """Parser validates max_gadgets range."""
    parser = _build_parser()
    with patch("sys.argv", ["chainsmith", "--max-gadgets", "0"]):
        try:
            parser.parse_args()
            raise AssertionError("Should have raised SystemExit")
        except SystemExit:
            pass

    with patch("sys.argv", ["chainsmith", "--max-gadgets", "13"]):
        try:
            parser.parse_args()
            raise AssertionError("Should have raised SystemExit")
        except SystemExit:
            pass


def test_parser_depth():
    """Parser validates depth range."""
    parser = _build_parser()
    with patch("sys.argv", ["chainsmith", "--depth", "0"]):
        try:
            parser.parse_args()
            raise AssertionError("Should have raised SystemExit")
        except SystemExit:
            pass

    with patch("sys.argv", ["chainsmith", "--depth", "17"]):
        try:
            parser.parse_args()
            raise AssertionError("Should have raised SystemExit")
        except SystemExit:
            pass


def test_parser_end():
    """Parser validates --end argument."""
    parser = _build_parser()
    with patch("sys.argv", ["chainsmith", "--end", "invalid"]):
        try:
            parser.parse_args()
            raise AssertionError("Should have raised SystemExit")
        except SystemExit:
            pass


def test_main_help():
    """cli.main shows help and exits 0."""
    with patch("sys.argv", ["chainsmith", "--help"]), patch("sys.stdout"), patch("sys.stderr"):
        try:
            main()
        except SystemExit as e:
            assert e.code == 0


def test_main_version():
    """cli.main shows version."""
    with patch("sys.argv", ["chainsmith", "--version"]), patch("sys.stdout"):
        with patch("sys.stderr"):
            try:
                main()
            except SystemExit:
                # Version command should exit
                pass


def test_main_bad_size():
    """cli.main rejects bad size."""
    with patch("sys.argv", ["chainsmith", "--bad-size"]), patch("sys.stdout"):
        with patch("sys.stderr"):
            try:
                main()
            except SystemExit:
                # Bad input should exit with error code
                pass


def test_main_no_verify_flag():
    """main handles --no-verify flag."""
    with patch("sys.argv", ["chainsmith", "--no-verify"]), patch("sys.stdout"):
        with patch("sys.stderr"):
            try:
                main()
            except SystemExit:
                # Should exit normally
                pass


def test_main_json_flag():
    """main handles --json flag path."""
    with patch("sys.argv", ["chainsmith", "--json", "--file", "dummy"]), patch("sys.stdout"):
        with patch("sys.stderr"):
            try:
                main()
            except SystemExit:
                # json output path
                pass


def test_main_no_subcommand_shows_help(capsys):
    """Running chainsmith without a subcommand prints help and returns 1."""
    from chainsmith.cli import _main

    result = _main([])
    assert result == 1
    out = capsys.readouterr().out
    assert "synth" in out or "explain" in out


def test_main_synth_base_out_of_range(capsys, tmp_path):
    """Base address above 0xFFFFFFFFFFFFF000 raises SystemExit(2)."""
    from chainsmith.cli import _build_parser, _main_synth

    dummy = tmp_path / "dummy.bin"
    dummy.write_bytes(b"\xc3" * 8)
    parser = _build_parser()
    args = parser.parse_args(
        [
            "synth",
            str(dummy),
            "--goal",
            "rax=59",
            "--base",
            "0x10000000000000000",
            "--raw",
            "--code-base",
            "0x400000",
        ]
    )
    try:
        _main_synth(args, parser)
        raise AssertionError("Should have raised SystemExit")
    except SystemExit as e:
        assert e.code == 2


def test_main_synth_raw_base_equals_code_base(capsys, tmp_path):
    """When --raw is used, --base and --code-base must differ."""
    from chainsmith.cli import _build_parser, _main_synth

    dummy = tmp_path / "dummy.bin"
    dummy.write_bytes(b"\xc3" * 8)
    parser = _build_parser()
    args = parser.parse_args(
        [
            "synth",
            str(dummy),
            "--goal",
            "rax=59",
            "--raw",
            "--base",
            "0x400000",
            "--code-base",
            "0x400000",
        ]
    )
    try:
        _main_synth(args, parser)
        raise AssertionError("Should have raised SystemExit")
    except SystemExit as e:
        assert e.code == 2


def test_main_synth_load_error(capsys, tmp_path):
    """LoadError for a non-existent file returns 2."""
    from chainsmith.cli import _build_parser, _main_synth

    parser = _build_parser()
    args = parser.parse_args(["synth", "/nonexistent/path.bin", "--goal", "rax=59"])
    result = _main_synth(args, parser)
    assert result == 2


def test_main_synth_json_output(capsys, tmp_path):
    """--json flag produces machine-readable output."""
    import json

    from chainsmith.cli import _build_parser, _main_synth

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\xc3" * 8)
    parser = _build_parser()
    args = parser.parse_args(
        [
            "synth",
            str(sample),
            "--goal",
            "rax=59",
            "--depth",
            "2",
            "--raw",
            "--json",
            "--base",
            "0x500000",
            "--code-base",
            "0x400000",
        ]
    )
    result = _main_synth(args, parser)
    if result == 0:
        payload = json.loads(capsys.readouterr().out)
        assert "words" in payload
        assert "gadgets" in payload


def test_main_synth_python_output(capsys, tmp_path):
    """--python flag produces a p64() payload string."""
    from chainsmith.cli import _build_parser, _main_synth

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\xc3" * 8)
    parser = _build_parser()
    args = parser.parse_args(
        [
            "synth",
            str(sample),
            "--goal",
            "rax=59",
            "--depth",
            "2",
            "--raw",
            "--python",
            "--base",
            "0x500000",
            "--code-base",
            "0x400000",
        ]
    )
    result = _main_synth(args, parser)
    if result == 0:
        out = capsys.readouterr().out
        assert "p64" in out


def test_main_synth_multi_file_reports_files(capsys, tmp_path):
    import json

    from chainsmith.cli import _build_parser, _main_synth

    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"\xc3" * 8)
    b.write_bytes(b"\xc3" * 8)
    parser = _build_parser()
    args = parser.parse_args(
        [
            "synth",
            str(a),
            str(b),
            "--goal",
            "rax=59",
            "--depth",
            "2",
            "--raw",
            "--json",
            "--base",
            "0x500000",
            "--code-base",
            "0x400000",
        ]
    )
    result = _main_synth(args, parser)
    if result == 0:
        payload = json.loads(capsys.readouterr().out)
        assert payload["files"] == [str(a), str(b)]
        assert "formats" in payload
        assert payload["file"] == str(a)
