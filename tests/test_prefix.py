import json

from chainsmith.cli import main


def _blob(hexstr, tmp_path, name="pfx.bin"):
    p = tmp_path / name
    p.write_bytes(bytes.fromhex(hexstr))
    return str(p)


def _run(blob, tmp_path, capsys, extra=None):
    argv = [
        "synth",
        str(blob),
        "--raw",
        "--code-base",
        "0x400000",
        "--base",
        "0x500000",
        "--goal",
        "rax=1",
        "--max-gadgets",
        "2",
        "--json",
    ]
    if extra:
        argv.extend(extra)
    rc = main(argv)
    out = capsys.readouterr()
    return rc, out


def test_prefix_prepends_bytes(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--prefix", "deadbeef"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["prefix_hex"] == "deadbeef"
    assert payload["payload_hex"].startswith("deadbeef")
    assert payload["cost"]["total_bytes"] == 24 + 4


def test_prefix_default_none(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys)
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["prefix_hex"] is None
    assert payload["cost"]["total_bytes"] == 24


def test_prefix_with_spaces_and_commas(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--prefix", "de,ad be,ef"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["prefix_hex"] == "deadbeef"
    assert payload["payload_hex"].startswith("deadbeef")


def test_prefix_counts_in_max_bytes(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--max-bytes", "24", "--prefix", "deadbeef"])
    assert rc == 1
    assert "28 bytes, over --max-bytes 24" in out.err


def test_prefix_exact_max_bytes(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--max-bytes", "28", "--prefix", "deadbeef"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["max_bytes"] == 28
    assert payload["cost"]["total_bytes"] == 28


def test_prefix_with_pad_and_align(tmp_path, capsys):
    blob = _blob("c3" + "58c3" + "0f05", tmp_path)
    rc, out = _run(
        blob,
        tmp_path,
        capsys,
        ["--pad", "8", "--align", "--prefix", "ffff"],
    )
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["prefix_hex"] == "ffff"
    assert payload["payload_hex"].startswith("ffff" + "41" * 8)
    assert payload["cost"]["total_bytes"] == 2 + 8 + 8 + 24


def test_prefix_written_to_output_file(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    out_path = tmp_path / "out.bin"
    rc, _out = _run(blob, tmp_path, capsys, ["--prefix", "cafebabe", "--output", str(out_path)])
    assert rc == 0
    data = out_path.read_bytes()
    assert data.startswith(b"\xca\xfe\xba\xbe")
    assert len(data) == 24 + 4


def test_prefix_invalid_hex(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    try:
        rc, out = _run(blob, tmp_path, capsys, ["--prefix", "zzzz"])
        err = out.err
    except SystemExit as exc:
        rc = exc.code
        err = capsys.readouterr().err
    assert rc == 2
    assert "must be hex bytes" in err


def test_prefix_odd_length(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    try:
        rc, out = _run(blob, tmp_path, capsys, ["--prefix", "abc"])
        err = out.err
    except SystemExit as exc:
        rc = exc.code
        err = capsys.readouterr().err
    assert rc == 2
    assert "even number of hex digits" in err


def test_prefix_no_chain_found_no_output(tmp_path, capsys):
    blob = _blob("90" * 16, tmp_path, name="nop.bin")
    out_path = tmp_path / "never.bin"
    rc, _out = _run(blob, tmp_path, capsys, ["--prefix", "deadbeef", "--output", str(out_path)])
    assert rc == 1
    assert not out_path.exists()


def test_prefix_single_step_chain(tmp_path, capsys):
    blob = _blob("0f05", tmp_path, name="sys.bin")
    argv = [
        "synth",
        str(blob),
        "--raw",
        "--code-base",
        "0x400000",
        "--base",
        "0x500000",
        "--max-gadgets",
        "1",
        "--prefix",
        "11223344",
        "--json",
    ]
    rc = main(argv)
    out = capsys.readouterr()
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["prefix_hex"] == "11223344"
    assert payload["cost"]["total_bytes"] == 8 + 4
    assert payload["payload_hex"].startswith("11223344")


def test_prefix_combined_with_suffix(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--prefix", "0102", "--suffix", "fffe"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["payload_hex"].startswith("0102")
    assert payload["payload_hex"].endswith("fffe")
    assert payload["prefix_hex"] == "0102"
    assert payload["suffix_hex"] == "fffe"


def test_prefix_python_output(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    argv = [
        "synth",
        str(blob),
        "--raw",
        "--code-base",
        "0x400000",
        "--base",
        "0x500000",
        "--goal",
        "rax=1",
        "--max-gadgets",
        "2",
        "--python",
        "--prefix",
        "deadbeef",
    ]
    rc = main(argv)
    out = capsys.readouterr()
    assert rc == 0
    assert "prefix = bytes.fromhex('deadbeef')" in out.out
    assert "payload = prefix + chain" in out.out
