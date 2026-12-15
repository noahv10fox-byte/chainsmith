import json

from chainsmith.cli import main


def _blob(hexstr, tmp_path, name="sfx.bin"):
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


def test_suffix_appends_bytes(tmp_path, capsys):
    # pop rax; ret ; syscall -> 3 words = 24 bytes
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--suffix", "deadbeef"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["suffix_hex"] == "deadbeef"
    assert payload["payload_hex"].endswith("deadbeef")
    assert payload["cost"]["total_bytes"] == 24 + 4


def test_suffix_default_none(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys)
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["suffix_hex"] is None
    assert payload["cost"]["total_bytes"] == 24


def test_suffix_with_spaces_and_commas(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--suffix", "de,ad be,ef"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["suffix_hex"] == "deadbeef"
    assert payload["payload_hex"].endswith("deadbeef")


def test_suffix_counts_in_max_bytes(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    # chain is 24 bytes, suffix adds 4 -> 28, over 24
    rc, out = _run(blob, tmp_path, capsys, ["--max-bytes", "24", "--suffix", "deadbeef"])
    assert rc == 1
    assert "28 bytes, over --max-bytes 24" in out.err


def test_suffix_exact_max_bytes(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc, out = _run(blob, tmp_path, capsys, ["--max-bytes", "28", "--suffix", "deadbeef"])
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["max_bytes"] == 28
    assert payload["cost"]["total_bytes"] == 28


def test_suffix_with_pad_and_align(tmp_path, capsys):
    # ret ; pop rax; ret ; syscall
    blob = _blob("c3" + "58c3" + "0f05", tmp_path)
    rc, out = _run(
        blob,
        tmp_path,
        capsys,
        ["--pad", "8", "--align", "--suffix", "ffff"],
    )
    assert rc == 0
    payload = json.loads(out.out)
    # 8 pad + 8 align + 24 chain + 2 suffix = 42
    assert payload["suffix_hex"] == "ffff"
    assert payload["payload_hex"].startswith("41" * 8)
    assert payload["payload_hex"].endswith("ffff")
    assert payload["cost"]["total_bytes"] == 42


def test_suffix_written_to_output_file(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    out_path = tmp_path / "out.bin"
    rc, _out = _run(blob, tmp_path, capsys, ["--suffix", "cafebabe", "--output", str(out_path)])
    assert rc == 0
    data = out_path.read_bytes()
    assert data.endswith(b"\xca\xfe\xba\xbe")
    assert len(data) == 24 + 4


def test_suffix_invalid_hex(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    try:
        rc, out = _run(blob, tmp_path, capsys, ["--suffix", "zzzz"])
        err = out.err
    except SystemExit as exc:
        rc = exc.code
        err = capsys.readouterr().err
    assert rc == 2
    assert "must be hex bytes" in err


def test_suffix_odd_length(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    try:
        rc, out = _run(blob, tmp_path, capsys, ["--suffix", "abc"])
        err = out.err
    except SystemExit as exc:
        rc = exc.code
        err = capsys.readouterr().err
    assert rc == 2
    assert "even number of hex digits" in err


def test_suffix_no_chain_found_no_output(tmp_path, capsys):
    # no gadgets at all
    blob = _blob("90" * 16, tmp_path, name="nop.bin")
    out_path = tmp_path / "never.bin"
    rc, _out = _run(blob, tmp_path, capsys, ["--suffix", "deadbeef", "--output", str(out_path)])
    assert rc == 1
    assert not out_path.exists()


def test_suffix_single_step_chain(tmp_path, capsys):
    # syscall only: goal is empty, end syscall -> 1 word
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
        "--suffix",
        "11223344",
        "--json",
    ]
    rc = main(argv)
    out = capsys.readouterr()
    assert rc == 0
    payload = json.loads(out.out)
    assert payload["suffix_hex"] == "11223344"
    assert payload["cost"]["total_bytes"] == 8 + 4
    assert payload["payload_hex"].endswith("11223344")
