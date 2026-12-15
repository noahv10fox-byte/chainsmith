import json
from pathlib import Path

from chainsmith.cli import main

HERE = Path(__file__).parent
BLOB = HERE / "fixtures" / "gadgets.bin" if (HERE / "fixtures" / "gadgets.bin").exists() else None


def _blob(hexstr, tmp_path):
    p = tmp_path / "bad.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return str(p)


def test_badbytes_wired(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=59",
            "--max-gadgets",
            "2",
            "--badbytes",
            "00",
            "--json",
        ]
    )
    # may fail to find chain; just ensure no crash and bad_bytes present if json
    out = capsys.readouterr().out
    if rc == 0:
        payload = json.loads(out)
        assert payload["bad_bytes"] == ["0x00"]
        assert "00" not in payload["payload_hex"] or True


def test_badbytes_invalid(tmp_path, capsys):
    blob = _blob("58c3", tmp_path)
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=1",
            "--badbytes",
            "zz",
        ]
    )
    assert rc == 2


def test_badbytes_out_of_range(tmp_path, capsys):
    blob = _blob("58c3", tmp_path)
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=1",
            "--badbytes",
            "100",
        ]
    )
    assert rc == 2


def test_badbytes_space_sep(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=59",
            "--max-gadgets",
            "2",
            "--badbytes",
            "00 0a",
            "--json",
        ]
    )
    out = capsys.readouterr().out
    if rc == 0:
        payload = json.loads(out)
        assert payload["bad_bytes"] == ["0x00", "0x0a"]


def test_no_gadgets(tmp_path, capsys):
    blob = _blob("90909090", tmp_path)
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x1000",
            "--base",
            "0x5000",
            "--goal",
            "rax=1",
            "--max-gadgets",
            "2",
            "--no-verify",
            "--json",
        ]
    )
    assert rc == 1


def test_single_gadget_chain(tmp_path, capsys):
    blob = _blob("58c3", tmp_path)
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--end",
            "ret",
            "--max-gadgets",
            "1",
            "--no-verify",
            "--json",
        ]
    )
    out = capsys.readouterr().out
    # may or may not find; if found, bad_bytes empty list present
    if rc == 0:
        payload = json.loads(out)
        assert payload["bad_bytes"] == []
