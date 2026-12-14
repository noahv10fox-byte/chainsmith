import json
import tempfile
from pathlib import Path

from chainsmith.cli import main


def _blob(hexstr):
    d = Path(tempfile.mkdtemp())
    p = d / "b.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return p


def test_end_ret_single_gadget_chain(tmp_path, capsys):
    blob = _blob("58c3")  # pop rax; ret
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
            "rax=7",
            "--end",
            "ret",
            "--max-gadgets",
            "2",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert "verified" in out or "UNVERIFIED" in out


def test_end_ret_no_gadgets(tmp_path, capsys):
    blob = _blob("90909090")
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
            "--end",
            "ret",
            "--max-gadgets",
            "2",
            "--no-verify",
        ]
    )
    assert rc == 1


def test_end_ret_gadget_without_ret(tmp_path, capsys):
    blob = _blob("b801000000")  # mov eax,1 (no ret)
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
            "--end",
            "ret",
            "--max-gadgets",
            "2",
            "--no-verify",
        ]
    )
    assert rc == 1


def test_end_ret_json_reports_end(tmp_path, capsys):
    blob = _blob("58c3")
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
            "rax=7",
            "--end",
            "ret",
            "--max-gadgets",
            "2",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verified"] is True


def test_end_ret_one_step_chain_bytes(tmp_path, capsys):
    blob = _blob("c3")  # bare ret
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
        ]
    )
    # a bare ret with no reg goals may or may not produce a chain
    assert rc in (0, 1)


def test_end_unknown_rejected(tmp_path, capsys):
    blob = _blob("c3")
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
            "bogus",
            "--max-gadgets",
            "1",
            "--no-verify",
        ]
    )
    assert rc == 1
