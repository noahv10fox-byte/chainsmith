import json
import tempfile
from pathlib import Path

from chainsmith.cli import main


def _blob(hexstr):
    d = Path(tempfile.mkdtemp())
    p = d / "b.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return p


def test_payload_hex_present_in_json(tmp_path, capsys):
    blob = _blob("58c3" + "0f05")  # pop rax; ret ; syscall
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
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "payload_hex" in payload
    assert (
        payload["payload_hex"]
        == "".join(w.to_bytes(8, "little").hex() for w in [int(x, 16) for x in payload["words"]])
        + payload["data"]
    )


def test_payload_hex_matches_output_file(tmp_path, capsys):
    blob = _blob("58c3" + "0f05")
    out = tmp_path / "p.bin"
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
            "--max-gadgets",
            "2",
            "--json",
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert bytes.fromhex(payload["payload_hex"]) == out.read_bytes()


def test_payload_hex_no_gadgets_not_written(tmp_path, capsys):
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
            "--max-gadgets",
            "2",
            "--no-verify",
            "--json",
        ]
    )
    assert rc == 1
    # no JSON printed on failure
    assert capsys.readouterr().out.strip() == ""


def test_payload_hex_gadget_without_ret(tmp_path, capsys):
    blob = _blob("b801000000")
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


def test_payload_hex_offset_outside_map(tmp_path, capsys):
    # base collides with gadget code => argparse error (exit 2)
    blob = _blob("58c3" + "0f05")
    try:
        rc = main(
            [
                "synth",
                str(blob),
                "--raw",
                "--code-base",
                "0x400000",
                "--base",
                "0x400000",
                "--goal",
                "rax=1",
                "--max-gadgets",
                "2",
                "--json",
            ]
        )
    except SystemExit as exc:
        rc = exc.code
    assert rc == 2


def test_payload_hex_single_step_chain(tmp_path, capsys):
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
            "--json",
        ]
    )
    # may or may not find a chain; if it does, payload_hex present
    out = capsys.readouterr().out
    if rc == 0:
        payload = json.loads(out)
        assert "payload_hex" in payload
        assert len(bytes.fromhex(payload["payload_hex"])) == payload["cost"]["total_bytes"]


def test_payload_hex_empty_data(tmp_path, capsys):
    blob = _blob("58c3" + "0f05")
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
            "--max-gadgets",
            "2",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["data"] == ""
    assert len(bytes.fromhex(payload["payload_hex"])) == payload["cost"]["total_bytes"]
