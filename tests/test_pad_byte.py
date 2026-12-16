import json

from chainsmith.cli import main


def _blob(hexstr, tmp_path):
    p = tmp_path / "pb.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return str(p)


def test_pad_byte_custom(tmp_path, capsys):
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
            "rax=1",
            "--max-gadgets",
            "2",
            "--pad",
            "4",
            "--pad-byte",
            "0x42",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pad"] == 4
    assert payload["pad_byte"] == 0x42
    assert payload["payload_hex"].startswith("42" * 4)


def test_pad_byte_default_unchanged(tmp_path, capsys):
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
            "rax=1",
            "--max-gadgets",
            "2",
            "--pad",
            "4",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pad_byte"] == 0x41
