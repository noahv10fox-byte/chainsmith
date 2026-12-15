import json

from chainsmith.cli import main


def _blob(hexstr, tmp_path):
    p = tmp_path / "pad.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return str(p)


def test_pad_prepends_bytes(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)  # pop rax; ret ; syscall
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
            "16",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pad"] == 16
    assert payload["payload_hex"].startswith("41" * 16)
    assert (
        payload["cost"]["total_bytes"] == 16 + len(payload["words"]) * 8 + len(payload["data"]) // 2
    )


def test_pad_zero_default(tmp_path, capsys):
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
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pad"] == 0


def test_pad_negative(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
    try:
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
                "-1",
                "--json",
            ]
        )
    except SystemExit as exc:
        rc = exc.code
    assert rc == 2


def test_pad_with_output_file(tmp_path, capsys):
    blob = _blob("58c3" + "0f05", tmp_path)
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
            "--pad",
            "8",
            "-o",
            str(out),
            "--json",
        ]
    )
    assert rc == 0
    raw = out.read_bytes()
    assert raw[:8] == b"A" * 8
    payload = json.loads(capsys.readouterr().out)
    assert payload["payload_hex"] == raw.hex()


def test_pad_no_gadgets(tmp_path, capsys):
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
            "--pad",
            "8",
            "--no-verify",
            "--json",
        ]
    )
    assert rc == 1


def test_pad_single_step_chain(tmp_path, capsys):
    blob = _blob("58c3", tmp_path)  # pop rax; ret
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
            "--pad",
            "4",
            "--no-verify",
            "--json",
        ]
    )
    out = capsys.readouterr().out
    if rc == 0:
        payload = json.loads(out)
        assert payload["pad"] == 4
        assert payload["payload_hex"].startswith("41414141")
