import json

from chainsmith.cli import main


def _blob(hexstr, tmp_path):
    p = tmp_path / "max.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return str(p)


def test_max_bytes_rejects_large_payload(tmp_path, capsys):
    # pop rax; ret ; syscall -> 3 words = 24 bytes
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
            "--max-bytes",
            "16",
            "--json",
        ]
    )
    assert rc == 1
    err = capsys.readouterr().err
    assert "over --max-bytes" in err


def test_max_bytes_accepts_exact(tmp_path, capsys):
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
            "--max-bytes",
            "24",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["max_bytes"] == 24
    assert payload["cost"]["total_bytes"] == 24


def test_max_bytes_none_by_default(tmp_path, capsys):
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
    assert payload["max_bytes"] is None


def test_max_bytes_counts_pad_and_align(tmp_path, capsys):
    # ret ; pop rax; ret ; syscall
    blob = _blob("c3" + "58c3" + "0f05", tmp_path)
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
            "--align",
            "--max-bytes",
            "32",
            "--json",
        ]
    )
    # 8 pad + 8 align + 24 chain = 40 > 32
    assert rc == 1
    err = capsys.readouterr().err
    assert "40 bytes" in err


def test_max_bytes_zero_rejects_non_empty(tmp_path, capsys):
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
            "--max-bytes",
            "0",
            "--json",
        ]
    )
    assert rc == 1
