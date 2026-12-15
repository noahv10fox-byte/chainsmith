import json

from chainsmith.cli import main


def _blob(hexstr, tmp_path):
    p = tmp_path / "align.bin"
    p.write_bytes(bytes.fromhex(hexstr))
    return str(p)


def test_align_prepends_ret(tmp_path, capsys):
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
            "--align",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["align"] is True
    assert payload["align_gadget"] == "0x400000"
    # first word is the ret gadget
    assert payload["payload_hex"].startswith("0000400000000000")


def test_align_with_pad(tmp_path, capsys):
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
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["payload_hex"].startswith("41" * 8 + "0000400000000000")


def test_align_no_plain_ret(tmp_path, capsys):
    # syscall only: no plain ret gadget exists
    blob = _blob("0f05", tmp_path)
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
            "syscall",
            "--max-gadgets",
            "1",
            "--align",
            "--no-verify",
            "--json",
        ]
    )
    assert rc == 1
    err = capsys.readouterr().err
    assert "no plain ret gadget" in err


def test_align_respects_badbytes(tmp_path, capsys):
    # ret at 0x400000 (has 00 bytes) ; then gadgets after
    # place ret at offset so its address contains 00 -> filtered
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
            "--align",
            "--badbytes",
            "00",
            "--badbytes-all",
            "--json",
        ]
    )
    # ret gadget address 0x400000 contains 00 bytes, so it should be rejected
    assert rc == 1


def test_align_false_by_default(tmp_path, capsys):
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
    assert payload["align"] is False
    assert payload["align_gadget"] is None


def test_align_single_step_chain(tmp_path, capsys):
    blob = _blob("c3", tmp_path)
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
            "--align",
            "--no-verify",
            "--json",
        ]
    )
    out = capsys.readouterr().out
    if rc == 0:
        payload = json.loads(out)
        assert payload["align"] is True
        # two ret words
        assert payload["payload_hex"] == "0000400000000000" * 2
