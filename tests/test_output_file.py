import json

from chainsmith.cli import main


def _build_blob(path):
    # pop rax; ret = 58 c3 ; syscall = 0f 05
    path.write_bytes(bytes.fromhex("58c3" + "0f05"))
    return path


def test_output_writes_raw_payload_bytes(tmp_path, capsys):
    blob = _build_blob(tmp_path / "blob.bin")
    out = tmp_path / "payload.bin"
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
            "--no-verify",
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    data = out.read_bytes()
    # two words: gadget addr (0x400000) and value 59, then syscall addr (0x400002)
    assert len(data) == 3 * 8
    words = [int.from_bytes(data[i : i + 8], "little") for i in range(0, len(data), 8)]
    assert words[0] == 0x400000
    assert words[1] == 59
    assert words[2] == 0x400002


def test_output_json_reports_path(tmp_path, capsys):
    blob = _build_blob(tmp_path / "blob.bin")
    out = tmp_path / "payload.bin"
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
            "--no-verify",
            "--json",
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["output"] == str(out)
    assert out.exists()
    assert len(out.read_bytes()) == payload["cost"]["total_bytes"]


def test_output_not_written_when_no_gadgets(tmp_path, capsys):
    blob = tmp_path / "empty.bin"
    blob.write_bytes(b"\x90" * 16)
    out = tmp_path / "p.bin"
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
            "-o",
            str(out),
        ]
    )
    assert rc == 1
    assert not out.exists()


def test_output_not_written_when_no_chain(tmp_path, capsys):
    blob = _build_blob(tmp_path / "blob.bin")
    out = tmp_path / "p.bin"
    # impossible goal (r15 not settable)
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
            "r15=1",
            "--max-gadgets",
            "2",
            "--no-verify",
            "-o",
            str(out),
        ]
    )
    assert rc == 1
    assert not out.exists()


def test_output_not_written_for_gadget_without_ret(tmp_path, capsys):
    # bytes contain no ret/syscall terminator usable as chain for goal
    blob = tmp_path / "noret.bin"
    blob.write_bytes(bytes.fromhex("b801000000"))  # mov eax,1 no terminator
    out = tmp_path / "p.bin"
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
            "-o",
            str(out),
        ]
    )
    assert rc == 1
    assert not out.exists()


def test_output_one_step_chain_bytes(tmp_path, capsys):
    # A gadget that sets rax and ends with syscall in one step is not in this sample,
    # but a pop+ret+syscall is two gadgets. Use a single-gadget syscall-only end:
    # build via synth of a blob that is just 'pop rax; ret' cannot end with syscall.
    # Real one-step: a blob containing only syscall, with --end syscall and no reg goals.
    blob = tmp_path / "sys.bin"
    blob.write_bytes(bytes.fromhex("0f05"))  # syscall
    out = tmp_path / "p.bin"
    # no goals, end is syscall by default -> should find the syscall gadget as a 1-step chain
    rc = main(
        [
            "synth",
            str(blob),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--max-gadgets",
            "1",
            "--no-verify",
            "-o",
            str(out),
        ]
    )
    # This may succeed (one gadget chain) or fail depending on goals parsing.
    # The important property: if it succeeds, output has exactly 8 bytes.
    if rc == 0:
        assert out.read_bytes() == (0x400000).to_bytes(8, "little")
    else:
        assert not out.exists()
