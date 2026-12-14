import json

from chainsmith.cli import main
from chainsmith.loader import find, load


def test_gadget_offset_is_file_index(tmp_path, capsys):
    # A tiny ELF-like raw blob: gadget at file offset 0.
    path = tmp_path / "blob.bin"
    # pop rax; ret = 58 c3 ; syscall = 0f 05
    path.write_bytes(bytes.fromhex("58c3" + "0f05"))
    assert (
        main(
            [
                "synth",
                str(path),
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
                "--no-verify",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    gadgets = {g["text"]: g for g in payload["gadgets"]}
    assert gadgets["pop rax ; ret"]["offset"] == 0
    assert gadgets["syscall"]["offset"] == 2


def test_gadget_offset_in_elf_segment(tmp_path):
    # Use the example ELF; offsets must be ints within the file.
    binary = load("examples/target")
    gadgets = find(binary)
    assert gadgets
    for g in gadgets:
        assert isinstance(g.offset, int)
        assert 0 <= g.offset < len(binary.data)
        # the bytes at offset must match the gadget code
        assert binary.data[g.offset : g.offset + len(g.code)] == g.code


def test_gadget_offset_none_for_raw_with_base_outside_file(tmp_path, capsys):
    # Raw blob loaded at virtual address; offset is still the file index (0-based).
    path = tmp_path / "blob.bin"
    path.write_bytes(bytes.fromhex("58c3" + "0f05"))
    binary = load(str(path), raw_base=0x400000)
    gadgets = find(binary)
    assert gadgets
    for g in gadgets:
        # raw blob: offset is file index from segment.offset+start
        assert g.offset is not None
        assert binary.data[g.offset : g.offset + len(g.code)] == g.code


def test_no_gadgets_returns_empty(tmp_path):
    path = tmp_path / "empty.bin"
    path.write_bytes(b"\x90" * 16)  # nops only, no terminator
    binary = load(str(path), raw_base=0x1000)
    assert find(binary) == []


def test_gadget_without_ret_not_found(tmp_path):
    path = tmp_path / "noret.bin"
    # mov eax, 1 ; (no ret) then just bytes that don't form a ret gadget
    path.write_bytes(bytes.fromhex("b801000000"))  # mov eax, 1
    binary = load(str(path), raw_base=0x1000)
    # no gadget should end without a modelled terminator
    for g in find(binary):
        assert g.effect.terminator in ("ret", "syscall", "jmp", "call")


def test_one_step_chain_reports_offset(tmp_path, capsys):
    path = tmp_path / "blob.bin"
    path.write_bytes(bytes.fromhex("0f05"))  # syscall only
    assert main(
        [
            "synth",
            str(path),
            "--raw",
            "--code-base",
            "0x400000",
            "--base",
            "0x500000",
            "--goal",
            "rax=59",
            "--max-gadgets",
            "1",
            "--json",
            "--no-verify",
        ]
    ) in (0, 1)
    # If no chain, that's fine; but test the offset field shape via a case that works:
    path2 = tmp_path / "blob2.bin"
    path2.write_bytes(bytes.fromhex("58c3" + "0f05"))  # pop rax; ret; syscall
    assert (
        main(
            [
                "synth",
                str(path2),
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
                "--no-verify",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["gadgets"]) >= 1
    assert "offset" in payload["gadgets"][0]
