"""Find executable bytes in an x86-64 file.

Supports ELF64, PE32+ and headerless blobs. Other formats and archictures are
rejected with a clear message instead of a wrong result. The loader reads one
file and never executes it.
"""

from __future__ import annotations

import struct

from .model import Effect, build, effect_key

MAX_FILE = 512 * 1024 * 1024


class LoadError(Exception):
    """The file is not a supported x86-64 binary."""


class Segment:
    __slots__ = ("offset", "size", "vaddr")

    def __init__(self, vaddr: int, offset: int, size: int):
        self.vaddr = vaddr
        self.offset = offset
        self.size = size


class Binary:
    __slots__ = ("arch", "data", "fmt", "segments")

    def __init__(self, fmt: str, arch: str, segments: list[Segment], data: bytes):
        self.fmt = fmt
        self.arch = arch
        self.segments = segments
        self.data = data


def _elf64(data: bytes) -> Binary:
    if len(data) < 64 or data[4] != 2 or data[5] != 1:
        raise LoadError("only little-endian ELF64 is supported")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != 62:
        raise LoadError(f"ELF machine {machine} is not x86-64 (62)")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    shoff = struct.unpack_from("<Q", data, 40)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    shentsize, shnum = struct.unpack_from("<HH", data, 58)
    segments: list[Segment] = []

    if shoff and shnum and shentsize >= 64:
        if shoff + shnum * shentsize > len(data):
            raise LoadError("ELF section header table is truncated")
        for index in range(shnum):
            base = shoff + index * shentsize
            _name, sh_type, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, base)
            if sh_type == 8 or not flags & 0x4 or not size:  # NOBITS / not executable
                continue
            if offset + size > len(data):
                raise LoadError(f"ELF section {index} points outside the file")
            segments.append(Segment(addr, offset, size))

    if not segments and phoff and phnum and phentsize >= 56:
        if phoff + phnum * phentsize > len(data):
            raise LoadError("ELF program header table is truncated")
        for index in range(phnum):
            base = phoff + index * phentsize
            p_type, p_flags, offset = struct.unpack_from("<IIQ", data, base)
            vaddr, _paddr, filesz = struct.unpack_from("<QQQ", data, base + 16)
            if p_type != 1 or not p_flags & 0x1 or not filesz:
                continue
            if offset + filesz > len(data):
                raise LoadError(f"ELF program header {index} points outside the file")
            segments.append(Segment(vaddr, offset, filesz))

    if not segments:
        raise LoadError("ELF file has no executable bytes")
    return Binary("ELF", "x86_64", segments, data)


def _pe64(data: bytes) -> Binary:
    if len(data) < 0x40:
        raise LoadError("PE file is truncated")
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\x00\x00":
        raise LoadError("bad PE signature")
    coff = lfanew + 4
    machine, count = struct.unpack_from("<HH", data, coff)
    if machine != 0x8664:
        raise LoadError(f"PE machine 0x{machine:04x} is not x86-64")
    optional_size = struct.unpack_from("<H", data, coff + 16)[0]
    optional = coff + 20
    if optional + 32 > len(data) or struct.unpack_from("<H", data, optional)[0] != 0x20B:
        raise LoadError("PE file is not PE32+")
    image_base = struct.unpack_from("<Q", data, optional + 24)[0]
    table = optional + optional_size
    if table + count * 40 > len(data):
        raise LoadError("PE section table is truncated")
    segments: list[Segment] = []
    for index in range(count):
        base = table + index * 40
        virtual_size, virtual_address = struct.unpack_from("<II", data, base + 8)
        raw_size, raw_pointer = struct.unpack_from("<II", data, base + 16)
        flags = struct.unpack_from("<I", data, base + 36)[0]
        if not flags & 0x20000000 or not raw_size:
            continue
        size = min(raw_size, virtual_size) if virtual_size else raw_size
        if raw_pointer + size > len(data):
            raise LoadError(f"PE section {index} points outside the file")
        segments.append(Segment(image_base + virtual_address, raw_pointer, size))
    if not segments:
        raise LoadError("PE file has no executable section")
    return Binary("PE", "x86_64", segments, data)


def load(path: str, raw_base: int | None = None) -> Binary:
    if raw_base is not None:
        with open(path, "rb") as handle:
            data = handle.read()
        if not data:
            raise LoadError("input is empty")
        return Binary("raw", "x86_64", [Segment(raw_base, 0, len(data))], data)
    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            if handle.tell() > MAX_FILE:
                raise LoadError(f"file is larger than {MAX_FILE} bytes")
            handle.seek(0)
            data = handle.read()
    except OSError as exc:
        raise LoadError(f"cannot read {path}: {exc}") from exc
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return _elf64(data)
    if len(data) >= 2 and data[:2] == b"MZ":
        return _pe64(data)
    raise LoadError("unknown file format; use --raw --base ADDR for a code blob")


class Gadget:
    """A gadget: address, bytes, text and its modelled effect."""

    __slots__ = ("addr", "code", "effect", "offset", "text")

    def __init__(
        self, addr: int, code: bytes, text: str, effect: Effect, offset: int | None = None
    ):
        self.addr = addr
        self.code = code
        self.text = text
        self.effect = effect
        self.offset = offset

    @property
    def size(self) -> int:
        return len(self.code)


def _ends(insn) -> bool:
    from capstone.x86_const import X86_OP_REG

    mnemonic = insn.mnemonic
    if mnemonic == "ret" or mnemonic in ("syscall", "sysenter", "int", "iretq"):
        return True
    if mnemonic in ("jmp", "call"):
        return bool(insn.operands) and insn.operands[0].type == X86_OP_REG
    return False


def find(binary: Binary, depth: int = 6) -> list[Gadget]:
    """Return every modelled gadget in the executable bytes."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    if depth < 1 or depth > 16:
        raise ValueError("depth must be between 1 and 16")
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    found: dict[tuple, Gadget] = {}
    for segment in binary.segments:
        code = binary.data[segment.offset : segment.offset + segment.size]
        for start in range(len(code)):
            window = code[start : start + depth * 15]
            run = []
            stop_at = None
            for insn in engine.disasm(window, segment.vaddr + start):
                run.append(insn)
                if _ends(insn):
                    stop_at = insn.address + insn.size
                    break
                if insn.mnemonic.startswith(("j", "loop")) or insn.mnemonic == "call":
                    break
            if not run or stop_at is None:
                continue
            addr = run[0].address
            size = stop_at - addr
            blob = code[start : start + size]
            effect = build(blob, addr)
            if not effect.ok:
                continue
            text = " ; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in run)
            key = effect_key(effect)
            current = found.get(key)
            # Keep one gadget per distinct effect: the shortest, then the lowest
            # address. Interchangeable gadgets only make the search larger.
            if current is None or (len(blob), addr) < (current.size, current.addr):
                found[key] = Gadget(addr, blob, text, effect, segment.offset + start)
    return sorted(found.values(), key=lambda gadget: (gadget.addr, gadget.text))
