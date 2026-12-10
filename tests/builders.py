"""Build small x86-64 ELF files for the tests."""

import struct


def make_elf(code, text_addr=0x1000):
    """Return a minimal little-endian ELF64 with one executable section."""
    shstr = b"\x00.text\x00.shstrtab\x00"
    text_off = 64
    shstr_off = text_off + len(code)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff,
                                 0, 64, 56, 0, 64, 3, 2)
    null = b"\x00" * 64
    text = struct.pack("<IIQQQQIIQQ", 1, 1, 0x6, text_addr, text_off, len(code),
                       0, 0, 16, 0)
    names = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    blob = header + code + shstr
    blob += b"\x00" * (shoff - len(blob))
    return blob + null + text + names
