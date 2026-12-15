"""Run a chain in Unicorn and check the goal.

Verification is the point of this tool: a chain that was only solved on paper
is not a result. The emulator maps the gadget bytes at their real addresses, the
chain words at the base, and a stack. It stops on the terminator instruction and
compares the registers with the goal.
"""

from __future__ import annotations

from unicorn import UC_ARCH_X86, UC_MODE_64, Uc, UcError
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

REGS = {
    "rax": UC_X86_REG_RAX,
    "rbx": UC_X86_REG_RBX,
    "rcx": UC_X86_REG_RCX,
    "rdx": UC_X86_REG_RDX,
    "rsi": UC_X86_REG_RSI,
    "rdi": UC_X86_REG_RDI,
    "rbp": UC_X86_REG_RBP,
    "rsp": UC_X86_REG_RSP,
    "r8": UC_X86_REG_R8,
    "r9": UC_X86_REG_R9,
    "r10": UC_X86_REG_R10,
    "r11": UC_X86_REG_R11,
    "r12": UC_X86_REG_R12,
    "r13": UC_X86_REG_R13,
    "r14": UC_X86_REG_R14,
    "r15": UC_X86_REG_R15,
}

PAGE = 0x1000
STACK_ADDR = 0x7FF00000
STACK_SIZE = 0x20000
MAX_SPAN = 64 * 1024 * 1024
MAX_INSNS = 100_000


class VerifyError(Exception):
    """The chain could not be emulated."""


def _align(value: int, page: int = PAGE) -> int:
    return value & ~(page - 1)


def _span(chain) -> tuple[int, int]:
    lows = [g.addr for g in chain.gadgets]
    highs = [g.addr + len(g.code) for g in chain.gadgets]
    return _align(min(lows)), _align(max(highs) + PAGE - 1)


def verify_chain(chain, goal) -> tuple[bool, str]:
    """Emulate the chain. Return (ok, message)."""
    if not chain.gadgets:
        return False, "empty chain"
    low, high = _span(chain)
    high += PAGE
    if high - low > MAX_SPAN:
        return False, f"gadget addresses span more than {MAX_SPAN} bytes"

    emu = Uc(UC_ARCH_X86, UC_MODE_64)
    chain_low = _align(chain.base)
    chain_size = _align(chain.base - chain_low + chain.size + len(chain.data) + PAGE)
    if chain_size == 0:
        chain_size = PAGE
    if chain_low < high and low < chain_low + chain_size:
        return False, ("the payload address overlaps the gadget code; choose another --base")
    emu.mem_map(low, high - low)
    try:
        emu.mem_map(chain_low, chain_size)
        emu.mem_map(STACK_ADDR, STACK_SIZE)
    except UcError as exc:
        return False, f"cannot map memory: {exc}"
    mapped = [
        (low, high),
        (chain_low, chain_low + chain_size),
        (STACK_ADDR, STACK_ADDR + STACK_SIZE),
    ]
    for address in goal.writes:
        first = _align(address)
        last = _align(address + 7)
        for page in range(first, last + PAGE, PAGE):
            if any(start <= page < end for start, end in mapped):
                continue
            try:
                emu.mem_map(page, PAGE)
            except UcError as exc:
                return False, f"cannot map memory for goal write: {exc}"
            mapped.append((page, page + PAGE))

    for gadget in chain.gadgets:
        emu.mem_write(gadget.addr, gadget.code)
    emu.mem_write(chain.base, b"".join(word.to_bytes(8, "little") for word in chain.words))
    if chain.data:
        emu.mem_write(chain.data_base, chain.data)

    stop = chain.gadgets[-1].effect.term_addr
    if stop == 0:
        return False, "the last gadget has no terminator address"
    emu.reg_write(UC_X86_REG_RSP, chain.base + 8)
    try:
        emu.emu_start(chain.words[0], stop, count=MAX_INSNS)
    except UcError as exc:
        return False, f"emulation fault: {exc}"
    if emu.reg_read(UC_X86_REG_RIP) != stop:
        return False, f"chain ended at 0x{emu.reg_read(UC_X86_REG_RIP):x}, not 0x{stop:x}"

    for name, expected in goal.regs.items():
        index = REGS.get(name)
        if index is None:
            return False, f"cannot read register {name}"
        actual = emu.reg_read(index)
        if actual != (int(expected) & 0xFFFFFFFFFFFFFFFF):
            return False, f"{name} is 0x{actual:x}, expected 0x{int(expected):x}"

    for address, expected in goal.writes.items():
        try:
            actual = int.from_bytes(emu.mem_read(address, 8), "little")
        except UcError as exc:
            return False, f"cannot read memory at 0x{address:x}: {exc}"
        if actual != (int(expected) & 0xFFFFFFFFFFFFFFFF):
            return False, (f"memory at 0x{address:x} is 0x{actual:x}, expected 0x{int(expected):x}")

    for index, part in enumerate(goal.data):
        address = chain.data_base + sum(len(item) for item in goal.data[:index])
        if emu.mem_read(address, len(part)) != part:
            return False, f"data blob {index} is not in memory at 0x{address:x}"
    return True, "verified"
