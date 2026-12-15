"""Semantic model of an x86-64 gadget.

A gadget is a short instruction run that ends in a return, a syscall or a
register branch. A finder only lists gadget text. This module turns the text
into an ordered effect: which register gets which value, how many stack words
the gadget consumes, and how the chain ends.

Expressions are plain tuples:

    ("const", 0x10)          a 64-bit constant
    ("reg", "rbx")           the value a register had before the gadget
    ("slot", 3)              stack word 3 of the chain, solved later
    ("add", a, b)            + / sub / and / or / xor / shl / shr
    ("and", a, 0xffffffff)   32-bit write, zero-extended

Only the instructions listed in `build` are modelled. Anything else makes the
gadget unusable, which is the safe choice: an unmodelled write would corrupt
the chain that the solver builds.
"""

from __future__ import annotations

from dataclasses import dataclass

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

MASK64 = (1 << 64) - 1

_CS = Cs(CS_ARCH_X86, CS_MODE_64)
_CS.detail = True

# Register name -> (parent 64-bit name, width in bits).
_ALIASES: dict[str, tuple[str, int]] = {}


def _add(parent: str, *specs) -> None:
    for name, bits in specs:
        _ALIASES[name] = (parent, bits)


_add("rax", ("rax", 64), ("eax", 32), ("ax", 16), ("al", 8), ("ah", 8))
_add("rbx", ("rbx", 64), ("ebx", 32), ("bx", 16), ("bl", 8), ("bh", 8))
_add("rcx", ("rcx", 64), ("ecx", 32), ("cx", 16), ("cl", 8), ("ch", 8))
_add("rdx", ("rdx", 64), ("edx", 32), ("dx", 16), ("dl", 8), ("dh", 8))
_add("rsi", ("rsi", 64), ("esi", 32), ("si", 16), ("sil", 8))
_add("rdi", ("rdi", 64), ("edi", 32), ("di", 16), ("dil", 8))
_add("rbp", ("rbp", 64), ("ebp", 32), ("bp", 16), ("bpl", 8))
_add("rsp", ("rsp", 64), ("esp", 32), ("sp", 16), ("spl", 8))
for _i in range(8, 16):
    _add(f"r{_i}", (f"r{_i}", 64), (f"r{_i}d", 32), (f"r{_i}w", 16), (f"r{_i}b", 8))

FLAGS_ONLY = frozenset({"cmp", "test", "bt", "clc", "stc", "cmc", "nop", "pause"})
CANARY = frozenset({"std", "cld", "push", "popf", "popfq", "enter"})


def const(value: int) -> tuple:
    return ("const", value & MASK64)


def reg(name: str) -> tuple:
    return ("reg", name)


def effect_key(effect: Effect) -> tuple:
    """A canonical form of the effect, to drop gadgets that are interchangeable.

    Two gadgets with the same effect at different addresses add nothing to the
    search: the solver only needs one of them. Slot numbers are renumbered in
    the order they appear, so `pop rax; pop rbx; ret` from two places matches.
    """
    slots: dict[int, int] = {}

    def walk(expr):
        if not isinstance(expr, tuple):
            return expr
        if expr[0] == "slot":
            return ("slot", slots.setdefault(expr[1], len(slots)))
        return tuple(walk(part) if isinstance(part, tuple) else part for part in expr)

    steps: list[tuple] = []
    for step in effect.steps:
        kind = step[0]
        if kind == "pop":
            steps.append(("pop", step[1], step[3]))
        elif kind == "set":
            steps.append(("set", step[1], walk(step[2])))
        elif kind == "clobber":
            steps.append(("clobber", tuple(sorted(step[1]))))
        elif kind == "swap":
            steps.append(("swap", step[1], step[2]))
        elif kind == "store":
            steps.append(("store", walk(step[1]), step[2], walk(step[3])))
    return (
        tuple(steps),
        effect.pops,
        effect.stack_delta,
        effect.terminator,
        effect.jump,
        effect.stores,
        effect.gap,
        effect.pivot,
    )


def _bad(reason: str) -> Effect:
    return Effect(
        steps=[], pops=0, stack_delta=0, terminator="none", jump=None, ok=False, reason=reason
    )


@dataclass
class Effect:
    """Ordered effect of one gadget on the register file and the stack."""

    steps: list
    pops: int
    stack_delta: int
    terminator: str  # "ret", "syscall", "jmp", "call" or "none"
    jump: str | None = None
    term_addr: int = 0
    ok: bool = True
    reason: str = ""
    stores: bool = False
    # Filler words the gadget skips with `add rsp, N` before its `ret`.
    gap: int = 0
    # True when the gadget pivots the stack (e.g. `leave; ret`).
    pivot: bool = False

    @property
    def writes(self) -> set[str]:
        out = set()
        for step in self.steps:
            if step[0] in ("set", "pop"):
                out.add(step[1])
            elif step[0] == "swap":
                out.update(step[1:3])
        return out

    @property
    def reads(self) -> set[str]:
        out: set[str] = set()
        for step in self.steps:
            for expr in _exprs_in(step):
                _collect_regs(expr, out)
        return out - self.writes


def _exprs_in(step: tuple) -> list:
    kind = step[0]
    if kind == "set":
        return [step[2]]
    if kind == "store":
        return [step[1], step[3]]
    return []


def _collect_regs(expr, out: set[str]) -> None:
    if not isinstance(expr, tuple) or not expr:
        return
    if expr[0] == "reg":
        out.add(expr[1])
        return
    for part in expr[1:]:
        _collect_regs(part, out)


def _alias(name: str) -> tuple[str, int]:
    try:
        return _ALIASES[name]
    except KeyError as exc:  # capstone printed an unknown name
        raise ValueError(f"unknown register {name!r}") from exc


class _Unsupported(Exception):
    """The instruction is outside the modelled subset."""


def _mem_expr(insn, operand) -> tuple:
    mem = operand.mem
    if mem.index != 0:
        raise _Unsupported("memory operand with an index register")
    if mem.base == 0:
        raise _Unsupported("absolute memory operand")
    parent, bits = _alias(insn.reg_name(mem.base))
    if parent in ("rsp", "rbp"):
        raise _Unsupported("stack frame or rsp-relative memory")
    if bits not in (64, 32):
        raise _Unsupported("partial register address")
    expr = reg(parent) if bits == 64 else ("and", reg(parent), const(0xFFFFFFFF))
    if mem.disp:
        expr = ("add", expr, const(mem.disp))
    return expr


def _read_operand(insn, operand, *, for_address: bool = False) -> tuple:
    if operand.type == X86_OP_IMM:
        return const(operand.imm)
    if operand.type == X86_OP_REG:
        parent, bits = _alias(insn.reg_name(operand.reg))
        if bits == 64:
            return reg(parent)
        if bits == 32:
            return ("and", reg(parent), const(0xFFFFFFFF))
        raise _Unsupported("8/16-bit register read")
    if operand.type == X86_OP_MEM:
        if for_address:
            raise _Unsupported("memory operand as an address")
        addr = _mem_expr(insn, operand)
        return ("load", addr, operand.size)
    raise _Unsupported("unsupported operand")


def _write_target(insn, operand) -> tuple[str, int, int]:
    """Return (parent register, width, zero-extend mask) for a register write."""
    if operand.type != X86_OP_REG:
        raise _Unsupported("write to memory or immediate")
    parent, bits = _alias(insn.reg_name(operand.reg))
    return parent, bits, (0xFFFFFFFF if bits == 32 else MASK64)


def build(code: bytes, addr: int) -> Effect:
    """Decode one gadget and return its effect.

    The bytes must be a complete gadget: the run may only end in a return, a
    syscall or a register branch. Anything after a terminator is ignored.
    """
    steps: list = []
    pops = 0
    delta = 0
    term = "none"
    jump = None
    term_addr = 0
    stores = False
    pivot = False

    for insn in _CS.disasm(code, addr):
        mnemonic = insn.mnemonic
        ops = insn.operands
        try:
            if mnemonic in FLAGS_ONLY:
                continue
            if mnemonic == "leave":
                pivot = True
                continue
            if mnemonic in CANARY:
                raise _Unsupported(f"{mnemonic} changes the stack in a way the model rejects")
            if mnemonic == "pop":
                if len(ops) != 1 or ops[0].type == X86_OP_MEM:
                    raise _Unsupported("pop into memory")
                parent, bits, _ = _write_target(insn, ops[0])
                if bits not in (64, 32) or parent == "rsp":
                    raise _Unsupported("pop into rsp or a partial register")
                steps.append(("pop", parent, pops, bits))
                pops += 1
                delta += 8
                continue
            if mnemonic == "ret":
                if ops:  # ret imm16 also pops its operand
                    delta += ops[0].imm
                if pivot:
                    term, term_addr = "pivot", insn.address
                else:
                    term, term_addr = "ret", insn.address
                delta += 8
                break
            if mnemonic in ("retf", "iret", "iretd", "iretq"):
                raise _Unsupported(f"{mnemonic} is not a usable chain ending")
            if mnemonic in ("mov", "movabs"):
                dst, src = ops
                if dst.type == X86_OP_REG:
                    parent, bits, mask = _write_target(insn, dst)
                    if bits not in (64, 32):
                        raise _Unsupported("8/16-bit register write")
                    if parent == "rsp":
                        raise _Unsupported("write to rsp")
                    value = _read_operand(insn, src)
                    if mask != MASK64:
                        value = ("and", value, const(mask))
                    steps.append(("set", parent, value))
                    continue
                if dst.type == X86_OP_MEM:
                    addr_expr = _mem_expr(insn, dst)
                    value = _read_operand(insn, src)
                    steps.append(("store", addr_expr, dst.size, value))
                    stores = True
                    continue
                raise _Unsupported("unsupported mov")
            if mnemonic in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar"):
                dst, src = ops
                parent, bits, mask = _write_target(insn, dst)
                if src.type == X86_OP_REG and mnemonic in ("shl", "shr", "sar"):
                    pass
                if parent == "rsp":
                    # Only a 64-bit add/sub of an immediate is a stack move that
                    # can be laid out. `add esp, N` zero-extends rsp, which is a
                    # different (and unusable) behaviour.
                    if mnemonic not in ("add", "sub") or bits != 64 or src.type != X86_OP_IMM:
                        raise _Unsupported("32-bit or computed write to rsp")
                    delta += src.imm if mnemonic == "add" else -src.imm
                    continue
                if bits not in (64, 32):
                    raise _Unsupported("8/16-bit register write")
                left = reg(parent) if bits == 64 else ("and", reg(parent), const(0xFFFFFFFF))
                right = _read_operand(insn, src)
                if mnemonic == "xor" and right == reg(parent):
                    value = const(0)
                else:
                    value = (mnemonic, left, right)
                if mask != MASK64:
                    value = ("and", value, const(mask))
                steps.append(("set", parent, value))
                continue
            if mnemonic in ("inc", "dec", "neg", "not"):
                parent, bits, mask = _write_target(insn, ops[0])
                if bits not in (64, 32):
                    raise _Unsupported("8/16-bit register write")
                left = reg(parent) if bits == 64 else ("and", reg(parent), const(0xFFFFFFFF))
                value = (
                    ("add", left, const(1 if mnemonic == "inc" else MASK64))
                    if mnemonic in ("inc", "dec")
                    else (mnemonic, left)
                )
                if mask != MASK64:
                    value = ("and", value, const(mask))
                steps.append(("set", parent, value))
                continue
            if mnemonic == "xchg":
                a, b = ops
                pa, _, _ = _write_target(insn, a)
                pb, _, _ = _write_target(insn, b)
                if "rsp" in (pa, pb):
                    raise _Unsupported("swap with rsp")
                steps.append(("swap", pa, pb))
                continue
            if mnemonic == "syscall":
                term, term_addr = "syscall", insn.address
                # The kernel destroys rcx and r11 on return; the chain stops here.
                steps.append(("clobber", frozenset({"rcx", "r11"})))
                break
            if mnemonic in ("jmp", "call"):
                if len(ops) != 1 or ops[0].type != X86_OP_REG:
                    raise _Unsupported("branch to a fixed or memory address")
                parent, bits = _alias(insn.reg_name(ops[0].reg))
                if bits not in (64, 32):
                    raise _Unsupported("partial register branch")
                term, jump, term_addr = mnemonic, parent, insn.address
                break
            raise _Unsupported(f"instruction {mnemonic!r} is not modelled")
        except _Unsupported as exc:
            return _bad(str(exc))
        except (ValueError, IndexError) as exc:
            return _bad(str(exc))

    if term == "none":
        return _bad("no terminator found")

    gap = 0
    if term == "ret":
        # rsp must land exactly on the next chain word. `add rsp, N ; ret`
        # skips N/8 filler words; a negative or unaligned move cannot be laid
        # out in a chain, so the gadget is unusable.
        extra = delta - pops * 8 - 8
        if extra < 0:
            return _bad("the gadget moves rsp backwards")
        if extra % 8:
            return _bad("the gadget moves rsp by less than a word")
        gap = extra // 8
    return Effect(
        steps, pops, delta, term, jump, term_addr, ok=True, stores=stores, gap=gap, pivot=pivot
    )


def _subst(expr, regs: dict[str, tuple]):
    """Replace ("reg", x) by the value of x, and fold constants."""
    kind = expr[0]
    if kind == "const":
        return expr
    if kind == "slot":
        return expr
    if kind == "reg":
        return regs.get(expr[1])
    if kind == "load":
        return None
    if kind in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar"):
        left = _subst(expr[1], regs)
        if left is None:
            return None
        right = _subst(expr[2], regs)
        if right is None:
            return None
        if left[0] == "const" and right[0] == "const":
            return const(_fold(kind, left[1], right[1]))
        if kind in ("add", "or", "xor") and right[0] == "const" and right[1] == 0:
            return left
        return (kind, left, right)
    if kind == "neg":
        inner = _subst(expr[1], regs)
        if inner is None:
            return None
        if inner[0] == "const":
            return const(-inner[1])
        return ("neg", inner)
    if kind == "not":
        inner = _subst(expr[1], regs)
        if inner is None:
            return None
        if inner[0] == "const":
            return const(~inner[1])
        return ("not", inner)
    return None


def _fold(kind: str, a: int, b: int) -> int:
    if kind == "add":
        return (a + b) & MASK64
    if kind == "sub":
        return (a - b) & MASK64
    if kind == "and":
        return a & b
    if kind == "or":
        return a | b
    if kind == "xor":
        return a ^ b
    if kind == "shl":
        return (a << (b & 63)) & MASK64
    if kind in ("shr", "sar"):
        return (a >> (b & 63)) & MASK64
    raise ValueError(f"unknown operation {kind!r}")


def apply_full(
    effect: Effect,
    regs: dict[str, tuple],
    slot_base: int,
    stores: tuple = (),
) -> tuple[dict[str, tuple], tuple] | None:
    """Run the effect on a symbolic register file and keep its memory stores.

    Each store becomes `(address_expr, size_in_bytes, value_expr)`. Returns
    None when the gadget reads a register whose value is unknown.
    """
    state = dict(regs)
    new_stores = tuple(stores)
    for step in effect.steps:
        kind = step[0]
        if kind == "pop":
            value: tuple = ("slot", slot_base + step[2])
            if step[3] != 64:
                value = ("and", value, const(0xFFFFFFFF))
            state[step[1]] = value
        elif kind == "set":
            value = _subst(step[2], state)
            if value is None:
                return None
            state[step[1]] = value
        elif kind == "clobber":
            for name in step[1]:
                state.pop(name, None)
        elif kind == "store":
            address = _subst(step[1], state)
            value = _subst(step[3], state)
            if address is None or value is None:
                return None
            new_stores = (*new_stores, (address, step[2], value))
        elif kind == "swap":
            left = _subst(reg(step[1]), state)
            right = _subst(reg(step[2]), state)
            if left is None or right is None:
                return None
            state[step[1]] = right
            state[step[2]] = left
    return state, new_stores


def apply(effect: Effect, regs: dict[str, tuple], slot_base: int) -> dict[str, tuple] | None:
    """Run the effect on a symbolic register file.

    `slot_base` is the index of the first stack word this gadget consumes.
    Returns None when the gadget reads a register whose value is unknown.
    """
    result = apply_full(effect, regs, slot_base)
    return result[0] if result is not None else None
