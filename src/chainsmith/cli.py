"""Command-line interface for chainsmith."""

from __future__ import annotations

import argparse
import json
import re
import sys

from . import __version__
from .loader import LoadError, find, load
from .solve import Goal, synthesise
from .verify import VerifyError, verify_chain

GOAL_REGS = frozenset({
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10",
    "r11", "r12", "r13", "r14", "r15",
})

_EPILOG = (
    "Static analysis and emulation only: chainsmith reads one file, builds a\n"
    "chain and runs it inside Unicorn, never on the host. Use it on binaries you\n"
    "own or have written permission to analyse."
)


def _parse_badbytes(text: str) -> frozenset[int]:
    values = set()
    for token in re.split(r"[,\s|]+", text.strip()):
        if not token:
            continue
        token = token.lower()
        if token.startswith("0x"):
            token = token[2:]
        if len(token) == 1:
            token = "0" + token
        if len(token) != 2 or any(char not in "0123456789abcdef" for char in token):
            raise ValueError(f"bad byte value {token!r}")
        values.add(int(token, 16))
    if not values:
        raise ValueError("no bad bytes given")
    return frozenset(values)


def _parse_goals(values: list[str]) -> Goal:
    regs: dict[str, object] = {}
    data: list[bytes] = []
    for text in values:
        if "=" not in text:
            raise ValueError(f"goal must be REG=VALUE, got {text!r}")
        name, value = (part.strip() for part in text.split("=", 1))
        name = name.lower()
        if name not in GOAL_REGS:
            raise ValueError(f"unknown goal register {name!r}")
        if name in regs:
            raise ValueError(f"goal register {name} is given twice")
        if value.lower().startswith("str:"):
            blob = value[4:].encode("utf-8") + b"\0"
            data.append(blob)
            regs[name] = ("data", len(data) - 1)
            continue
        try:
            number = int(value, 0)
        except ValueError as exc:
            raise ValueError(f"goal {name} needs a number or str:TEXT, got {value!r}") from exc
        if number < 0 or number > 0xFFFFFFFFFFFFFFFF:
            raise ValueError(f"goal {name} is out of range")
        regs[name] = number
    if not regs:
        raise ValueError("give at least one --goal")
    return Goal(regs, data)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chainsmith",
        description="Synthesise and verify a ROP/JOP chain for an x86-64 binary.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", help="x86-64 ELF, PE or raw code blob")
    parser.add_argument("-v", "--version", action="version", version="%(prog)s " + __version__)
    parser.add_argument("--goal", action="append", default=[], metavar="REG=VALUE",
                        help="required register value, for example rax=59 or rdi=str:/bin/sh")
    parser.add_argument("--end", default="syscall", metavar="ENDING",
                        help="syscall (default) or jmp:REG to end with a register branch")
    parser.add_argument("--max-gadgets", type=int, default=4, metavar="N",
                        help="longest chain, including the final gadget (default: 4)")
    parser.add_argument("--depth", type=int, default=6, metavar="N",
                        help="longest gadget in instructions (default: 6)")
    parser.add_argument("--badbytes", metavar="BYTES",
                        help="drop words that contain these bytes, for example 00,0a")
    parser.add_argument("--base", default="0x400000", metavar="ADDR",
                        help="where the payload is placed (default: 0x400000)")
    parser.add_argument("--code-base", default="0x400000", metavar="ADDR",
                        help="address of a --raw code blob (default: 0x400000)")
    parser.add_argument("--allow-stores", action="store_true",
                        help="also use gadgets that write memory")
    parser.add_argument("--badbytes-all", action="store_true",
                        help="also drop gadgets whose own address has a bad byte")
    parser.add_argument("--no-verify", action="store_true",
                        help="skip the Unicorn check (a chain then is unproven)")
    parser.add_argument("--raw", action="store_true", help="read a headerless code blob")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--python", action="store_true", help="print a p64 payload")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide the summary")
    return parser


def _render(chain, verified: bool) -> str:
    lines = []
    index = 0
    for gadget in chain.gadgets:
        lines.append(f"0x{gadget.addr:016x}  {gadget.text}")
        for offset in range(gadget.effect.pops):
            word = chain.words[index + 1 + offset]
            lines.append(f"0x{word:016x}  value for slot {index + offset}")
        index += 1 + gadget.effect.pops
    return "\n".join(lines)


def _main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.max_gadgets < 1 or args.max_gadgets > 12:
        parser.error("--max-gadgets must be between 1 and 12")
    if args.depth < 1 or args.depth > 16:
        parser.error("--depth must be between 1 and 16")

    end = args.end
    end_reg = None
    if end.startswith("jmp:"):
        end, end_reg = "jmp", end[4:].lower()
        if end_reg not in GOAL_REGS:
            parser.error(f"--end jmp:{end_reg} is not a general register")
    elif end != "syscall":
        parser.error("--end must be syscall or jmp:REG")

    try:
        goal = _parse_goals(args.goal)
        badbytes = _parse_badbytes(args.badbytes) if args.badbytes else frozenset()
        base = int(args.base, 0)
        code_base = int(args.code_base, 0)
    except ValueError as exc:
        parser.error(str(exc))
    if base < 0 or base > 0xFFFFFFFFFFFFF000:
        parser.error("--base is out of range")
    if args.raw and base == code_base:
        parser.error("--base and --code-base must differ: the payload cannot sit on the code")
    goal.end, goal.end_reg = end, end_reg

    try:
        binary = load(args.file, raw_base=code_base if args.raw else None)
    except LoadError as exc:
        print(f"chainsmith: {exc}", file=sys.stderr)
        return 2

    gadgets = find(binary, depth=args.depth)
    if not gadgets:
        print("chainsmith: no usable gadget found", file=sys.stderr)
        return 1

    verifier = None if args.no_verify else verify_chain
    chain, message = synthesise(gadgets, goal, max_gadgets=args.max_gadgets, base=base,
                                badbytes=badbytes, allow_stores=args.allow_stores,
                                filter_addresses=args.badbytes_all, verifier=verifier)
    if chain is None:
        if not args.quiet:
            print(f"chainsmith: no chain: {message}", file=sys.stderr)
            print(f"chainsmith: {len(gadgets)} usable gadgets in {binary.fmt}", file=sys.stderr)
        return 1

    if args.json:
        payload = {
            "file": args.file,
            "format": binary.fmt,
            "base": f"0x{chain.base:x}",
            "size": chain.size,
            "verified": verifier is not None,
            "words": [f"0x{word:016x}" for word in chain.words],
            "data_base": f"0x{chain.data_base:x}" if chain.data else None,
            "data": chain.data.hex(),
            "gadgets": [{"addr": f"0x{g.addr:016x}", "text": g.text} for g in chain.gadgets],
            "goals": {name: (f"0x{value:x}" if not isinstance(value, tuple) else "data")
                      for name, value in goal.regs.items()},
        }
        print(json.dumps(payload, indent=2))
        return 0
    if args.python:
        print(chain.python())
        return 0

    if not args.quiet:
        state = "verified" if verifier is not None else "UNVERIFIED"
        print(f"chainsmith: {len(chain.gadgets)} gadgets, {len(chain.words)} words, "
              f"{chain.size} bytes, {state}", file=sys.stderr)
        if chain.data:
            print(f"chainsmith: data at 0x{chain.data_base:x} ({len(chain.data)} bytes)",
                  file=sys.stderr)
    print(_render(chain, verifier is not None))
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:
        return 0
    except VerifyError as exc:
        print(f"chainsmith: verification error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
