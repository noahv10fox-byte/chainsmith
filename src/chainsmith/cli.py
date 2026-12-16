"""Command line interface for chainsmith.

Synthesise and verify a ROP/JOP chain for an x86-64 binary.

"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from chainsmith import __version__
from chainsmith.analysis import Duplicate, duplicate_primitives
from chainsmith.catalog import Recipe, get_recipe, match, recipe_ids
from chainsmith.loader import LoadError, find, load
from chainsmith.model import MASK64
from chainsmith.solve import Goal, synthesise
from chainsmith.verify import verify_chain

EPILOG = """Examples

$ chainsmith synth ./target --goal rax=59 --goal rdi=str:/bin/sh --max-gadgets 5

$ chainsmith explain execve

$ chainsmith explain chain.json --verbose
"""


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


def _parse_goal_value(value: str) -> object:
    """Parse a goal register value.

    Handles integer values, string values (str: prefix), and arbitrary strings.
    """
    if value.lower().startswith("str:"):
        return value
    try:
        return int(value, 0)
    except ValueError:
        return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chainsmith",
        description="Synthesise and verify a ROP/JOP chain for an x86-64 binary.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument("-v", "--version", action="version", version="%(prog)s " + __version__)

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    main_parser = subparsers.add_parser("synth", help="Synthesise a chain from goals")
    main_parser.add_argument(
        "file", nargs="+", help="x86-64 ELF, PE or raw code blob (several allowed)"
    )
    main_parser.add_argument(
        "--goal",
        action="append",
        default=[],
        metavar="REG=VALUE",
        help="register value (rax=59, rdi=str:/bin/sh) or memory write (mem:ADDR=VALUE)",
    )
    main_parser.add_argument(
        "--end",
        default="syscall",
        metavar="ENDING",
        help="syscall (default), ret, pivot, jmp:REG or call:REG to end with a register branch",
    )
    main_parser.add_argument(
        "--max-gadgets",
        type=int,
        default=4,
        metavar="N",
        help="longest chain, including the final gadget (default: 4)",
    )
    main_parser.add_argument(
        "--depth",
        type=int,
        default=6,
        metavar="N",
        help="longest gadget in instructions (default: 6)",
    )
    main_parser.add_argument(
        "--badbytes",
        metavar="BYTES",
        help="drop words that contain these bytes, for example 00,0a",
    )
    main_parser.add_argument(
        "--base",
        default="0x400000",
        metavar="ADDR",
        help="where the payload is placed (default: 0x400000)",
    )
    main_parser.add_argument(
        "--code-base",
        default="0x400000",
        metavar="ADDR",
        help="address of a --raw code blob (default: 0x400000)",
    )
    main_parser.add_argument(
        "--allow-stores",
        action="store_true",
        help="also use gadgets that write memory (implied by mem: goals)",
    )
    main_parser.add_argument(
        "--badbytes-all",
        action="store_true",
        help="also drop gadgets whose own address has a bad byte",
    )
    main_parser.add_argument(
        "--no-verify",
        action="store_true",
        help="skip the Unicorn check (a chain then is unproven)",
    )
    main_parser.add_argument("--raw", action="store_true", help="read a headerless code blob")
    main_parser.add_argument("--json", action="store_true", help="machine-readable output")
    main_parser.add_argument("--python", action="store_true", help="print a p64(... ) payload")
    main_parser.add_argument(
        "--output",
        "-o",
        metavar="PATH",
        help="write the raw payload bytes (chain words + data) to this file",
    )
    main_parser.add_argument(
        "--pad",
        type=int,
        default=0,
        metavar="N",
        help="prepend N bytes before the chain (default: 0)",
    )
    main_parser.add_argument(
        "--pad-byte",
        type=lambda value: int(value, 0),
        default=0x41,
        metavar="BYTE",
        help="byte used by --pad (default: 0x41)",
    )
    main_parser.add_argument(
        "--align",
        action="store_true",
        help="prepend one plain ret gadget for 16-byte stack alignment",
    )
    main_parser.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        metavar="N",
        help="fail when the payload is larger than N bytes",
    )
    main_parser.add_argument(
        "--prefix",
        metavar="HEX",
        help="prepend raw hex bytes before the payload, for example deadbeef",
    )
    main_parser.add_argument(
        "--suffix",
        metavar="HEX",
        help="append raw hex bytes after the payload, for example deadbeef",
    )
    main_parser.add_argument(
        "-q", "--quiet", action="store_true", help="hide the summary on stderr"
    )
    main_parser.add_argument(
        "--verbose",
        action="store_true",
        help="warn about steps of the chain that repeat one primitive",
    )

    explain_parser = subparsers.add_parser(
        "explain", help="Explain a catalogue recipe, or the steps of a saved chain"
    )
    explain_parser.add_argument(
        "target",
        nargs="?",
        metavar="ID|CHAIN_JSON",
        help="a catalogue id (see the list) or a chain JSON file written by --json",
    )
    explain_parser.add_argument(
        "--json", action="store_true", help="output the same details as JSON"
    )
    explain_parser.add_argument(
        "--verbose",
        action="store_true",
        help="warn about steps of the chain that repeat one primitive",
    )
    explain_parser.add_argument(
        "--chain",
        metavar="CHAIN_JSON",
        help="with an id: say whether this chain fires the recipe",
    )
    explain_parser.add_argument(
        "--reason",
        metavar="MESSAGE",
        help="explain why a chain cannot be built (from synthesise failure message)",
    )
    return parser


def _main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "synth":
        return _main_synth(args, parser)
    if args.command == "explain":
        return _main_explain(args)
    parser.print_help()
    return 1


def _main_synth(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Synthesise and verify a chain."""
    try:
        goal_regs = {}
        memory_goals = {}
        for a in args.goal:
            if a.startswith("mem:") and "=" not in a:
                raise ValueError("memory goal needs mem:ADDR=VALUE")
            if "=" in a:
                parts = a.split("=", 1)
                name = parts[0]
                value = parts[1]
                if name.startswith("mem:"):
                    if value.lower().startswith("str:"):
                        raise ValueError("memory goal value must be a number")
                    address = int(name[4:], 0)
                    written = int(value, 0)
                    if not 0 <= address <= MASK64 or not 0 <= written <= MASK64:
                        raise ValueError("memory goal out of range")
                    memory_goals[address] = written
                elif value.lower().startswith("str:"):
                    goal_regs[name] = value
                else:
                    try:
                        goal_regs[name] = int(value, 0)
                    except ValueError:
                        goal_regs[name] = value
            else:
                goal_regs[a] = a
        goal = Goal(regs=goal_regs, writes=memory_goals)
    except (ValueError, IndexError):
        print("chainsmith: error: invalid --goal format", file=sys.stderr)
        return 2

    try:
        base = int(args.base, 0)
        code_base = int(args.code_base, 0)
    except ValueError:
        print("chainsmith: error: invalid base address", file=sys.stderr)
        return 2

    badbytes: frozenset[int] = frozenset()
    if args.badbytes:
        try:
            parts = args.badbytes.replace(",", " ").split()
            badbytes = frozenset(int(p, 16) for p in parts)
        except ValueError:
            print(
                "chainsmith: error: invalid --badbytes (use hex bytes, e.g. 00,0a)", file=sys.stderr
            )
            return 2
        if any(b < 0 or b > 255 for b in badbytes):
            print("chainsmith: error: --badbytes values must be 0..255", file=sys.stderr)
            return 2

    if base < 0 or base > 0xFFFFFFFFFFFFF000:
        parser.error("--base is out of range")
    if args.raw and base == code_base:
        parser.error("--base and --code-base must differ: the payload cannot sit on the code")

    binaries = []
    for path in args.file:
        try:
            binaries.append(load(path, raw_base=code_base if args.raw else None))
        except LoadError as exc:
            print(f"chainsmith: {exc}", file=sys.stderr)
            return 2

    gadgets = []
    for binary in binaries:
        gadgets.extend(find(binary, depth=args.depth))
    if not gadgets:
        print("chainsmith: no usable gadget found", file=sys.stderr)
        return 1

    goal.end = args.end
    if args.end.startswith("jmp:"):
        goal.end_reg = args.end[4:].lower()
    elif args.end.startswith("call:"):
        goal.end = "call"
        goal.end_reg = args.end[5:].lower()

    verifier = None if args.no_verify else verify_chain

    chain, message = synthesise(
        gadgets,
        goal,
        max_gadgets=args.max_gadgets,
        base=base,
        badbytes=badbytes,
        allow_stores=args.allow_stores,
        filter_addresses=args.badbytes_all,
        verifier=verifier,
    )

    if chain is None:
        if not args.quiet:
            print(f"chainsmith: no chain: {message}", file=sys.stderr)
            print(
                f"chainsmith: {len(gadgets)} usable gadgets in {binaries[0].fmt}", file=sys.stderr
            )
        return 1

    if args.pad < 0:
        parser.error("--pad must not be negative")
    if args.pad_byte < 0 or args.pad_byte > 255:
        parser.error("--pad-byte must be 0..255")
    prefix_bytes = b""
    if args.prefix:
        raw = args.prefix.replace(",", " ").replace("0x", "").replace(" ", "")
        if len(raw) % 2 != 0:
            parser.error("--prefix must be an even number of hex digits")
        try:
            prefix_bytes = bytes.fromhex(raw)
        except ValueError:
            parser.error("--prefix must be hex bytes, for example deadbeef")
    suffix_bytes = b""
    if args.suffix:
        raw = args.suffix.replace(",", " ").replace("0x", "").replace(" ", "")
        if len(raw) % 2 != 0:
            parser.error("--suffix must be an even number of hex digits")
        try:
            suffix_bytes = bytes.fromhex(raw)
        except ValueError:
            parser.error("--suffix must be hex bytes, for example deadbeef")
    if args.verbose:
        _warn_duplicates([gadget.text for gadget in chain.gadgets])

    align_word = b""
    align_addr = None
    if args.align:
        ret = None
        for g in gadgets:
            if (
                g.effect.ok
                and g.effect.terminator == "ret"
                and g.effect.pops == 0
                and g.effect.gap == 0
                and not g.effect.steps
                and not g.effect.stores
                and not g.effect.pivot
            ):
                if badbytes and badbytes.intersection(g.addr.to_bytes(8, "little")):
                    continue
                ret = g
                break
        if ret is None:
            print("chainsmith: no plain ret gadget found for --align", file=sys.stderr)
            return 1
        align_word = ret.addr.to_bytes(8, "little")
        align_addr = ret.addr
    pad = bytes([args.pad_byte]) * args.pad
    payload_bytes = (
        prefix_bytes
        + pad
        + align_word
        + b"".join(word.to_bytes(8, "little") for word in chain.words)
        + chain.data
        + suffix_bytes
    )
    if args.max_bytes is not None and args.max_bytes < 0:
        parser.error("--max-bytes must not be negative")
    if args.max_bytes is not None and len(payload_bytes) > args.max_bytes:
        print(
            f"chainsmith: payload is {len(payload_bytes)} bytes, over --max-bytes {args.max_bytes}",
            file=sys.stderr,
        )
        return 1
    if args.output:
        Path(args.output).write_bytes(payload_bytes)

    if args.json:
        payload = {
            "schema_version": 1,
            "file": args.file[0],
            "files": args.file,
            "formats": [b.fmt for b in binaries],
            "format": binaries[0].fmt,
            "base": f"0x{chain.base:x}",
            "size": chain.size,
            "verified": verifier is not None,
            "words": [f"0x{word:016x}" for word in chain.words],
            "data_base": f"0x{chain.data_base:x}" if chain.data else None,
            "data": chain.data.hex(),
            "gadgets": [
                {"addr": f"0x{g.addr:016x}", "offset": g.offset, "text": g.text}
                for g in chain.gadgets
            ],
            "goals": {
                name: (f"0x{value:x}" if not isinstance(value, tuple) else "data")
                for name, value in goal.regs.items()
            },
            "memory_goals": [
                {"addr": f"0x{address:x}", "value": f"0x{value:x}"}
                for address, value in sorted(goal.writes.items())
            ],
            "output": args.output,
            "payload_hex": payload_bytes.hex(),
            "bad_bytes": [f"0x{b:02x}" for b in sorted(badbytes)],
            "pad": args.pad,
            "pad_byte": args.pad_byte,
            "align": bool(args.align),
            "align_gadget": f"0x{align_addr:x}" if align_addr is not None else None,
            "max_bytes": args.max_bytes,
            "prefix_hex": prefix_bytes.hex() if prefix_bytes else None,
            "suffix_hex": suffix_bytes.hex() if suffix_bytes else None,
            "cost": {
                "gadgets": len(chain.gadgets),
                "words": len(chain.words),
                "data_bytes": len(chain.data),
                "total_bytes": len(payload_bytes),
            },
        }
        print(json.dumps(payload, indent=2))
        return 0

    if args.python:
        text = chain.python()
        if args.pad or prefix_bytes or suffix_bytes:
            chain_code = chain.python().replace("payload = b", "chain = b", 1)
            parts = []
            expr = "chain"
            if prefix_bytes:
                parts.append(f"prefix = bytes.fromhex('{prefix_bytes.hex()}')")
                expr = "prefix + " + expr
            if args.pad:
                parts.append(f"pad = bytes([{args.pad_byte}]) * {args.pad}")
                expr = "pad + " + expr
            parts.append(chain_code)
            if suffix_bytes:
                parts.append(f"suffix = bytes.fromhex('{suffix_bytes.hex()}')")
                expr = expr + " + suffix"
            parts.append(f"payload = {expr}")
            text = "\n".join(parts)
        print(text)
        return 0

    if not args.quiet:
        state = "verified" if verifier is not None else "UNVERIFIED"
        print(
            f"chainsmith: {len(chain.gadgets)} gadgets, {len(chain.words)} words, "
            f"{chain.size} bytes, {state}",
            file=sys.stderr,
        )
        if not args.quiet:
            print(
                f"chainsmith: payload {chain.payload_bytes} bytes total "
                f"({chain.size} chain + {len(chain.data)} data)",
                file=sys.stderr,
            )
        if chain.data:
            print(
                f"chainsmith: data at 0x{chain.data_base:x} ({len(chain.data)} bytes)",
                file=sys.stderr,
            )
    print(_render(chain, verifier is not None))
    return 0


def _explain_failure(message: str) -> str:
    """Explain why a chain cannot be built from a synthesise() failure message.

    synthesise() returns (Chain | None, str) where the str names the first
    missing requirement or failure reason. This function picks the first
    reason and highlights the missing requirement.
    """
    reasons = _split_reasons(message)
    if not reasons:
        return "chainsmith: cannot build chain: " + message
    return _format_reason(reasons[0])


def _split_reasons(message: str) -> list[str]:
    """Split a failure message into individual reasons.

    synthesise() joins reasons with '; '. Split on that separator.
    """
    if ";" in message:
        return [r.strip() for r in message.split(";")]
    return [message.strip()]


def _format_reason(reason: str) -> str:
    """Format a reason with the missing requirement highlighted."""
    # Extract the missing requirement from reasons like
    # "cannot set rax, rdi from the gadgets found"
    import re

    m = re.search(r"cannot set (.+?) from the gadgets found", reason)
    if m:
        missing = m.group(1)
        nl = chr(10)
        return f"chainsmith: cannot build chain: {reason}{nl}  missing requirement: {missing}"
    m = re.search(r"solver: (.+)", reason)
    if m:
        return "chainsmith: cannot build chain: solver could not assign values (" + m.group(1) + ")"
    return "chainsmith: cannot build chain: " + reason


def _goal_number(value: object) -> str | None:
    """A goal value as 0x-hex text, or None when it is not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"0x{value:x}"
    if isinstance(value, str):
        text = value.strip()
        if text.lower().startswith("str:"):
            return None
        try:
            return f"0x{int(text, 0):x}"
        except ValueError:
            return None
    return None


def _describe_step(text: str, goals: dict) -> tuple[str, str]:
    """The requirement a chain step satisfies, and why that step fits."""
    if text.startswith("value for slot"):
        slot = text.rsplit("slot", 1)[-1].strip()
        return (
            f"a stack word for slot {slot}",
            "the pop before this step reads this word from the chain",
        )
    words = text.split(";")[0].split()
    if not words:
        return "a step with no text", "the chain has an empty step"
    mnemonic = words[0]
    if mnemonic == "pop" and len(words) > 1:
        name = words[1]
        wanted = _goal_number(goals.get(name))
        if wanted is not None:
            return (
                f"set {name} to {wanted}",
                f"pops the next chain word into {name}, which the goal requires",
            )
        if name in goals:
            return (
                f"set {name} to a pointer",
                f"pops the next chain word into {name}; the chain places data there",
            )
        return (
            f"load a value into {name}",
            f"pops the next chain word into {name}, which a later step reads",
        )
    if mnemonic in ("mov", "movabs") and len(words) > 2:
        return (
            f"set {words[1]} to {words[2]}",
            "writes the constant in the gadget, so the chain needs no word for it",
        )
    if mnemonic == "syscall":
        wanted = _goal_number(goals.get("rax"))
        if wanted is not None:
            return (
                "end the chain on a syscall",
                f"the syscall enters the kernel and rax holds {wanted}",
            )
        return "end the chain on a syscall", "the syscall enters the kernel and ends the chain"
    if mnemonic in ("jmp", "call") and len(words) > 1:
        return (
            f"branch through {words[1]}",
            f"the chain ends by jumping to the address in {words[1]}",
        )
    if mnemonic in ("add", "sub", "xor", "and", "or", "inc", "dec", "xchg"):
        return (
            f"compute {words[0]} {words[1] if len(words) > 1 else ''}".strip(),
            "the gadget changes a register in place and needs no stack word",
        )
    return f"run {words[0]}", "the chain needs this gadget to reach the goal"


def _chain_steps(chain_data: dict) -> list[dict]:
    """Every step of a saved chain with the requirement it satisfies."""
    goals = chain_data.get("goals") or {}
    gadgets = chain_data.get("gadgets") or []
    steps = []
    for index, gadget in enumerate(gadgets):
        text = str(gadget.get("text") or "unknown")
        requirement, why = _describe_step(text, goals)
        steps.append(
            {
                "index": index,
                "address": gadget.get("addr"),
                "text": text,
                "requirement": requirement,
                "why": why,
            }
        )
    return steps


def _warn_duplicates(texts: list[str]) -> list[Duplicate]:
    """Print a warning for every pair of steps that repeats one primitive."""
    duplicates = duplicate_primitives(texts)
    for duplicate in duplicates:
        print(duplicate.warning(), file=sys.stderr)
    return duplicates


def _duplicates_json(duplicates: list[Duplicate]) -> list[dict]:
    return [
        {
            "first": item.first,
            "second": item.second,
            "primitive": item.primitive,
            "register": item.target,
            "words_saved": item.words_saved,
        }
        for item in duplicates
    ]


def _unknown_target(target: str) -> int:
    print(f"chainsmith: error: no chain recipe or chain file named: {target}", file=sys.stderr)
    print("chainsmith: valid ids: " + ", ".join(recipe_ids()), file=sys.stderr)
    return 2


def _read_chain(path: str) -> tuple[dict | None, int]:
    try:
        with open(path) as handle:
            loaded = json.load(handle)
    except FileNotFoundError:
        print(f"chainsmith: error: chain file not found: {path}", file=sys.stderr)
        return None, 2
    except json.JSONDecodeError as exc:
        print(f"chainsmith: error: invalid JSON in {path}: {exc}", file=sys.stderr)
        return None, 2
    except OSError as exc:
        print(f"chainsmith: error: cannot read {path}: {exc}", file=sys.stderr)
        return None, 2
    if not isinstance(loaded, dict):
        print(f"chainsmith: error: {path} is not a chain JSON object", file=sys.stderr)
        return None, 2
    return loaded, 0


def _explain_recipe(recipe: Recipe, args: argparse.Namespace) -> int:
    """Show the steps of a catalogue recipe, and why each step fits."""
    chain_data = None
    if args.chain:
        loaded, code = _read_chain(args.chain)
        if loaded is None:
            return code
        chain_data = loaded

    steps = [
        {"index": index, "gadget": step.gadget, "requirement": step.need, "why": step.why}
        for index, step in enumerate(recipe.steps)
    ]
    if args.json:
        payload: dict = {
            "kind": "recipe",
            "id": recipe.id,
            "summary": recipe.summary,
            "requires": recipe.requires,
            "end": recipe.end,
            "steps": steps,
        }
        if chain_data is not None:
            result = match(recipe, chain_data)
            payload["chain"] = {
                "file": args.chain,
                "fires": result.fires,
                "missing": list(result.missing),
            }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"chainsmith: explain chain recipe {recipe.id}: {recipe.summary}")
    needs = ", ".join(f"{name}={value}" for name, value in recipe.requires.items())
    print(f"Requirements: {needs}, end={recipe.end}")
    print()
    for step in steps:
        print(f"  [{step['index']}] {step['gadget']}")
        print(f"      requirement: {step['requirement']}")
        print(f"      why: {step['why']}")
    if chain_data is not None:
        result = match(recipe, chain_data)
        if result.fires:
            print(f"\n{args.chain} fires {recipe.id}: every requirement is met")
        else:
            print(f"\n{args.chain} does not fire {recipe.id}: {', '.join(result.missing)}")
    return 0


def _explain_chain(target: str, args: argparse.Namespace) -> int:
    """Show the steps of a saved chain with the requirement each one satisfies."""
    chain_data, code = _read_chain(target)
    if chain_data is None:
        return code
    steps = _chain_steps(chain_data)
    gadgets = chain_data.get("gadgets") or []
    texts = [str(gadget.get("text") or "") for gadget in gadgets]
    duplicates = _warn_duplicates(texts) if args.verbose else duplicate_primitives(texts)

    if args.json:
        print(
            json.dumps(
                {
                    "kind": "chain",
                    "file": target,
                    "goals": chain_data.get("goals") or {},
                    "steps": steps,
                    "mergeable": _duplicates_json(duplicates),
                },
                indent=2,
            )
        )
        return 0

    print(f"chainsmith: explain chain from {target}")
    print(f"Total gadgets: {len(gadgets)}")
    print(f"Goals: {chain_data.get('goals') or {}}")
    print()
    for step in steps:
        print(f"  [{step['index']}] addr={step['address']}  text={step['text']}")
        print(f"      requirement: {step['requirement']}")
        print(f"      why: {step['why']}")
    return 0


def _main_explain(args: argparse.Namespace) -> int:
    """Explain a catalogue recipe or the steps of a saved chain."""
    if args.reason:
        print(_explain_failure(args.reason))
        return 0
    if not args.target:
        print(
            "chainsmith: error: give a catalogue id or a chain file when not using --reason",
            file=sys.stderr,
        )
        print("chainsmith: valid ids: " + ", ".join(recipe_ids()), file=sys.stderr)
        return 2

    recipe = get_recipe(args.target)
    if recipe is not None:
        return _explain_recipe(recipe, args)
    if Path(args.target).exists():
        return _explain_chain(args.target, args)
    return _unknown_target(args.target)


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:
        return 0
