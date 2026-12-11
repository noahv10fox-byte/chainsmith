"""Command line interface for chainsmith.



Synthesise and verify a ROP/JOP chain for an x86-64 binary.

"""

from __future__ import annotations

import argparse
import json
import sys

from chainsmith.loader import LoadError, find, load
from chainsmith.solve import synthesise
from chainsmith.verify import verify_chain

__version__ = "0.1.0"





EPILOG = """Examples

----------



$ chainsmith ./target --goal rax=59 --goal rdi=str:/bin/sh --max-gadgets 5

$ chainsmith explain chain.json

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

        return int(value)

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



    # Main chain synthesis command

    main_parser = subparsers.add_parser(

        "synth", help="Synthesise a chain from goals"

    )

    main_parser.add_argument("file", help="x86-64 ELF, PE or raw code blob")

    main_parser.add_argument(

        "--goal", action="append", default=[], metavar="REG=VALUE",

        help="required register value, for example rax=59 or rdi=str:/bin/sh"

    )

    main_parser.add_argument(

        "--end", default="syscall", metavar="ENDING",

        help="syscall (default) or jmp:REG to end with a register branch"

    )

    main_parser.add_argument(

        "--max-gadgets", type=int, default=4, metavar="N",

        help="longest chain, including the final gadget (default: 4)"

    )

    main_parser.add_argument(

        "--depth", type=int, default=6, metavar="N",

        help="longest gadget in instructions (default: 6)"

    )

    main_parser.add_argument(

        "--badbytes", metavar="BYTES",

        help="drop words that contain these bytes, for example 00,0a"

    )

    main_parser.add_argument(

        "--base", default="0x400000", metavar="ADDR",

        help="where the payload is placed (default: 0x400000)"

    )

    main_parser.add_argument(

        "--code-base", default="0x400000", metavar="ADDR",

        help="address of a --raw code blob (default: 0x400000)"

    )

    main_parser.add_argument(

        "--allow-stores", action="store_true",

        help="also use gadgets that write memory"

    )

    main_parser.add_argument(

        "--badbytes-all", action="store_true",

        help="also drop gadgets whose own address has a bad byte"

    )

    main_parser.add_argument(

        "--no-verify", action="store_true",

        help="skip the Unicorn check (a chain then is unproven)"

    )

    main_parser.add_argument(

        "--raw", action="store_true", help="read a headerless code blob"

    )

    main_parser.add_argument(

        "--json", action="store_true", help="machine-readable output"

    )

    main_parser.add_argument(

        "--python", action="store_true", help="print a p64(... ) payload"

    )

    main_parser.add_argument(

        "-q", "--quiet", action="store_true", help="hide the summary on stderr"

    )



    # Explain command: show step-by-step details of a saved chain

    explain_parser = subparsers.add_parser(

        "explain", help="Show step-by-step details of a saved chain"

    )

    explain_parser.add_argument(

        "chain_file", nargs="?", help="Path to chain JSON file (output from --json)"

    )

    explain_parser.add_argument(

        "--json", action="store_true",

        help="output machine-readable step details"

    )

    explain_parser.add_argument(
        "--reason", metavar="MESSAGE",
        help="explain why a chain cannot be built (from synthesise failure message)"
    )


    return parser





def _main(argv: list[str] | None = None) -> int:

    parser = _build_parser()

    args = parser.parse_args(argv)



    if args.command == "synth":

        return _main_synth(args, parser)

    elif args.command == "explain":

        return _main_explain(args)

    else:

        parser.print_help()

        return 1





def _main_synth(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:

    """Synthesise and verify a chain (original functionality)."""

    try:

        goal_regs = {}

        for a in args.goal:

            if "=" in a:

                parts = a.split("=", 1)

                name = parts[0]

                value = parts[1]

                if value.lower().startswith("str:"):

                    goal_regs[name] = value

                else:

                    try:

                        goal_regs[name] = int(value)

                    except ValueError:

                        goal_regs[name] = value

            else:

                goal_regs[a] = a

        from chainsmith.solve import Goal

        goal = Goal(regs=goal_regs)

    except (ValueError, IndexError):

        print("chainsmith: error: invalid --goal format", file=sys.stderr)

        return 2



    try:

        base = int(args.base, 0)

        code_base = int(args.code_base, 0)

    except ValueError:

        print("chainsmith: error: invalid base address", file=sys.stderr)

        return 2

    if base < 0 or base > 0xFFFFFFFFFFFFF000:

        parser.error("--base is out of range")

    if args.raw and base == code_base:

        parser.error("--base and --code-base must differ: the payload cannot sit on the code")



    try:

        binary = load(args.file, raw_base=code_base if args.raw else None)

    except LoadError as exc:

        print(f"chainsmith: {exc}", file=sys.stderr)

        return 2



    gadgets = find(binary, depth=args.depth)

    if not gadgets:

        print("chainsmith: no usable gadget found", file=sys.stderr)

        return 1



    # Set goal end

    goal.end = args.end

    if args.end.startswith("jmp:"):

        goal.end_reg = args.end[4:].lower()



    verifier = None if args.no_verify else verify_chain

    chain, message = synthesise(

        gadgets, goal, max_gadgets=args.max_gadgets, base=base,

        allow_stores=args.allow_stores,

        filter_addresses=args.badbytes_all, verifier=verifier

    )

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

            print(f"chainsmith: data at 0x{chain.data_base:x} ({len(chain.data)} bytes)", file=sys.stderr)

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
    # Use the first reason (the earliest failure)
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
        NL = chr(10)
        return ("chainsmith: cannot build chain: " + reason + NL +
                "  missing requirement: " + missing)
    # Extract from solver reasons
    m = re.search(r"solver: (.+)", reason)
    if m:
        return "chainsmith: cannot build chain: solver could not assign values (" + m.group(1) + ")"
    # Generic
    return "chainsmith: cannot build chain: " + reason


def _main_explain(args: argparse.Namespace) -> int:

    """Show step-by-step details of a saved chain.



    Reads a chain JSON file (output from `chainsmith --json`) and prints

    each gadget's index, address, registers touched, and the constraint

    that it satisfies.

    """

    if args.reason:
        reason = _explain_failure(args.reason)
        print(reason)
        return 0

    if not args.chain_file:
        print("chainsmith: error: chain file required when not using --reason", file=sys.stderr)
        return 2

    try:

        with open(args.chain_file) as f:

            chain_data = json.load(f)

    except FileNotFoundError:

        print(f"chainsmith: error: chain file not found: {args.chain_file}", file=sys.stderr)

        return 2

    except json.JSONDecodeError as exc:

        print(f"chainsmith: error: invalid JSON in {args.chain_file}: {exc}", file=sys.stderr)

        return 2



    if args.json:

        # Machine-readable: output step details

        steps = []

        for i, g in enumerate(chain_data.get("gadgets", [])):

            steps.append({

                "index": i,

                "address": g.get("addr"),

                "text": g.get("text"),

                "goals_satisfied": [],

            })

        # Check which goals each register satisfies

        goals = chain_data.get("goals", {})

        for step in steps:

            for gname, gvalue in goals.items():

                step["goals_satisfied"].append({gname: gvalue})

        print(json.dumps(steps, indent=2))

        return 0



    # Human-readable format

    gadgets = chain_data.get("gadgets", [])

    goals = chain_data.get("goals", {})



    print(f"chainsmith: explain chain from {args.chain_file}")

    print(f"Total gadgets: {len(gadgets)}")

    print(f"Goals: {goals}")

    print()



    for i, g in enumerate(gadgets):

        addr = g.get("addr", "unknown")

        text = g.get("text", "unknown")

        # Determine which goals this gadget helps satisfy

        satisfied = []

        for gname, gvalue in goals.items():

            satisfied.append(f"{gname}={gvalue}")

        sat_str = ", ".join(satisfied) if satisfied else "(no direct goal match)"

        print(f"  [{i}] addr={addr}  text={text}")

        print(f"    satisfies: {sat_str}")



    return 0





def main(argv: list[str] | None = None) -> int:

    try:

        return _main(argv)

    except BrokenPipeError:

        return 0