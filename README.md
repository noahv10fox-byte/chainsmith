# chainsmith

[![CI](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml)
[![Coverage: 73%](https://img.shields.io/badge/coverage-87%25-brightgreen.svg?style=flat-square)](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml?query=Test)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Threshold: `--cov-fail-under=85` (coverage minus 2)_  
_Version: 0.24.0_

> **Build a ROP/JOP chain from a goal, then prove it in an emulator.**

`chainsmith` reads an x86-64 binary, models what every gadget does to the
registers and the stack, searches for a chain that reaches your goal, and emits
the exact words. z3 picks the values, and Unicorn runs the chain to check it.

This is the step after a gadget finder. A finder tells you which gadgets exist.
`chainsmith` tells you which gadgets to put in which order, and shows that the
result does what you asked.

```sh
$ chainsmith synth examples/target --goal rax=59 --goal rdi=0 --goal rsi=0 --goal rdx=0 --max-gadgets 5
chainsmith: 5 gadgets, 9 words, 72 bytes, verified
0x0000000000001000  pop rax ; ret
0x000000000000003b  value for slot 0
0x0000000000001002  pop rdi ; ret
0x0000000000000000  value for slot 2
0x0000000000001004  pop rsi ; ret
0x0000000000000000  value for slot 4
0x0000000000001006  pop rdx ; ret
0x0000000000000000  value for slot 6
0x000000000000100a  syscall
```

---


## ⚠️ Scope note: read this first

This is a **static analysis and emulation** tool.

- 📖 It **reads one file** you name on the command line. The target never starts.
- 🧪 It **runs the chain inside Unicorn**, a CPU emulator in your process. The
  chain never touches your real CPU, your kernel or the network.
- 🌐 It opens **no sockets** and sends **no traffic**.
- 🛡️ It contains **no exploit, payload, shellcode, C2 or evasion code**. The
  output is a list of addresses and values.
- 🔒 A verified chain is **not** a working exploit. You still need a bug, a
  control of RIP, and a way to place the payload.

**Allowed use:** your own binaries, CTF challenges, lab machines and targets
inside a signed engagement scope.

**Not allowed:** systems you do not own or have no written permission to test.
Follow the law where you live. The authors accept no liability for misuse.

---## Model and comparison check

This tool does **not** include a glibc heap model or comparison check.
The heap model and `tools/compare_glibc.py` live in the **heapcraft** repository.
For glibc comparison, see: <https://github.com/noahv10fox-byte/heapcraft>

---## ✨ What it does

| Step | Detail |
| --- | --- |
| 📦 **Load** | ELF64, PE32+ and raw x86-64 blobs |
| 🔍 **Find** | Every run that ends in `ret`, `syscall` or a register branch |
| 🧠 **Model** | Per-instruction effect: writes, reads, stack words, clobbers |
| 🌳 **Search** | Breadth first over chains, pruned to relevant gadgets |
| 🧮 **Solve** | z3 finds words that meet the goal and avoid the bad bytes |
| 💰 **Pick** | When several chains work, pick the cheapest (fewest words, then smaller gadgets) |
| ✅ **Verify** | Unicorn runs the chain and compares every goal register |

---


## 🚀 Quick start

```sh
python -m pip install .
chainsmith synth examples/target --goal rax=59 --goal rdi=0 --max-gadgets 5
```

Requires Python 3.9+, Capstone, z3-solver and Unicorn.

A raw code blob needs both addresses: `--raw --code-base` is where the bytes
live, `--base` is where your payload goes.

---

## Cómo interpretar la salida

Ejemplo real de `chainsmith synth` contra `examples/target` (un ELF pequeño con gadgets `pop rax/rdi/rsi/rdx ; ret` y `syscall`). Salida de la terminal, no inventada:

```sh
$ chainsmith synth examples/target --goal rax=59 --goal rdi=0 --goal rsi=0 --goal rdx=0 --max-gadgets 5
chainsmith: 5 gadgets, 9 words, 72 bytes, verified
0x0000000000001000  pop rax ; ret
0x000000000000003b  value for slot 0
0x0000000000001002  pop rdi ; ret
0x0000000000000000  value for slot 2
0x0000000000001004  pop rsi ; ret
0x0000000000000000  value for slot 4
0x0000000000001006  pop rdx ; ret
0x0000000000000000  value for slot 6
0x000000000000100a  syscall
```

How to read it (line by line):
- `0x0000000000001000  pop rax ; ret` is a gadget address. The CPU jumps there and runs that gadget.
- `0x000000000000003b  value for slot 0` is the 8-byte value that `pop rax` reads from the stack. Here it is `59` (`0x3b`), the value the goal asked for.
- The next pairs work the same way: `pop rdi` reads `0`, `pop rsi` reads `0`, `pop rdx` reads `0`.
- `0x000000000000100a  syscall` is the final gadget. It has no slot after it.
- A line like `chainsmith: no chain: cannot set rdi from the gadgets found` means the build failed. The text after `no chain:` names the missing requirement or the reason.

```sh
$ chainsmith synth examples/target --goal rax=59 --goal rdi=0 --goal rsi=0 --goal rdx=0 --max-gadgets 5 --json
{
  "file": "examples/target",
  "format": "ELF",
  "base": "0x400000",
  "size": 72,
  "verified": true,
  ...
}
```

---

## Prefix bytes

`--prefix HEX` prepends raw hex bytes before the payload, complementing
`--suffix`. Useful for NOP sleds or padding before the chain.

```sh
chainsmith synth target --goal rax=59 --prefix deadbeef --json
```

The `prefix_hex` field appears in JSON output, and `--max-bytes` accounts for
the prefix length.

## Development

```sh
python -m pip install -e .[dev]
python -m pytest -q
```

Tests must cover changed logic; coverage is checked in CI (>= 90%).

## 📄 License

MIT. See [LICENSE](LICENSE).
