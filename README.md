# chainsmith

[![CI](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml)
[![Coverage: 73%](https://img.shields.io/badge/coverage-87%25-brightgreen.svg?style=flat-square)](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml?query=Test)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Threshold: `--cov-fail-under=85` (coverage minus 2)_  
_Version: 0.25.0_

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
  "words": [
    "0x0000000000001000",
    "0x000000000000003b",
    "0x0000000000001002",
    "0x0000000000000000",
    "0x0000000000001004",
    "0x0000000000000000",
    "0x0000000000001006",
    "0x0000000000000000",
    "0x000000000000100a"
  ],
  "data_base": null,
  "data": "",
  "gadgets": [
    {
      "addr": "0x0000000000001000",
      "offset": 64,
      "text": "pop rax ; ret"
    },
    {
      "addr": "0x0000000000001002",
      "offset": 66,
      "text": "pop rdi ; ret"
    },
    {
      "addr": "0x0000000000001004",
      "offset": 68,
      "text": "pop rsi ; ret"
    },
    {
      "addr": "0x0000000000001006",
      "offset": 70,
      "text": "pop rdx ; ret"
    },
    {
      "addr": "0x000000000000100a",
      "offset": 74,
      "text": "syscall"
    }
  ],
  "goals": {
    "rax": "0x3b",
    "rdi": "0x0",
    "rsi": "0x0",
    "rdx": "0x0"
  }
}
```

Y `explain --reason` para mostrar por qué no se pudo construir una cadena:

```sh
$ chainsmith explain --reason "cannot set rax, rdi from the gadgets found"
chainsmith: cannot build chain: cannot set rax, rdi from the gadgets found
  missing requirement: rax, rdi
```

```sh
chainsmith ./gadgets.bin --raw --code-base 0x400000 --base 0x7ffffffde000 \
        --goal rax=59 --goal rdi=str:/bin/sh
```

---


## 🛠️ Options

| Option | Meaning |
| --- | --- |
| `--goal REG=VALUE` | A register value (`rax=59`, `rdi=str:TEXT`) or a 64-bit memory write (`mem:ADDR=VALUE`). Repeat it |
| `--end syscall` | End on a syscall (default) |
| `--end jmp:REG` | End on a register branch through `REG` |
| `--end call:REG` | End on a call through `REG` (JOP) |
| `--max-gadgets N` | Longest chain, including the final gadget (default 4) |
| `--depth N` | Longest gadget in instructions (default 6) |
| `--badbytes BYTES` | No solved word may contain these bytes, e.g. `00,0a` |
| `--badbytes-all` | Also drop gadgets whose own address has a bad byte |
| `--base ADDR` | Where the payload is placed (default `0x400000`) |
| `--code-base ADDR` | Where a `--raw` blob lives (default `0x400000`) |
| `--allow-stores` | Also use gadgets that write memory (implied by `mem:` goals) |
| `--no-verify` | Skip the emulator. The chain is then **unproven** |
| `--json` / `--python` | Machine-readable output, or a `p64(...)` payload |
| `--output PATH` | Write the raw payload bytes to a file |
| `--pad N` | Prepend `N` bytes before the chain (default `0x41`) |
| `--pad-byte BYTE` | Byte used by `--pad` (default `0x41`) |
| `--align` | Prepend one plain `ret` gadget for 16-byte stack alignment |
| `--max-bytes N` | Fail when the final payload is larger than `N` bytes |
| `--suffix HEX` | Append raw hex bytes after the payload |
| `-q, --quiet` | Hide the summary on stderr |
| `--verbose` | Warn about adjacent steps that repeat one primitive |

Exit codes: `0` chain found, `1` no chain, `2` bad input.

### Goal syntax

```sh
--goal rax=59                 # decimal
--goal rdx=0x1000             # hex
--goal rdi=str:/bin/sh        # pointer to a string placed after the chain
```

A `str:` goal puts the bytes in the payload buffer, aligned after the chain, and
uses that address. The verifier checks the bytes are really in memory.

### Memory goals

`--goal mem:ADDR=VALUE` asks the chain to store a 64-bit `VALUE` at `ADDR`.
Store gadgets are allowed automatically for a memory goal, and the z3 solver
constrains both the store address and the value. Unicorn maps the target page,
runs the store, and checks the 8 bytes at `ADDR` after the chain.

```sh
$ python -c "open('/tmp/mem.bin','wb').write(bytes.fromhex('58c35bc3488918c30f05'))"
$ chainsmith synth /tmp/mem.bin --raw --code-base 0x400000 --base 0x500000 \
    --goal mem:0x600000=0x1122334455667788 --max-gadgets 4
chainsmith: 4 gadgets, 6 words, 48 bytes, verified
chainsmith: payload 48 bytes total (48 chain + 0 data)
0x0000000000400000  pop rax ; ret
0x0000000000600000  value for slot 0
0x0000000000400002  pop rbx ; ret
0x1122334455667788  value for slot 2
0x0000000000400004  mov qword ptr [rax], rbx ; ret
0x0000000000400008  syscall
```

`--json` adds `memory_goals` as a list of `{"addr": "0x...", "value": "0x..."}`
(empty when the goal has no memory writes). `schema_version` stays `1`. A memory
goal can be combined with register goals and with `--badbytes`.

Limits: only 8-byte stores are modelled by `mem:` goals. A 4-byte store such as
`mov dword ptr [rax], ebx ; ret` fails with `no 8-byte store writes memory at
0x...`. The verifier maps the target page so the store can run, and it does not
check whether that page is writable in the real process. Memory loads are still
not modelled.

---


## 🔎 Explain

`chainsmith explain` answers "what must be true for this chain?". It reads a
recipe from the catalogue, or a chain you saved with `synth --json`. Each step
comes with the requirement it satisfies and why that step fits it.

```sh
$ chainsmith explain mprotect
chainsmith: explain chain recipe mprotect: mprotect(page, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC)
Requirements: rax=0xa, rdi=any, rsi=0x1000, rdx=0x7, end=syscall

  [0] pop rax ; ret
      requirement: rax must hold the mprotect syscall number, 0xa
      why: a pop sets rax in one gadget and does not disturb the other arguments
  [1] pop rdi ; ret
      requirement: rdi must point to a page boundary
      why: pop rdi takes the address from the next chain word, so a str: goal can place the bytes
  [2] pop rsi ; ret
      requirement: rsi must hold the length to change, at least one page (0x1000)
      why: pop rsi takes the value from the next chain word, and the empty value is zero
  [3] pop rdx ; ret
      requirement: rdx must be 0x7, the bits for read, write and execute
      why: pop rdx takes the value from the next chain word, and the empty value is zero
  [4] syscall
      requirement: the chain must end on the syscall with rax = 0xa
      why: the kernel changes the page permissions and returns to the chain
```

### Catalogue

| Id | Chain | Requirements |
| --- | --- | --- |
| `execve` | `execve('/bin/sh', NULL, NULL)` | `rax=0x3b rdi=any rsi=0 rdx=0` |
| `write` | `write(1, buf, len)` | `rax=0x1 rdi=1 rsi=any rdx=any` |
| `mprotect` | `mprotect(page, 0x1000, PROT_READ\|PROT_WRITE\|PROT_EXEC)` | `rax=0xa rdi=any rsi=0x1000 rdx=0x7` |
| `exit` | `exit(0)`: stop the process | `rax=0x3c rdi=0` |

`any` accepts every value, because the chain places that pointer itself.

Two of the recipes are for a second stage. `mprotect` ends on the syscall that
makes a page readable, writable and executable. `exit` ends on the syscall that
stops the process, so the chain needs no return address.

### Text and JSON

`explain <id>` prints one block per step. `--json` prints the same data as an
object with `kind`, `id`, `summary`, `requires`, `end` and `steps`:

```sh
chainsmith explain exit --json
```

With a chain file, `explain` shows the requirement each saved step satisfies:

```sh
chainsmith explain chain.json
chainsmith explain chain.json --json
```

`explain <id> --chain chain.json` says whether that chain fires the recipe:

```sh
$ chainsmith explain execve --chain chain.json
...
chain.json does not fire execve: rdi is not set (needs any), rsi is not set (needs 0), rdx is not set (needs 0)
```

Exit codes: `0` the recipe or the chain was explained, `2` the id is not in the
catalogue and no file has that name. The message lists the valid ids:

```sh
$ chainsmith explain nope
chainsmith: error: no chain recipe or chain file named: nope
chainsmith: valid ids: execve, exit, mprotect, write
```

### Repeated primitives

A chain can apply the same primitive to the same register twice in a row. Then
the second step overwrites the first, or the two steps are one bigger step, so
one step and its word are dead. `--verbose` warns about every such pair, on
`synth` and on `explain <chain.json>`:

```sh
$ chainsmith explain chain.json --verbose
chainsmith: warning: steps 0 and 1 repeat the primitive 'pop rax' on rax; the two steps can be merged into one and save 2 word(s)
```

Only adjacent steps count, because a step in between could read the value the
first one wrote. A `pop` pair says 2 words, because a `pop` also consumes its
value word. Without `--verbose` the warning stays quiet. `--json` puts the pairs
in `mergeable`.

---


## 🧠 How it works

1. **Model.** Each gadget is decoded and turned into ordered steps: `set`,
   `pop`, `swap`, `store`, `clobber`, then a terminator. An instruction outside
   the modelled subset makes the gadget unusable. The tool never guesses.
2. **Search.** A node holds a symbolic register file: each value is a constant,
   a chain word, or an operation on those. A gadget applies only when every
   register it reads already has a value. Breadth first on gadget count gives
   the shortest chain first.
3. **Solve.** When a node reaches the goal, z3 assigns every chain word. Two
   kinds of constraint go in: the goal, and the bad bytes on every word.
4. **Verify.** Unicorn maps the gadget bytes at their real addresses and the
   payload at `--base`. It starts at the first gadget and stops on the
   terminator. Every goal register is read back and compared. A chain that
   fails is dropped and the search continues.

---

## Chain endings

By default the chain ends with a syscall. `--end ret` (or `pivot`,
`jmp:REG`, or `call:REG`) changes the final gadget so the chain can return to a
controlled address, move the stack, branch, or call a target:

```sh
$ chainsmith synth target --goal rax=59 --goal rdi=0 --end ret --max-gadgets 5
```

Limits: `ret` needs at least one gadget whose terminator is `ret`; otherwise
synthesis fails with "no gadget ends in ret". Verification emulates the chain
and stops on the terminator.

## Call endings

`--end call:REG` ends the chain on a `call REG` gadget, for JOP-style chains.
The target register must already hold a value (usually set by a goal):

```sh
$ python -c "open('/tmp/call.bin','wb').write(bytes.fromhex('58c3ffd0'))"
$ chainsmith synth /tmp/call.bin --raw --code-base 0x400000 --base 0x500000 \
    --goal rax=0x401000 --end call:rax --max-gadgets 2 --json
```

```json
{
  "verified": true,
  "words": [
    "0x0000000000400000",
    "0x0000000000401000",
    "0x0000000000400002"
  ],
  "gadgets": [
    {"addr": "0x0000000000400000", "offset": 0, "text": "pop rax ; ret"},
    {"addr": "0x0000000000400002", "offset": 2, "text": "call rax"}
  ]
}
```

Limits: `call:REG` needs a gadget that ends in `call REG` and a chain that sets
`REG`; otherwise synthesis fails with "no gadget ends in call through REG".
Verification stops at the call instruction, so the callee is not emulated.

## Payload size limit

`--max-bytes N` fails when the final payload is larger than `N` bytes. The
count includes `--pad`, `--align`, the data bytes and `--suffix`.

```sh
$ chainsmith synth ./blob --raw --code-base 0x400000 --base 0x500000 --goal rax=1 --max-gadgets 2 --max-bytes 16
chainsmith: payload is 24 bytes, over --max-bytes 16
```

Limit: this checks the final payload size only. It does not search for a
shorter chain.

## Suffix bytes

`--suffix HEX` appends raw hex bytes after the payload (after the chain words
and the data). Use it to place a function address or a next-stage pointer right
after the chain.

```sh
$ python -c "open('/tmp/sfx.bin','wb').write(bytes.fromhex('58c30f05'))"
$ chainsmith synth /tmp/sfx.bin --raw --code-base 0x400000 --base 0x500000 --goal rax=59 --max-gadgets 2 --suffix deadbeef --json
```

```json
{
  "payload_hex": "00004000000000003b000000000000000200400000000000deadbeef",
  "suffix_hex": "deadbeef",
  "cost": {
    "gadgets": 2,
    "words": 3,
    "data_bytes": 0,
    "total_bytes": 28
  }
}
```

The JSON field `suffix_hex` is `null` when no suffix is used (`schema_version`
stays `1`).

Limits: the suffix is appended as given; it is not checked against
`--badbytes`. The bytes are counted in `cost.total_bytes`, in `--max-bytes` and
in `--output`.

## Stack alignment

`--align` prepends one plain `ret` gadget before the chain. Use it when the
target needs 16-byte stack alignment.

```sh
$ chainsmith synth ./blob --raw --code-base 0x400000 --base 0x500000 --goal rax=1 --max-gadgets 2 --align --json
```

```json
{
  "align": true,
  "align_gadget": "0x400000",
  "payload_hex": "0000400000000000..."
}
```

Limits: `--align` needs a plain `ret` gadget in the binary. It does not check
the stack pointer value at run time.

## Padding before the chain

`--pad N` adds `N` bytes (`0x41`) before the chain. Use it to fill the offset
to the return address so the output is ready to send.

```sh
$ chainsmith synth ./blob --raw --code-base 0x400000 --base 0x500000 --goal rax=1 --max-gadgets 2 --pad 16 --json
```

```json
{
  "pad": 16,
  "pad_byte": 65,
  "cost": {"total_bytes": 40},
  "payload_hex": "4141414141414141414141414141414100004000..."
}
```

Limits: padding defaults to byte `0x41`; use `--pad-byte` to change it. The
padding is included in `payload_hex`, in `--output` and in
`cost.total_bytes`.

## Bad bytes

The synthesiser now honours `--badbytes` (it was parsed but ignored before).
Pass a comma or space separated list of hex bytes and the chain and payload
avoid them:

```sh
$ chainsmith synth ./target --goal rax=59 --badbytes 00,0a
chainsmith: 4 gadgets, 5 words, 40 bytes, verified
```

When no chain fits the bad bytes, the tool says so:

```sh
$ chainsmith synth ./target --goal rax=59 --badbytes ff
chainsmith: no chain: solver: no value assignment satisfies the goal and the bad bytes
```

The JSON report lists them under `bad_bytes`.

Limits: `--badbytes` filters both gadget addresses and the solved words; it
does not rewrite a gadget that contains a bad byte in its bytes.

## Payload bytes in JSON

The JSON report now includes `payload_hex`: the full payload (chain words plus
data, and any `--suffix` bytes, little-endian) as a hex string, ready to paste
into an exploit:

```json
{
  "payload_hex": "00000000004000000700000000000000..."
}
```

## Writing the payload to a file

`--output PATH` (or `-o PATH`) writes the raw payload bytes (chain words plus
data, and any `--suffix` bytes, little-endian) to a file. The JSON report adds an `output` field with the
path (or `null` when not used). Nothing is written when no chain is found.

```sh
$ chainsmith synth examples/target --goal rax=59 --goal rdi=0 --max-gadgets 5 -o payload.bin
```

Limits: the file contains only the chain and data bytes; it does not include
gadget addresses or a loader. Use `--python` for a pwntools-style snippet.


## Gadget offsets

The JSON report now includes, for each gadget, its `offset` in the input file
(byte index of the gadget's first instruction). It is `null` when the gadget
address does not map to any file byte (for example a raw blob loaded at a
virtual address, or an address outside every segment). Useful to locate or patch
the gadget in the binary.

Limits: offsets are per-gadget and reflect the first instruction only; a gadget
that spans a segment boundary is not reported. Raw blobs use 0-based file
offsets.



## 📏 Limits

- **x86-64 only.** 32-bit and ARM would need a second model.
- **One gadget per effect.** Two gadgets with the same effect are collapsed to
  the shorter one. Alternate addresses are not listed; the chain only needs one.
- **Stack moves must be 64-bit and by a whole word.** `add rsp, 0x28 ; ret` is
  modelled: the chain gets five filler words. `add esp, N` zero-extends rsp, and
  `and rsp, -16` computes it, so both are rejected.
- **The search is a beam.** At each depth the best 3,000 states are kept, from a
  pool of 2,000 relevant gadgets. A 690 KB DLL (kernel32) takes about 18 s. A 2 MB
  DLL with 5,000 distinct gadget effects does not fit: lower `--depth` or give
  fewer goals.
- **Modelled instructions only.** Memory reads (`mov rax, [rbx]`), `push`, `popf`, string ops and SSE are
  rejected. `leave; ret` is supported as a stack-pivot ending (`--end pivot`).
- **Memory goals are 64-bit stores only.** `--goal mem:ADDR=VALUE` needs an
  8-byte store gadget; 4-byte and smaller stores are not modelled yet. Memory
  loads are still rejected.
- **Bad bytes apply to solved words.** Gadget addresses are fixed by the binary.
  Use `--badbytes-all` to drop gadgets whose address contains a bad byte.
- **Search may miss chains.** z3-solver 5.5.0 reports `unsat` for some
  satisfiable `Extract` constraints over sums. `chainsmith` uses byte masks
  instead, and re-checks every model in Python before using it.
- **Search is exponential.** `--max-gadgets 6` with thousands of gadgets is
  slow. The tool stops at 400,000 states.
- **Cost choice is local to one depth.** When several chains solve the goal at
  the same gadget depth, chainsmith picks the one with fewer words and then
  smaller gadgets. It does not search deeper for a longer but smaller chain.

  Example (raw blob with two gadgets that both set `rax`, one cheap and one with an extra `pop rbx`): the solver picks the 3-word chain, not the 4-word one.

  ```sh
  $ chainsmith synth two.bin --raw --code-base 0x400000 --base 0x500000 --goal rax=59 --max-gadgets 2 --no-verify
  chainsmith: 2 gadgets, 3 words, 24 bytes, UNVERIFIED
  0x0000000000400000  pop rax ; ret
  0x000000000000003b  value for slot 0
  0x0000000000400010  syscall
  ```

### Performance (measured)

Synthetic test corpus (100 `synth` runs on a 3-gadget ELF, `--no-verify`, this
Windows PC, Python 3.10): 0.36 s total. The test sets a loose 20 s limit.

### What this does not cover

- **No exploit.** A chain is a list of addresses and values. There is no bug
  search, no stack pivot, no ASLR or stack-canary bypass and no payload loader.
- **No heap model and no glibc.** Nothing here reads libc, its version, malloc
  internals or one-gadget tables. For that, see the `heapcraft` repository.
- **No remote target.** It reads one local file and runs Unicorn in this
  process. It needs no kernel feature and no privilege, and sends no packets.
- **Syscall numbers are the Linux x86-64 table.** `rax=59` means `execve`
  because that is the Linux number. The tool does not check which kernel the
  binary runs on, and a PE file is modelled, never executed.

### Tested on

| System | Python | How |
| --- | --- | --- |
| Windows x86-64 (this machine) | 3.10.11 | development and local runs |
| Ubuntu 24.04 x86-64 | 3.10, 3.11, 3.12, 3.13 | CI on every push |
| macOS (latest CI runner) | 3.12 | CI on every push |

Every target is x86-64. ARM, AArch64, RISC-V and 32-bit x86 are not modelled.

### Assumptions

- The input is a local ELF64, PE32+ or raw x86-64 blob, decoded with Capstone.
- A chain word is 8 bytes, little-endian, and the stack grows down.
- `ret` returns to the next 8 bytes on the stack. The chain starts at the first
  gadget and ends on `ret`, on `syscall` or on the register branch you ask for.
- The emulator maps the gadget bytes at the file addresses and the payload at
  `--base`. Memory outside those ranges is not modelled.
- A verified chain shows that the registers hold the goal values inside Unicorn.
  It does not show that the real process reaches the chain.

### Windows

Unicorn raises access violations internally while it maps memory. pytest's
faulthandler turns those into a process abort, so this repo runs pytest with
`-p no:faulthandler` (see `pyproject.toml`).

---


## 🧑‍💻 Development

```sh
python -m pip install -e .[dev]
python -m pytest -q
```

```
src/chainsmith/model.py    per-instruction effect and symbolic apply
src/chainsmith/loader.py   ELF/PE/raw loader and gadget scan
src/chainsmith/solve.py    search, z3 constraints, chain assembly
src/chainsmith/verify.py   Unicorn check
src/chainsmith/cli.py      command line
src/chainsmith/catalog.py  chain recipes and the match against a saved chain
src/chainsmith/analysis.py repeated primitives
tests/                     small ELF builder + end-to-end tests
```

## Publicar una versión

1. Update the version in `pyproject.toml` and `src/chainsmith/__init__.py`.
2. Add a section to `CHANGELOG.md`.
3. Commit and push to `main`.
4. Create and push a tag: `git tag v0.10.0 && git push origin v0.10.0`.
5. The `release.yml` workflow checks that the tag matches `pyproject.toml`, builds wheel and sdist, and uploads them to the GitHub release.

## 📄 License

MIT. See [LICENSE](LICENSE).


## Single-gadget chains

A chain can now be a single final gadget when the goal needs no registers.
Example: registers already set, just fire `syscall`.

```sh
$ python - <<'PY'
from chainsmith.loader import Gadget
from chainsmith.model import build
from chainsmith.solve import Goal, synthesise

end = Gadget(0x3000, b"\x0f\x05", "syscall", build(b"\x0f\x05", 0x3000))
chain, msg = synthesise([end], Goal({}, end="syscall"), max_gadgets=1, base=0x500000)
print(msg, chain.words)
PY
1 gadgets [12288]
```

Limits: an empty gadget list, a gadget that does not end in `ret` (or a
`jmp` without its target register), or an out-of-range offset still fail with
a clear message.

## Multiple binaries

Pass several files to `synth` to combine their gadgets (for example the main
binary plus libc):

```sh
$ chainsmith synth ./binary ./libc.so.6 --goal rax=59 --end syscall --json
```

The JSON report carries `file` (the first), `files` (all of them) and
`formats`. Gadgets from every file are searched together.
