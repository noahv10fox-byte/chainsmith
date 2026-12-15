# Changelog

All notable changes to this project will be documented in this file.

## [0.23.0] - 2026-12-15

### Added
- `--goal mem:ADDR=VALUE` asks the chain to store a 64-bit value at a memory
  address. Store gadgets are allowed automatically for memory goals, the z3
  solver constrains both the store address and value, and Unicorn verification
  maps the target page and checks the written bytes. JSON reports add
  `memory_goals` (empty when unused) and `schema_version` stays 1. Only 8-byte
  stores are modelled by this goal.

## [0.22.0] - 2026-12-15

### Added
- `--end call:REG` builds a chain that ends on a `call REG` gadget (JOP).
  `synthesise()` accepts `end="call"` with `end_reg`, filters call gadgets by
  target register, and fails with `no gadget ends in call through REG` when
  none match. Verification stops at the call instruction.

### Fixed
- `mypy src` error in `cli.py` caused by reusing the `base` variable for the
  `--python` snippet text.
- `--goal` now parses hexadecimal values such as `0x1000`, as the README
  documents (previously the hex text was kept and verification failed).

## [v0.1.0] - 2026-12-10

### Added
- Multi-platform CI (Ubuntu, Windows, macOS with Python 3.9/3.10/3.12)
- Glibc comparison job restricted to Linux runners
- Initial v0.1.0 release

### Changed
- Python 3.9 dropped from ubuntu-latest (Ubuntu 26.04 has no 3.9 build)
- CI: ruff check added for linting

### Fixed
- CI stability improvements

## [0.21.0] - 2026-12-15

### Added
- `--suffix HEX` appends raw hex bytes after the payload (after chain words and
  data). The suffix is included in `payload_hex`, `--output`, `cost.total_bytes`
  and the `--max-bytes` check. JSON reports `suffix_hex` (or `null`).

## [0.20.0] - 2026-12-14

### Added
- `--max-bytes N` fails when the final payload is larger than `N` bytes. JSON
  reports `max_bytes`.

## [0.19.0] - 2026-12-14

### Added
- `--align` prepends one plain `ret` gadget before the chain for 16-byte stack
  alignment. JSON reports `align` and `align_gadget`.

## [0.18.0] - 2026-12-14

### Added
- `--pad N` prepends `N` bytes (`0x41`) before the chain. The padding is
  included in `payload_hex`, `--output` and `cost.total_bytes`. JSON reports
  the `pad` value.

## [0.17.0] - 2026-12-14

### Fixed
- `--badbytes` is now actually applied: it was parsed but never passed to the
  synthesiser. Gadget addresses and solved words now avoid the given bytes.

### Added
- JSON report includes `bad_bytes` listing the filtered bytes.

## [0.16.0] - 2026-12-14

### Added
- The JSON report now includes `payload_hex`: the full payload (chain words
  plus data, little-endian) as a hex string, ready to paste into an exploit.

## [0.15.0] - 2026-12-14

### Added
- `chainsmith synth --end ret` builds a chain that ends with a `ret`
  gadget, so it returns to a controlled address or hands off to the next
  stage. Verification emulates and stops on the terminator.

## [0.14.0] - 2026-12-14

### Added
- `chainsmith synth --output PATH` (or `-o PATH`) writes the raw payload
  bytes (chain words + data, little-endian) to a file. The JSON report adds
  an `output` field with the path (`null` when unused). Nothing is written
  when no chain is found.

## [0.13.0] - 2026-12-14

### Added
- Each gadget in the JSON report now includes `offset` (byte index in the
  input file of the gadget's first instruction). `offset` is `null` when the
  address does not map to a file byte. (`schema_version` stays `1`.)

## [0.12.0] - 2026-12-14

### Added
- `chainsmith synth` accepts several files to combine gadgets (for example the
  binary and libc). The JSON report adds `files` and `formats` and keeps `file`
  as the first input (`schema_version` stays `1`).

## [0.11.0] - 2026-12-14

### Added
- Single-gadget chains: a final gadget alone can satisfy a goal that needs no
  registers (e.g. registers already set, just fire `syscall`).
- `synthesise` now tries a chain of one final gadget before searching deeper.

### Changed
- Failure messages report missing registers from a lone final gadget.

## [0.10.0] - 2026-12-14

### Added

- `leave; ret` gadgets are now modelled as a stack-pivot ending. Use
  `--end pivot` to build a chain that ends with a pivot gadget.
- `schema_version: 1` is already present in synth JSON output (documented).

### Notes

- `leave; ret` is modelled only as a pivot terminator. The emulator may not
  reproduce a full pivoted stack layout; use `--no-verify` when the pivot target
  is outside the mapped chain.

## [0.9.0] - 2026-12-13

### Changed

- `synth --json` now emits `schema_version: 1` and a `cost` object with
  `gadgets`, `words`, `data_bytes` and `total_bytes`.
- The CLI prints the total payload size in bytes.
- When several chains solve the goal at the same depth, the tie-break now
  also compares the total payload size (chain words plus data).

## [0.8.0] - 2026-12-13

### Changed

- When several chains satisfy the goal at the same depth, `synth` now picks the
  cheapest one (fewest gadgets, then fewest words, then smallest gadgets). This
  gives a smaller payload instead of the first chain found by traversal order.

## [v0.7.0] - 2026-12-13

### Added
- `examples/target` minimal ELF with pop/ret gadgets and `examples/chain.json`.
- `tests/test_readme_examples.py` runs the README commands (`basic`, `--json`)
  against `examples/target` and checks the output.

### Changed
- README examples now use `chainsmith synth examples/target` and match real output.

### Fixed
- README command examples corrected to include the `synth` subcommand.

## [v0.6.0] - 2026-12-13

### Added
- CLI failure-message tests: unbuildable chains (missing register, wrong value,
  impossible goal), `explain --chain` on a chain that does not fire, with exact
  messages and exit codes.
- Performance guard test: 100 synthetic chains under 20 s (measured 0.36 s).
- README section "Como interpretar la salida" with a real commented example.
- Release workflow triggered by `v*` tags (wheel + sdist via `python -m build`,
  published with `softprops/action-gh-release` and `GITHUB_TOKEN`).

### Changed
- Version bumped to 0.6.0.

## [v0.5.0] - 2026-12-12

### Added
- `explain <id>`: the chain catalogue explains a known chain step by step. Each step
  shows the requirement it satisfies and why that step fits the requirement.
  `--json` prints the same details for a tool. An unknown id exits 2 and lists the
  valid ids.
- `explain <chain.json>` prints the requirement and the reason for every step of a
  saved chain.
- Chain catalogue (new module `catalog.py`): `execve`, `write`, and two new
  recipes in this release, `mprotect` and `exit`. `explain <id> --chain FILE` says
  whether a chain fires the recipe, and which requirements it misses.
- Duplicate primitive check (new module `analysis.py`): two adjacent steps that
  apply the same primitive to the same register (for example `pop rax ; ret`
  twice, or `add rax, 4` twice) can be merged. `synth --verbose` and
  `explain --verbose` print a warning for each pair.

### Changed
- `explain` now takes a catalogue id or a chain file in the same argument.
- `cli.py` imports the version from the package instead of keeping its own copy.
- mypy configuration added; `mypy src` passes.

## [v0.4.0] - 2026-12-11

### Added
- CI matrix extended: Python 3.10, 3.11, 3.12, 3.13 on ubuntu-24.04; 3.12 on Windows and macOS
- dependabot.yml for pip and github-actions (weekly updates)
- CodeQL analysis workflow (python)
- `py.typed` marker for PEP 561 typed distributions
- `explain --reason` command: shows first reason a chain cannot be built (missing requirement)
- Real example section in README with actual command output

### Changed
- CI matrix uses ubuntu-24.04 for Linux runners (was ubuntu-22.04)
- AGENTS.md rewritten to a short practical version

### Fixed
- Version coherence: pyproject.toml == __init__.py
