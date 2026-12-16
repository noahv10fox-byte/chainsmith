# chainsmith

[![CI](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/chainsmith/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.24.0_

> **Build a ROP/JOP chain from a goal, then prove it in an emulator.**

`chainsmith` reads an x86-64 binary, models what every gadget does, searches
for a chain that reaches your goal, and emits the exact words. z3 picks the
values, and Unicorn runs the chain to check it.

## Quick start

```sh
python -m pip install .
chainsmith synth examples/target --goal rax=59 --goal rdi=0 --max-gadgets 5
```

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

## License

MIT. See [LICENSE](LICENSE).
