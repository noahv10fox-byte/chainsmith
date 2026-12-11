# chainsmith

chainsmith reads an x86-64 binary, models every gadget, searches for a ROP/JOP chain that reaches a goal, and proves it in Unicorn.

## Run

```sh
python -m pip install -e .[dev]
python -m pytest --cov --cov-fail-under=85 -p no:faulthandler
python -m ruff check .
```

## Structure

`src/chainsmith/model.py` — per-instruction effect and symbolic apply.
`src/chainsmith/loader.py` — ELF/PE/raw loader and gadget scan.
`src/chainsmith/solve.py` — breadth-first search, z3 constraints, chain assembly.
`src/chainsmith/verify.py` — Unicorn check.
`src/chainsmith/cli.py` — command line (`synth`, `explain`).

## Adding a feature

Add code, add a test in `tests/`, keep coverage above 85%. The Unicorn faulthandler issue on Windows means pytest must run with `-p no:faulthandler`.
