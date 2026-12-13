"""Run the commands shown in README.md and check their output."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _sh(cmd: str, cwd: Path) -> str:
    r = subprocess.run(
        cmd,
        cwd=str(cwd),
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return r.stdout.replace("\r\n", "\n").strip()


def _block_containing(marker: str) -> str:
    idx = README.index(marker)
    start = README.rfind("```sh\n", 0, idx)
    assert start != -1
    start += len("```sh\n")
    end = README.index("\n```", start)
    return README[start:end].strip()


def test_readme_basic_command():
    block = _block_containing(
        "$ chainsmith synth examples/target --goal rax=59 --goal rdi=0 --goal rsi=0 --goal rdx=0 --max-gadgets 5\nchainsmith: 5 gadgets"
    )
    lines = block.splitlines()
    assert lines[0].startswith("$ chainsmith ")
    cmd = lines[0][2:]
    expected_lines = lines[1:]
    out = _sh(cmd, ROOT)
    out_lines = out.splitlines()
    for el in expected_lines:
        assert el in out_lines, f"missing line in output: {el!r}"


def test_readme_interpret_command():
    marker = "Ejemplo real de `chainsmith synth`"
    idx = README.index(marker)
    rest = README[idx:]
    start = rest.index("```sh\n") + len("```sh\n")
    end = rest.index("\n```", start)
    block = rest[start:end].strip()
    lines = block.splitlines()
    assert lines[0].startswith("$ chainsmith ")
    cmd = lines[0][2:]
    expected_lines = lines[1:]
    out = _sh(cmd, ROOT)
    out_lines = out.splitlines()
    for el in expected_lines:
        assert el in out_lines, f"missing line in output: {el!r}"


def test_readme_json_command():
    marker = "$ chainsmith synth examples/target --goal rax=59 --goal rdi=0 --goal rsi=0 --goal rdx=0 --max-gadgets 5 --json"
    idx = README.find(marker)
    start = README.rfind("```sh\n", 0, idx)
    assert start != -1
    start_content = start + len("```sh\n")
    end = README.index("\n```", start_content)
    block = README[start_content:end].strip()
    lines = block.splitlines()
    assert lines[0].startswith("$ chainsmith ")
    cmd = lines[0][2:]
    expected_json_text = "\n".join(lines[1:])
    out = _sh(cmd, ROOT)
    real = json.loads(out)
    shown = json.loads(expected_json_text)
    for k, v in shown.items():
        assert k in real, f"key {k} missing from real output"
        assert real[k] == v, f"key {k}: README={v!r} real={real[k]!r}"
    assert real["verified"] is True
    assert real["file"] == "examples/target"
