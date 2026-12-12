"""Brief tests for chainsmith CLI explain command."""


def test_cli_explain_runs(capsys):
    """CLI explain runs without error on valid chain.json."""
    import json
    import os
    import tempfile

    chain_data = {
        "gadgets": [
            {"addr": "0x0000000000001006", "text": "pop rax ; ret"},
        ],
        "goals": {"rax": "59"},
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(chain_data, f)
        path = f.name
    try:
        from chainsmith.cli import main

        main(["explain", path])
        out, _err = capsys.readouterr()
        assert "chainsmith: explain chain" in out
    finally:
        os.unlink(path)
