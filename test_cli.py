"""Unit tests for mcp-doctor."""

import json
from pathlib import Path

from mcp_doctor.cli import audit_config, audit_docs, main


def test_valid_config(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"local": {"command": "python", "args": ["-V"]}}}),
        encoding="utf-8",
    )
    res = audit_config(cfg)
    assert res.server_count == 1
    assert not res.has_errors


def test_missing_command_and_secret_warning(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "bad": {
                        "command": "nonexistent_binary_xyz_123",
                        "env": {"API_KEY": "sk-1234567890abcdef1234"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    res = audit_config(cfg)
    assert res.has_errors
    assert any(i.level == "WARN" and "key" in i.message.lower() for i in res.issues)
    assert main(["--config", str(cfg)]) == 1


def test_supply_chain_and_json_output(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"d": {"command": "docker", "args": ["run", "img:latest"]}}}),
        encoding="utf-8",
    )
    res = audit_config(cfg)
    assert any("latest" in i.message for i in res.issues)
    main(["--config", str(cfg), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert out[0]["server_count"] == 1


def test_check_docs(tmp_path: Path) -> None:
    md = tmp_path / "README.md"
    md.write_text('```json\n{"mcpServers": {"a": {"command": "python"}\n```\n', encoding="utf-8")
    res = audit_docs(md)
    assert res.has_errors


def test_probe_stdout_pollution(tmp_path: Path) -> None:
    import sys

    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "noisy": {
                        "command": sys.executable,
                        "args": ["-c", "print('hello banner')"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    res = audit_config(cfg, probe=True)
    assert any("stdout pollution" in i.message.lower() for i in res.issues)
