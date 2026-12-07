"""CLI entry point and core diagnostic checks for mcp-doctor."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SECRET_PATTERNS = [
    ("OpenAI/Anthropic-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("Bearer/JWT token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]


@dataclass
class Issue:
    level: str  # "ERROR" | "WARN"
    server: str
    message: str


@dataclass
class AuditResult:
    config_path: Path
    server_count: int = 0
    issues: list[Issue] = field(default_factory=list)

    @property
    def has_errors(self) -> bool:
        return any(i.level == "ERROR" for i in self.issues)


def find_default_configs() -> list[Path]:
    """Return existing default MCP config paths on the current machine."""
    home = Path.home()
    candidates = [
        home / ".gemini" / "config" / "mcp_config.json",
        home / ".claude.json",
        home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
    ]
    return [p for p in candidates if p.is_file()]


def _is_pinned_npm(arg: str) -> bool:
    if arg.startswith("@"):
        return "/" in arg and "@" in arg.split("/", 1)[1]
    return "@" in arg


def _scan_supply_chain(server_name: str, command: str, args: list[Any], issues: list[Issue]) -> None:
    cmd_base = Path(command).name.lower()
    str_args = [str(a) for a in args]
    if cmd_base in ("npx", "npx.cmd") and "-y" in str_args:
        pkg_args = [a for a in str_args if not a.startswith("-")]
        if not pkg_args or not any(_is_pinned_npm(p) for p in pkg_args):
            issues.append(
                Issue(
                    level="WARN",
                    server=server_name,
                    message="Unpinned 'npx -y' runner detected; consider pinning a package version.",
                )
            )
    elif cmd_base in ("uvx", "uvx.exe"):
        if not any("==" in a or ("@" in a and not a.startswith("-")) for a in str_args):
            issues.append(
                Issue(
                    level="WARN",
                    server=server_name,
                    message="Unpinned 'uvx' runner detected; consider pinning a package version.",
                )
            )
    elif cmd_base in ("docker", "docker.exe"):
        for a in str_args:
            if a.endswith(":latest") or ("/" in a and ":" not in a and "@sha256:" not in a):
                issues.append(
                    Issue(
                        level="WARN",
                        server=server_name,
                        message="Docker image uses ':latest' or untagged reference; pin an explicit version or digest.",
                    )
                )
                break


def _scan_secrets(server_name: str, obj: Any, issues: list[Issue]) -> None:
    text = json.dumps(obj)
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            issues.append(
                Issue(
                    level="WARN",
                    server=server_name,
                    message=f"Potential hardcoded {label} detected in config.",
                )
            )


def probe_stdio_server(server_name: str, cfg: dict[str, Any], timeout: float = 4.0) -> list[Issue]:
    """Spawn a stdio MCP server briefly and send an initialize JSON-RPC request."""
    command = cfg.get("command")
    if not command:
        return []
    args = [str(a) for a in (cfg.get("args") or [])]
    env = {**os.environ, **{str(k): str(v) for k, v in (cfg.get("env") or {}).items()}}
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-doctor", "version": "0.1.0"},
            },
        }
    ) + "\n"
    try:
        proc = subprocess.run(
            [command, *args],
            input=req,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return [Issue("WARN", server_name, f"Probe timed out after {timeout}s waiting for initialize response.")]
    except OSError as exc:
        return [Issue("ERROR", server_name, f"Failed to spawn server: {exc}")]

    issues: list[Issue] = []
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                issues.append(Issue("WARN", server_name, f"Non-MCP JSON stdout pollution detected: {stripped[:60]}"))
                break
        except json.JSONDecodeError:
            issues.append(Issue("WARN", server_name, f"Non-JSON stdout pollution detected: {stripped[:60]}"))
            break
    if proc.returncode not in (0, None) and not proc.stdout.strip():
        issues.append(Issue("ERROR", server_name, f"Server exited with code {proc.returncode}: {proc.stderr.strip()[:80]}"))
    return issues


def audit_config(config_path: Path, probe: bool = False) -> AuditResult:
    """Validate an MCP JSON configuration file and return diagnostics."""
    result = AuditResult(config_path=config_path)
    try:
        raw = config_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except FileNotFoundError:
        result.issues.append(Issue("ERROR", "-", f"Config file not found: {config_path}"))
        return result
    except json.JSONDecodeError as exc:
        result.issues.append(Issue("ERROR", "-", f"Invalid JSON: {exc}"))
        return result

    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        result.issues.append(Issue("ERROR", "-", "Missing or invalid 'mcpServers' object."))
        return result

    result.server_count = len(servers)
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            result.issues.append(Issue("ERROR", name, "Server entry must be a JSON object."))
            continue

        _scan_secrets(name, cfg, result.issues)

        url = cfg.get("url")
        command = cfg.get("command")
        if not command and not url:
            result.issues.append(Issue("ERROR", name, "Must define either 'command' or 'url'."))
            continue

        if command:
            if not isinstance(command, str) or not command.strip():
                result.issues.append(Issue("ERROR", name, "'command' must be a non-empty string."))
            elif not (shutil.which(command) or Path(command).is_file()):
                result.issues.append(
                    Issue("ERROR", name, f"Command '{command}' not found in PATH or on disk.")
                )

            args = cfg.get("args", [])
            if args is not None and not isinstance(args, list):
                result.issues.append(Issue("ERROR", name, "'args' must be a list of strings."))
            elif isinstance(args, list):
                _scan_supply_chain(name, command, args, result.issues)

        if url and (not isinstance(url, str) or not url.startswith(("http://", "https://"))):
            result.issues.append(Issue("ERROR", name, f"Invalid MCP server URL: {url!r}"))

        if probe and command and not any(i.level == "ERROR" and i.server == name for i in result.issues):
            result.issues.extend(probe_stdio_server(name, cfg))

    return result


def audit_docs(md_path: Path) -> AuditResult:
    """Validate JSON code blocks containing 'mcpServers' inside a Markdown file."""
    result = AuditResult(config_path=md_path)
    try:
        text = md_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        result.issues.append(Issue("ERROR", "-", f"Docs file not found: {md_path}"))
        return result

    blocks = re.findall(r"```json\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    for idx, block in enumerate(blocks, start=1):
        if "mcpServers" not in block:
            continue
        try:
            data = json.loads(block)
        except json.JSONDecodeError as exc:
            result.issues.append(Issue("ERROR", f"snippet-{idx}", f"Invalid JSON in docs: {exc}"))
            continue
        servers = data.get("mcpServers")
        if not isinstance(servers, dict):
            result.issues.append(Issue("ERROR", f"snippet-{idx}", "'mcpServers' must be an object."))
            continue
        result.server_count += len(servers)
        for name, cfg in servers.items():
            if isinstance(cfg, dict):
                _scan_secrets(name, cfg, result.issues)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-doctor",
        description="Audit MCP server configurations for common errors and security risks.",
    )
    parser.add_argument("--config", "-c", type=Path, help="Path to an MCP JSON config file.")
    parser.add_argument("--check-docs", type=Path, help="Validate MCP JSON snippets in a Markdown file.")
    parser.add_argument("--probe", action="store_true", help="Run a live stdio initialize handshake probe.")
    parser.add_argument("--timeout", type=float, default=4.0, help="Probe timeout in seconds (default: 4.0).")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    args = parser.parse_args(argv)

    if args.check_docs:
        results = [audit_docs(args.check_docs)]
    else:
        targets = [args.config] if args.config else find_default_configs()
        if not targets:
            print("No MCP config files found. Pass --config <path>.", file=sys.stderr)
            return 1
        results = [audit_config(p, probe=args.probe) for p in targets]

    exit_code = 1 if any(r.has_errors for r in results) else 0
    if args.format == "json":
        payload = [
            {
                "config_path": str(r.config_path),
                "server_count": r.server_count,
                "issues": [{"level": i.level, "server": i.server, "message": i.message} for i in r.issues],
            }
            for r in results
        ]
        print(json.dumps(payload, indent=2))
        return exit_code

    for res in results:
        print(f"Auditing {res.config_path} ({res.server_count} servers)...")
        if not res.issues:
            print("  [OK] No issues found.")
        for issue in res.issues:
            print(f"  [{issue.level}] ({issue.server}) {issue.message}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
