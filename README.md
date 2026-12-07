# mcp-doctor

A fast, zero-dependency CLI tool to audit, validate, and diagnose **Model Context Protocol (MCP)** server configurations (`mcp_config.json`, `claude_desktop_config.json`, etc.) for security, environment, and connectivity issues before running them with Claude Code or other AI agents.

## Why `mcp-doctor`?
As AI agents rely more on local and remote MCP servers, broken paths, leaked API keys in plaintext configs, and unreachable endpoints waste developer time. `mcp-doctor` catches these issues in milliseconds.

## Features
- **Config Discovery & Parsing:** Automatically locates or accepts any MCP JSON config.
- **Security Audit:** Flags hardcoded secrets/tokens (`sk-`, `ghp_`, `AIza`, etc.) and overly permissive arguments.
- **Command & Path Verification:** Checks that `command` binaries (`npx`, `uvx`, `python`, `node`, etc.) exist in `PATH` and target scripts exist on disk.
- **JSON & Schema Validation:** Validates required fields (`mcpServers`, `command`, `args`, `url`).
- **Clean Exit Codes:** `0` for healthy, `1` for warnings/errors (CI/CD ready).

## Quick Start

```bash
# Run directly with Python 3.9+
python -m mcp_doctor --config path/to/mcp_config.json

# Or check default locations
python -m mcp_doctor
```

## License
MIT
