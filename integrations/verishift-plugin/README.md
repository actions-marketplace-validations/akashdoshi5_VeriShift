# VeriShift IDE / Antigravity Plugin Bundle

This directory packages **VeriShift** as a ready-to-install plugin combining:

- `plugin.json` — Standard Antigravity plugin manifest (`name`, `displayName`, `suggestedPrompts`).
- `mcp_config.json` — Official MCP SDK v2 server (`verishift-engine`) installed directly from PyPI via `uvx --from verishift verishift-mcp`, exposing `drift_check`, keyless `prepare_audit`, `audit`, and `security_scan`.
- `skills/verishift/SKILL.md` — Guided workflow skill for AI coding agents.

## Install in Antigravity

Copy this directory into `~/.gemini/config/plugins/verishift/`:

```bash
mkdir -p ~/.gemini/config/plugins
cp -R integrations/verishift-plugin ~/.gemini/config/plugins/verishift
```

## Install in Cursor, Claude Desktop, or VS Code

Add the entry from `mcp_config.json` to your client's MCP configuration file:

```json
{
  "mcpServers": {
    "verishift-engine": {
      "command": "uvx",
      "args": ["--from", "verishift", "verishift-mcp"]
    }
  }
}
```
