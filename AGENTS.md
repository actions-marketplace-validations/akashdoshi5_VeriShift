# AGENTS.md — VeriShift Development Rules

## Project Goal
Build **VeriShift** (`github.com/akashdoshi5/VeriShift`), an open-source (Apache-2.0), single-repo, plugin-based Python CLI, reusable GitHub Action, Docker container, and MCP Server that reads project `.md` files, rates app health, researches newer trends, analyzes security/breaking changes, and opens verified PRs.

## Setup & Verification Commands
Run these verbatim before marking any step complete:
- Install / sync dependencies: `uv sync`
- Run unit tests: `uv run pytest`
- Run linter & formatter: `uv run ruff check . && uv run ruff format --check .`
- Verify CLI: `uv run verishift --help`
- Inspect MCP Server (Phase 2+): `uv run mcp dev src/verishift/mcp_server.py`

## Architecture & Coding Rules
- **Language & Packaging:** Python 3.11+, managed with `uv` (`src/verishift/` layout). Use `Typer` for CLI, `Pydantic v2` for all data schemas, and `PyYAML` for configs.
- **MCP SDK Standard:** Use the official MCP Python SDK v2 (`uv add "mcp[cli]"`), importing `from mcp.server import MCPServer` (do NOT use deprecated v1 `FastMCP` or legacy `sse` transport). Never use `print()` in stdio MCP server code; log to `stderr`.
- **Strict Plugin Isolation:** Shared plumbing lives in `src/verishift/core/`. Feature modules live in `src/verishift/plugins/`. Plugins must NEVER import directly from other plugins.
- **Model-Agnostic LLM Calls:** All LLM requests MUST go through `core/llm_adapter.py` (supporting Gemini, Vertex AI, Azure OpenAI, AWS Bedrock, OpenAI, Anthropic, and local Ollama). Never hardcode a vendor SDK inside a plugin.
- **Security & Statelessness (Renovate Model):**
  - Every prompt sent to an external LLM MUST pass through `core/redactor.py` first.
  - Never log API keys, tokens, or raw secrets.
  - Keep execution 100% stateless and ephemeral; never persist user source code outside the runner.
  - Scope private registry/API credentials strictly by domain (`host_rules`).
- **Strict Phase Discipline:** Execute ONE step at a time from `TASK_PLAN.md`. Do NOT build future phases until the current step's tests and linter pass.

## Definition of Done
1. All new functions have full type hints and Pydantic models where applicable.
2. `uv run pytest` and `uv run ruff check .` pass with zero errors.
3. Check off the completed step in `TASK_PLAN.md` and summarize what was verified.
