# Contributing to VeriShift

Thank you for contributing to **VeriShift**! VeriShift is an Apache-2.0 open-source project built for zero-intrusion app health auditing, active-exploit security scanning, and verified upgrades.

## Development Setup

VeriShift requires **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/akashdoshi5/VeriShift.git
cd VeriShift
uv sync
```

## Architecture Rules

Before submitting a PR, please follow these core invariants (also documented in `AGENTS.md`):

1. **Strict Plugin Isolation:** Shared plumbing lives in `src/verishift/core/`. Feature plugins live in `src/verishift/plugins/` (`trend_advisor/`, `security_guard/`, `verifier_pr/`) and **must never import directly from another plugin**.
2. **Model-Agnostic LLM Calls:** All LLM traffic must go through `src/verishift/core/llm_adapter.py`. Never hardcode a vendor SDK inside a plugin.
3. **Mandatory Secret Redaction & Statelessness:** Every external LLM prompt must pass through `src/verishift/core/redactor.py`. Never log API keys, tokens, or raw secrets. Scope private credentials strictly via `host_rules`.
4. **Official MCP SDK v2:** `src/verishift/mcp_server.py` uses `from mcp.server import MCPServer` (never `FastMCP`, never `sse`, never `print()` in stdio server code—log to `stderr`).
5. **Typed & Validated:** Use full Python type hints and Pydantic v2 models for structured schemas.

## Running Checks Locally

Run the full verification suite before opening a pull request:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
uv run verishift --help
uv run verishift-mcp --help
uv run python -m tests.benchmarks.evaluate --mode dry-run
```

To verify wheel packaging locally:

```bash
uv build
```

## Pull Request Guidelines

- Keep PRs focused and include unit tests under `tests/unit/` covering happy paths and edge cases.
- Update documentation (`README.md`, `docs/CONFIGURATION.md`, or `docs/ENTERPRISE_CICD.md`) when changing CLI flags, `.verishift.yml` options, or workflows.
- If you modify prompts (`src/verishift/prompts/`), adapters, or plugins, the `Meta-Shift (Tier 2 A/B Eval Gate)` workflow will automatically benchmark your PR against `main`.

## Security Vulnerabilities

Please do **not** open public GitHub issues for security bugs. Follow the responsible disclosure process in [SECURITY.md](SECURITY.md).
