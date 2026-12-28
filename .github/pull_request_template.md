## Summary
<!-- Concisely describe what changed and why. -->

## Type of Change
- [ ] Bug fix
- [ ] New feature / enhancement
- [ ] Security fix
- [ ] Documentation / workflow update

## Architecture & Security Checklist (`AGENTS.md`)
- [ ] Strict plugin isolation preserved (no cross-plugin imports under `src/verishift/plugins/`)
- [ ] All LLM calls route through `src/verishift/core/llm_adapter.py` (no hardcoded vendor SDKs in plugins)
- [ ] All external LLM prompts pass through `src/verishift/core/redactor.py` (no secrets logged)
- [ ] Official MCP SDK v2 (`MCPServer`, zero `print()` in stdio mode) preserved
- [ ] Full type hints, Pydantic v2 models where applicable, and unit tests added under `tests/unit/`

## Verification Run Locally
```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
```
