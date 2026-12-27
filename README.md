# VeriShift

**Self-Evolving, Pluggable App Improvement, Security & Verification Engine**

VeriShift ([`github.com/akashdoshi5/VeriShift`](https://github.com/akashdoshi5/VeriShift)) is an open-source (Apache-2.0), plugin-based Python CLI, reusable GitHub Action, hardened Docker container, and MCP Server that reads project `.md` documentation, evaluates app health, researches current engineering trends, analyzes security and breaking changes, and opens verified pull requests.

## Core Design Principles

- **Zero-Intrusion & Stateless:** Runs ephemerally inside your own CI/CD runner or local environment using your own LLM endpoints—no hosted SaaS server required.
- **Security-First:** Every prompt sent to an external LLM passes through `verishift.core.redactor`, and private registry/API credentials are strictly domain-scoped via `host_rules`.
- **Model-Agnostic LLM Adapter:** All model calls route through `verishift.core.llm_adapter` (supporting Gemini, Vertex AI, Azure OpenAI, AWS Bedrock, OpenAI, Anthropic, and local Ollama).
- **Strict Plugin Isolation:** Shared plumbing lives in `src/verishift/core/` and feature modules live in `src/verishift/plugins/`; plugins never import from one another.

## Project Structure

```text
src/verishift/
├── cli.py          # Typer CLI entry point (`verishift`)
├── core/           # Shared plumbing (config, redactor, drift gate, LLM adapter)
├── plugins/        # Isolated feature plugins
└── prompts/        # Packaged prompt templates
tests/
└── unit/           # Unit test suite
```

## Quick Start

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install / sync dependencies
uv sync

# Verify CLI
uv run verishift --help

# Run unit tests
uv run pytest

# Run linter and formatter checks
uv run ruff check .
uv run ruff format --check .
```

## Plug Into Any Repository (GitHub Action)

Drop this 10-line workflow into `.github/workflows/verishift-audit.yml` to run a weekly health & trend audit and post (or update) a GitHub Issue—without touching any code branches:

```yaml
on: { schedule: [{ cron: "0 9 * * 1" }], workflow_dispatch: {} }
permissions: { contents: read, issues: write }
jobs:
  verishift-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: akashdoshi5/VeriShift@main
        env: { GEMINI_API_KEY: "${{ secrets.GEMINI_API_KEY }}" }
        with: { config-path: ".verishift.yml", output-format: "github-issue", github-token: "${{ secrets.GITHUB_TOKEN }}" }
```

## Roadmap

See [SPEC.md](SPEC.md) for the full architecture specification and [TASK_PLAN.md](TASK_PLAN.md) for the phased implementation plan:

1. **Phase 1:** Core plumbing (`config`, `redactor`, `drift_gate`, `llm_adapter`), `verishift init`, `trend_advisor` plugin, and reusable GitHub Action.
2. **Phase 2:** MCP Server (`mcp` v2), A2A Agent Card, hardened Docker image & `SECURITY.md`, golden benchmarks, and self-updating CI.
3. **Phase 3:** Security & Breaking-Change Guard (`plugins/security_guard/`) with OSV.dev scanning and usage/signature confidence scoring.
4. **Phase 4:** Autonomous Verified PRs (`plugins/verifier_pr/`) with isolated Git worktrees and a 4-layer verification gate.

## License

Licensed under the [Apache License 2.0](LICENSE).
