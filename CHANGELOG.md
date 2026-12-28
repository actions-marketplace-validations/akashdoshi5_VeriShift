# Changelog

All notable changes to **VeriShift** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-28

### Fixed
- Shortened `action.yml` `description` to 119 characters to satisfy GitHub Actions Marketplace's `< 125` character validation limit, and added a unit test guard in `tests/unit/test_action_yml.py`.

## [0.2.0] - 2026-12-28

### Added
- **Native OpenAI & Anthropic Adapters (`core/llm_adapter.py`):** First-class `OpenAIAdapter` (`/v1/chat/completions`, `OPENAI_API_KEY`) and `AnthropicAdapter` (`/v1/messages`, `ANTHROPIC_API_KEY`) with pure `httpx` transport, per-model pricing tables, `host_rules` token resolution, mandatory secret redaction, and cost-budget enforcement.
- **Automatic Dependency CVE Bump Patching (`plugins/verifier_pr/patcher.py` & CLI):** Deterministic version-bump patcher for `pyproject.toml`, `requirements.txt`, `package.json`, and `pom.xml` (including Maven `${property}` versions), wired into `verishift implement <ID> --package <pkg> --target-version <ver>` and automatic CVE lookup in `cli.py` while preserving strict plugin isolation.
- **Installable IDE / Antigravity Plugin Bundle (`integrations/verishift-plugin/`):** Ready-to-install `plugin.json`, `mcp_config.json`, and `skills/verishift/SKILL.md` for one-step IDE setup.
- **Open-Source Community Polish:** Live status badges in `README.md`, `.github/pull_request_template.md`, and `.github/ISSUE_TEMPLATE/` forms.

## [0.1.0] - 2026-12-28

### Added
- **Core Engine (`verishift.core`):**
  - Pydantic v2 `.verishift.yml` schema (`checks`, `constraints`, `llm`, `host_rules`, `redaction`, `limits`, `schedule`, `output`) and 90-day snooze history (`.verishift-history.json`).
  - ReDoS-safe pre-LLM secret redactor (`core/redactor.py`) stripping API keys, Bearer tokens, PEM keys, URL/DB credentials, private IPv4s, and custom regexes.
  - Git-diff Documentation Drift Gate (`core/drift_gate.py`).
  - Model-agnostic LLM Adapter (`core/llm_adapter.py`) supporting Gemini (Search Grounding), offline Ollama, keyless OIDC Vertex AI, AWS Bedrock (SigV4), Azure OpenAI (Entra ID), and corporate OpenAI-compatible gateways.
  - Repo bootstrapper (`verishift init`).
- **Trend & Health Advisor (`plugins/trend_advisor`):**
  - 0–100 Baseline Health Score, 15-point Suggestion Rubric, multi-audience reports, `--dry-run`, and team check toggles.
- **Security & Breaking-Change Guard (`plugins/security_guard`):**
  - Multi-ecosystem lockfile parsing (`uv.lock`, `requirements.txt`, npm, Yarn, pnpm, Maven, Gradle, Go, Cargo).
  - OSV.dev batch vulnerability queries enriched with CISA KEV and FIRST.org EPSS active-exploit prioritization.
  - Code usage reachability mapping, `japicmp` diff parsing, 0–100% Upgrade Confidence Score, and Markdown/JSON/SARIF v2.1.0 outputs (`verishift security-scan`).
- **Autonomous Verified PR Engine (`plugins/verifier_pr`):**
  - Opt-in (`checks.auto_pr: false` by default) isolated Git worktrees, 4-layer verification gate, bounded 3-attempt self-healing, Proof Report, and Rollback Plan (`verishift implement`).
- **Integrations & Packaging:**
  - Official MCP SDK v2 Server (`from mcp.server import MCPServer`) with `verishift-mcp` CLI entry point for one-line `uvx` IDE setup.
  - A2A v1.0 `agent-card.json`, reusable composite GitHub Action (`action.yml`), hardened non-root Docker image (`ghcr.io/akashdoshi5/verishift`), and Golden Benchmark Suite (`tests/benchmarks/`).
  - Automated CI fortress (Python 3.11–3.13 matrix, wheel smoke, Docker smoke, Action smoke, OSV scan, AST architecture invariants), automated release pipeline (PyPI OIDC + multi-arch GHCR + GitHub Releases), daily self-evolution workflow, and Renovate automation.
