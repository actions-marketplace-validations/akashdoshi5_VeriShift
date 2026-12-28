# Changelog

All notable changes to **VeriShift** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `verishift-mcp` console script entry point for one-line `uvx` MCP server setup in IDEs.
- Multi-version CI matrix (`Python 3.11`, `3.12`, `3.13`), isolated wheel build smoke test, hardened non-root Docker smoke test, and composite GitHub Action self-test in `.github/workflows/ci.yml`.
- Automated release workflow (`.github/workflows/release.yml`) for PyPI Trusted Publishing (OIDC), multi-arch GHCR Docker images, and GitHub Releases.
- Daily self-evolution workflow (`.github/workflows/daily-self-evolution.yml`), self-hosting `.verishift.yml`, and self-hosted daily Renovate workflow (`.github/workflows/renovate.yml`).
- `CONTRIBUTING.md` and sample audit/security outputs in `README.md`.

## [0.1.0] - 2026-12-27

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
- **Integrations:**
  - Official MCP SDK v2 Server (`from mcp.server import MCPServer`), A2A v1.0 `agent-card.json`, reusable composite `action.yml`, hardened non-root `Dockerfile`, and Golden Benchmark Suite (`tests/benchmarks/`).
