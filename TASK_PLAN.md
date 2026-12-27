# TASK_PLAN.md — VeriShift Execution Plan

> **Rule for Agent:** Execute ONE step at a time. Run `uv run pytest && uv run ruff check .` after each step before moving to the next.

## Phase 1: Core Plumbing & Markdown Trend Advisor (MVP)
- [x] **Step 1 — Project Scaffold & Repo Hygiene:** Run `uv init --package verishift`, configure Python 3.11+, add `typer`, `pydantic`, `pyyaml`, `httpx` (and dev deps `pytest`, `ruff`), create `src/verishift/core/` and `src/verishift/plugins/`, and add starter `README.md` and `LICENSE` (Apache-2.0).
- [x] **Step 2 — Config, Host Rules & History Schemas (`core/config.py`):** Implement Pydantic models for `.verishift.yml` (including `audience_level`, `limits`, `constraints`, `host_rules`) and `.verishift-history.json`. Write unit tests.
- [x] **Step 3 — Secret Redactor (`core/redactor.py`):** Implement regex-based redaction for API keys, bearer tokens, private IPs, and custom patterns. Write unit tests verifying zero secret leakage.
- [x] **Step 4 — Drift Gate (`core/drift_gate.py`):** Implement Git-diff check comparing `last_verified_commit` to `HEAD` to detect stale `.md` files when build/schema files change. Write unit tests with mocked git output.
- [x] **Step 5 — Model-Agnostic LLM Adapter (`core/llm_adapter.py`):** Build an abstract base class with working adapters for Gemini (with Search Grounding) and Ollama (offline local mode), plus extensible hooks for Vertex AI / Azure OpenAI / Bedrock, enforcing `max_cost_per_run_usd`.
- [x] **Step 6 — `verishift init` Command:** Scan a target repo's directory/build files and output draft `DOMAIN.md` (with `[HUMAN INPUT NEEDED]` placeholders) and `ARCHITECTURE_AND_DATA.md`.
- [x] **Step 7 — `trend_advisor` Plugin & `verishift audit`:** Ingest `.md` files → redact → check Drift Gate → call LLM with `prompts/trend_audit.yaml` → enforce `max_suggestions_per_run` & 90-day snooze → output multi-audience Markdown/JSON report.
- [x] **Step 8 — Pluggable GitHub Action (`action.yml`):** Wrap `verishift audit` as a reusable GitHub Action that posts the report as a Markdown file or GitHub Issue.

## Phase 2: Agentic Standards, Self-Hosting & Self-Maintenance
- [x] **Step 9 — MCP Server (`src/verishift/mcp_server.py`):** Add `mcp[cli]` via `uv add "mcp[cli]"`. Expose `audit` (supporting both live LLM and keyless IDE-LLM `prepare_audit` mode) and `drift_check` using `from mcp.server import MCPServer` with typed Pydantic outputs. Verify with `uv run mcp dev`.
- [x] **Step 10 — A2A Agent Card (`agent-card.json`):** Create a standard A2A v1.0 manifest at the repo root declaring VeriShift's skills, inputs, and artifact outputs.
- [x] **Step 11 — Enterprise Self-Hosting (`Dockerfile` & `SECURITY.md`):** Create a hardened, non-root `Dockerfile` for air-gapped/CI runners and a `SECURITY.md` documenting stateless execution, `host_rules`, and vulnerability reporting.
- [x] **Step 12 — Enterprise Keyless Auth (OIDC) & Corporate LLM Gateways:** Wire keyless Cloud IAM/OIDC transports for Vertex AI (GCP Workload Identity / ADC), AWS Bedrock (IAM Role / OIDC), and Azure OpenAI (Managed Identity), add an OpenAI-compatible internal gateway adapter (`base_url` + `host_rules` for LiteLLM / Apigee / Kong AI), and add copy-paste org CI/CD OIDC workflow templates in `docs/ENTERPRISE_CICD.md`.
- [x] **Step 13 — Golden Benchmark Suite (`tests/benchmarks/`):** Create 3 fixed anonymized fixture specs (legacy Java/JSP, React app, Python automation) and an evaluation script measuring Accuracy, Latency, and Token Cost.
- [x] **Step 14 — Daily Self-Update CI:** Add `renovate.json` (`schedule:daily`, `platformAutomerge: true`), `.github/workflows/ci.yml` (pytest + ruff + `google/osv-scanner-action`), and `.github/workflows/meta-shift.yml` (Tier 2 A/B Eval gate).

## Phase 3: Security & Breaking-Change Guard (`plugins/security_guard/`)
- [x] **Step 15 — Dependency, OSV.dev & Active-Exploit (CISA KEV / EPSS) Scanner:** Parse `mvn dependency:tree`, `package-lock.json`, and Python `requirements.txt` / `uv.lock` (respecting `checks.security_scan` and `host_rules`), query OSV.dev for latest CVEs and minimum fixed versions, and enrich with CISA KEV (Known Exploited Vulnerabilities) & EPSS exploitability signals to surface actively exploited market vulnerabilities first.
- [x] **Step 16 — Usage Mapping & Confidence Score:** Scan actual code usage (`jdeps`/`Tree-sitter`), diff signatures (`japicmp`), and compute the 0–100% Upgrade Confidence Score. Expose `security_scan` in CLI and MCP Server.

## Phase 4: Autonomous Verified PRs (`plugins/verifier_pr/`)
- [x] **Step 17 — Isolated Worktree & 4-Layer Verification Gate:** Implement `verishift implement <id>` in a Git worktree with Shadow Diffing, Characterization Tests, semantic Playwright smoke checks, bounded 3-attempt self-healing, and PR creation with Proof Report + Rollback Plan + Decision Provenance.
