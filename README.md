# VeriShift

[![CI](https://github.com/akashdoshi5/VeriShift/actions/workflows/ci.yml/badge.svg)](https://github.com/akashdoshi5/VeriShift/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/verishift)](https://pypi.org/project/verishift/)
[![Release](https://img.shields.io/github/v/release/akashdoshi5/VeriShift)](https://github.com/akashdoshi5/VeriShift/releases/latest)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-VeriShift-blue?logo=github)](https://github.com/marketplace/actions/verishift-trend-health-audit)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Container](https://img.shields.io/badge/GHCR-verishift-blue?logo=docker)](https://github.com/akashdoshi5/VeriShift/pkgs/container/verishift)

**Catch stale docs, strip secrets before AI audits, and prioritize reachable CVEs — keyless by default.**

VeriShift ([`github.com/akashdoshi5/VeriShift`](https://github.com/akashdoshi5/VeriShift)) is an open-source (Apache-2.0), stateless CLI, MCP SDK v2 Server, hardened Docker container, and GitHub Action. Run **keyless doc-drift & architecture audits** inside your IDE (Cursor, Claude, VS Code, Antigravity), cut through CVE noise with **OSV.dev + CISA KEV/EPSS + AST code reachability**, and verify dependency fixes inside **isolated Git worktrees**—without sending secrets outside your boundary.

![VeriShift Architecture Trend Audit, Security Guard, and Verified Worktree Demo](docs/assets/verishift-demo.svg)

_Captured from real VeriShift runs: keyless MCP `prepare_audit` (validated via `LLMAuditPayload`), live `security-scan` (OSV.dev + CISA KEV + FIRST.org EPSS + AST reachability), and isolated worktree `implement`._  
**Live proof:** See VeriShift running daily on itself right now → **[Issue #1 — Daily Self-Evolution Report](https://github.com/akashdoshi5/VeriShift/issues/1)** · **[Issue #2 — Renovate Dashboard](https://github.com/akashdoshi5/VeriShift/issues/2)**

<details>
<summary><strong>See Real Legacy Enterprise Audit Demo (ClaimsPortal Legacy — Java 8 / JSP / Tomcat 9 / Oracle SQL)</strong></summary>

<br/>

![VeriShift Legacy Enterprise Monolith Demo](docs/assets/verishift-legacy-demo.svg)

</details>

---

## Core Design Principles

- **Full Team Control:** Enable or disable any check (`trend_audit`, `drift_gate`, `security_scan`, `auto_pr`, or individual suggestion categories via `disabled_categories`) directly in `.verishift.yml`.
- **Zero-Intrusion & Stateless:** Runs ephemerally inside your developer IDE (MCP), local CLI, GitHub Actions, or self-hosted Docker container—no hosted SaaS server required.
- **No Static API Keys Required for Enterprises:** Supports keyless Cloud IAM/OIDC (**Vertex AI**, **AWS Bedrock**, **Azure OpenAI**), direct **Gemini**, **OpenAI**, and **Anthropic**, corporate **OpenAI-compatible LLM gateways** (LiteLLM, Apigee, Kong AI), **keyless IDE MCP audits** (`prepare_audit`), and **100% offline Ollama**.
- **Security-First:** Every external prompt passes through `verishift.core.redactor` (ReDoS-safe secret/IP/URL-credential stripping), and credentials are domain-scoped strictly via `host_rules`.
- **Strict Plugin Isolation:** Shared plumbing lives in `src/verishift/core/`; feature modules live in `src/verishift/plugins/` and never import from one another.

---

## What Checks VeriShift Provides & How Teams Control Them

| Check | Config Toggle | Default | Needs LLM? | Purpose |
| :--- | :--- | :---: | :---: | :--- |
| **Health & Trend Audit** | `checks.trend_audit` | `true` | Yes *(or keyless MCP / `--dry-run`)* | Rates **Baseline Health (0–100)** and ranks prioritized improvements on a **15-point rubric** (Impact, Drop-in Safety, Effort) with 90-day snooze suppression. |
| **Documentation Drift Gate** | `checks.drift_gate` | `true` | No | Uses `git diff --name-only` to flag when high-signal files (`pom.xml`, `package.json`, `pyproject.toml`, `schema.sql`, routes/controllers/batch configs) changed with zero `.md` updates. |
| **Security & CVE Scans** | `checks.security_scan` | `true` | No | Scans Maven, Gradle, npm, Yarn, pnpm, Python (`uv.lock`/`requirements.txt`), Go (`go.sum`), and Rust (`Cargo.lock`) via **OSV.dev + CISA KEV & EPSS**, maps code usage reachability, computes a **0–100% Upgrade Confidence Score**, and outputs Markdown, JSON, or **SARIF v2.1.0**. Set `false` to skip if your team already uses Snyk, Wiz, or Dependabot. |
| **Category Filters** | `checks.disabled_categories` | `[]` | No | Suppress specific suggestion categories (e.g. `["security", "dx"]`) in audit reports. |
| **Autonomous Verified PRs** | `checks.auto_pr` | `false` | Optional | Opt-in isolated Git worktree + 4-layer verification gate (Shadow Diff/Redactor, Tests, Playwright Smoke, Lint) + bounded 3-attempt self-healing + Proof Report & Rollback Plan. Off by default—VeriShift stays strictly read-only unless enabled. |
| **Pre-LLM Secret Redactor** | `redaction.custom_patterns` | **Always ON** | No | Always strips API keys, Bearer tokens, PEM keys, URL/DB credentials, private IPv4s, and custom regexes before external LLM calls. |

### Example: Skip Security Scans in `.verishift.yml`

If your team already uses Snyk, Dependabot, or Wiz and only wants VeriShift's architecture/trend audit and Drift Gate, set `checks.security_scan: false`:

```yaml
project_name: "Checkout Service"
audience_level: "all" # beginner | intermediate | senior | all
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
constraints:
  allow_ui_redesign: false
  allow_schema_changes: false
  budget: "free-only"
checks:
  trend_audit: true
  drift_gate: true
  security_scan: false          # Skip security scans & suppress security recommendations
  auto_pr: false                # Keep strictly read-only
  disabled_categories: []       # Optional: e.g. ["dx", "observability"]
limits:
  max_suggestions_per_run: 3
  snooze_dismissed_days: 90
  max_cost_per_run_usd: 0.50
output:
  format: "github-issue"
  min_score_to_report: 11
```

See the full configuration reference and 5 copy-paste team profiles in **[docs/CONFIGURATION.md](docs/CONFIGURATION.md)**.

---

## Quick Start (CLI, MCP & Docker)

Requires Python 3.11+ (or Docker).

```bash
# Option 1: Install from PyPI
pip install verishift

# Option 2: Run directly without installing via uvx
uvx verishift --help
```

_Tip: If you use `uvx` instead of `pip install`, prefix any command below with `uvx` (e.g. `uvx verishift security-scan .`)._

```bash
# 1. Bootstrap starter docs/DOMAIN.md, docs/ARCHITECTURE_AND_DATA.md, and .verishift.yml
verishift init /path/to/your-repo

# 2. Preview safely with $0.00 spend (checks Drift Gate + secret redaction)
verishift audit /path/to/your-repo --dry-run

# 3. Run a live audit (offline Ollama, Gemini, OpenAI, Anthropic, Vertex AI OIDC, Bedrock, Azure, or Corporate Gateway)
verishift audit /path/to/your-repo --llm-provider ollama

# 4. Scan dependencies for latest actively exploited CVEs (OSV.dev + CISA KEV/EPSS + reachability)
verishift security-scan /path/to/your-repo --output markdown
verishift security-scan /path/to/your-repo --output sarif --out-file verishift-security.sarif

# 5. Preview or apply a verified CVE/dependency bump in an isolated Git worktree
verishift implement CVE-2026-0001 --target-dir /path/to/your-repo --dry-run
verishift implement CVE-2026-0001 --package urllib3 --target-version 2.2.2 --target-dir /path/to/your-repo
```

### Run via MCP Server or Installable IDE Plugin (Keyless IDE Mode)
Install the ready-made plugin bundle in [integrations/verishift-plugin/](integrations/verishift-plugin/README.md), or add VeriShift directly to Cursor, Claude Desktop, VS Code, or Antigravity (`mcp.json`) so your IDE's own LLM runs audits via `prepare_audit` with zero external API keys:

```json
{
  "mcpServers": {
    "verishift": {
      "command": "uvx",
      "args": ["--from", "verishift", "verishift-mcp"]
    }
  }
}
```

Or inspect locally with MCP Inspector:
```bash
uv run mcp dev src/verishift/mcp_server.py
```

### Run via Hardened Non-Root Docker Container
```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD:/workspace:ro" \
  ghcr.io/akashdoshi5/verishift:latest audit /workspace --dry-run
```

---

## Sample Output Preview

```markdown
# VeriShift Trend Audit — Payments API
- **Baseline Health Score:** 84 / 100 | **Drift Gate:** clean | **Redactions Applied:** 3
### 1. Adopt OpenTelemetry OTLP structured tracing (`otel-otlp-tracing`)
**Score:** 14/15 (Impact: 5/5, Drop-in Safety: 5/5, Effort: 4/5) | **Category:** `observability`
- **Guided Steps:** 1. Add `opentelemetry-distro` ... 2. Export via OTLP env vars ...
- **Technical Trade-offs:** Zero route rewrites; ~2% CPU overhead under peak load.

# VeriShift Security Guard — Payments API
- **Actively Exploited (CISA KEV / High EPSS):** 1 | **Reachable in Code:** 1
| Package | CVE / OSV | Exploit Signal | Reachable | Recommended Fix | Upgrade Confidence |
| :--- | :--- | :--- | :---: | :--- | :---: |
| `urllib3` 2.0.2 | `CVE-2023-45803` | EPSS 78% | Yes (3 calls) | `>= 2.0.7` | **92%** |
```

---

## Plug Into Any Repository (GitHub Action)

Drop this 10-line workflow into `.github/workflows/verishift-audit.yml` to run a weekly health & trend audit and post (or update) a GitHub Issue—without touching any code branches:

```yaml
on: { schedule: [{ cron: "0 9 * * 1" }], workflow_dispatch: {} }
permissions: { contents: read, issues: write }
jobs:
  verishift-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: akashdoshi5/VeriShift@v0
        env: { GEMINI_API_KEY: "${{ secrets.GEMINI_API_KEY }}" }
        with: { output-format: "github-issue", github-token: "${{ secrets.GITHUB_TOKEN }}" }
```

To also run **OSV.dev + CISA KEV/EPSS** scanning and upload **SARIF v2.1.0** to GitHub Code Scanning, add `run-security-scan: "true"` and `upload-sarif: "true"` (with `security-events: write`). For **zero static API keys** using GitHub Actions OIDC (**Vertex AI**, **AWS Bedrock**, **Azure OpenAI**) or corporate internal gateways, see **[docs/ENTERPRISE_CICD.md](docs/ENTERPRISE_CICD.md)**.

---

## Automated Daily Self-Maintenance (How VeriShift Stays Fresh)

VeriShift dogfoods itself via four automated GitHub Actions workflows so the codebase, dependencies, and benchmarks never go stale:

| Workflow | File | Schedule / Trigger | What It Does |
| :--- | :--- | :--- | :--- |
| **Daily Self-Evolution** | `.github/workflows/daily-self-evolution.yml` | Daily 07:00 UTC & manual | Runs `verishift security-scan` (OSV.dev + CISA KEV/EPSS) and `verishift audit` against `.verishift.yml` (live Gemini Search Grounding when `GEMINI_API_KEY` is set, `$0.00` dry-run fallback otherwise) and updates a single rolling GitHub Issue. |
| **Daily Renovate Updates** | `.github/workflows/renovate.yml` + `renovate.json` | Daily 06:00 UTC & manual | Self-hosted Renovate (`renovatebot/github-action`) with OSV vulnerability alerts, weekly `uv.lock` maintenance, 3-day supply-chain release buffer (`0 days` for CVEs), and a rolling Dependency Dashboard issue—working out of the box with `GITHUB_TOKEN`. |
| **CI + OSV Scanner** | `.github/workflows/ci.yml` | Every push / PR to `main` | Runs `ruff check`, `ruff format --check`, `pytest`, `verishift --help`, Golden Benchmark dry-run, and Google's `osv-scanner-action` against `uv.lock`. |
| **Meta-Shift A/B Eval Gate** | `.github/workflows/meta-shift.yml` | Prompt/model PRs & Mondays | Benchmarks candidate vs. baseline on Accuracy, Latency, and Token Cost before merging prompt or adapter changes. |

---

## Project Structure & Documentation

```text
src/verishift/
├── cli.py              # Typer CLI (`init`, `audit`, `security-scan`, `implement`)
├── mcp_server.py       # Official MCP SDK v2 Server (`drift_check`, `prepare_audit`, `audit`, `security_scan`)
├── core/               # Shared plumbing (config, redactor, drift gate, LLM adapter, initializer)
├── plugins/            # Isolated plugins (`trend_advisor/`, `security_guard/`, `verifier_pr/`)
└── prompts/            # Packaged prompt templates (`trend_audit.yaml`)
tests/
├── unit/               # Unit test suite
└── benchmarks/         # Golden Benchmark Suite (Accuracy, Latency, Token Cost, A/B Eval)
docs/
├── CONFIGURATION.md    # Complete `.verishift.yml` reference & team control profiles
└── ENTERPRISE_CICD.md  # Keyless OIDC (Vertex/Bedrock/Azure) & corporate gateway workflows
```

- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — Full team control guide & `.verishift.yml` examples
- [docs/ENTERPRISE_CICD.md](docs/ENTERPRISE_CICD.md) — Keyless OIDC & self-hosted CI/CD workflows
- [SECURITY.md](SECURITY.md) — Stateless security model, redaction, `host_rules`, and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) & [CHANGELOG.md](CHANGELOG.md) — Contributor guidelines and release history
- [SPEC.md](SPEC.md) & [TASK_PLAN.md](TASK_PLAN.md) — Architecture specification and phased execution plan
- [agent-card.json](agent-card.json) — A2A v1.0 Agent Card manifest

## Development Checks

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run python -m tests.benchmarks.evaluate --mode dry-run
```

## License

Licensed under the [Apache License 2.0](LICENSE).
