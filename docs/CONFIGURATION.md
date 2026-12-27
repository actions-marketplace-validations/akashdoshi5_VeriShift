# VeriShift Configuration & Team Control Guide (`.verishift.yml`)

Every team controls **exactly** which VeriShift checks run, which categories are suppressed, which guardrails are enforced, and which LLM backend (or zero-LLM mode) is used—all from a single `.verishift.yml` file in their repository (or passed via `--config`).

---

## 1. All Checks VeriShift Provides

| Check / Capability | Config Key | Default | Needs LLM? | What It Does | How to Skip / Control |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Markdown Health & Trend Audit** | `checks.trend_audit` | `true` | Yes *(or keyless MCP / `--dry-run`)* | Reads configured `.md` docs, scores **Baseline Health (0–100)**, and ranks improvement suggestions on a **15-point rubric** (Impact, Drop-in Safety, Effort). | Set `checks.trend_audit: false` to skip with exit code `0` and `$0.00` spend. |
| **Documentation Drift Gate** | `checks.drift_gate` | `true` | **No** | Runs `git diff --name-only` between `last_verified_commit` and `HEAD` to warn when high-signal files (`pom.xml`, `package.json`, `pyproject.toml`, `schema.sql`, routes/controllers/batch configs) changed with zero `.md` updates. | Set `checks.drift_gate: false` to always skip, or pass `--ignore-drift` for a single run. |
| **Security & CVE Scans** | `checks.security_scan` | `true` | **No** *(OSV.dev / AST in Phase 3)* | Scans dependencies for CVEs and surfaces security hardening suggestions. | Set `checks.security_scan: false` to skip security scans **and** suppress `"security"` suggestions in `verishift audit` (ideal if your team already runs Snyk, Wiz, or Dependabot). |
| **Category Suppression** | `checks.disabled_categories` | `[]` | **No** | Suppresses specific suggestion categories (`security`, `architecture`, `performance`, `ci`, `dx`, `observability`). | List any categories to mute, e.g. `disabled_categories: ["security", "dx"]`. |
| **Autonomous Verified PRs** | `checks.auto_pr` | `false` | Yes *(Phase 4)* | Opt-in isolated Git worktree implementation + 4-layer verification gate + PR creation. | **Disabled by default.** Leave `false` to keep VeriShift strictly read-only. |
| **Pre-LLM Secret Redactor** | `redaction.custom_patterns` | **Always ON** | **No** | Strips API keys (Gemini, OpenAI, Anthropic, AWS, GitHub), Bearer tokens, PEM private keys, URL/DB credentials, private IPv4s, and your custom regexes before any external LLM call. | **Cannot be disabled** for external LLMs. Extend with `redaction.custom_patterns`. |

---

## 2. Full Annotated `.verishift.yml` Reference

```yaml
project_name: "My App"

# Controls explanation depth in Markdown reports:
#   beginner     -> Executive Summary + step-by-step Guided Steps
#   intermediate -> Executive Summary + Guided Steps + Technical Trade-offs
#   senior       -> Executive Summary + Technical Trade-offs
#   all          -> All sections included
audience_level: "all"

# Relative paths inside your repo that VeriShift reads (path traversal is blocked)
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
  - "AGENTS.md"

# Hard architectural guardrails VeriShift must never violate
constraints:
  allow_ui_redesign: false       # Freeze existing UI/UX layout
  allow_schema_changes: false    # Freeze DB tables & public API contracts
  budget: "free-only"            # free-only | low-cost | enterprise

# Granular check toggles — turn off anything you don't want VeriShift running
checks:
  trend_audit: true              # Set false to skip Markdown health & trend audits
  drift_gate: true               # Set false to skip Git-diff doc drift checks
  security_scan: true            # Set false to skip security scans & security suggestions
  auto_pr: false                 # Keep false for read-only advisory mode
  disabled_categories: []        # Optional: e.g. ["security", "dx", "observability"]

# Model-agnostic LLM backend (supports keyless OIDC, corporate gateways, and offline Ollama)
llm:
  provider: "gemini"             # gemini | vertex_ai | azure_openai | bedrock | openai_compatible | ollama
  model: "auto-latest"
  search_grounding: true         # Live web grounding + citations (Gemini / Vertex AI)
  # Optional enterprise fields:
  # base_url: "https://ai-gateway.internal.company.com/v1"
  # project_id: "my-gcp-project"
  # location: "us-central1"      # GCP location or AWS region
  # deployment: "gpt-4o-mini"    # Azure OpenAI deployment
  # api_version: "2024-10-21"    # Azure OpenAI API version

# Domain-scoped credentials (Renovate pattern): tokens are sent ONLY on exact HTTPS host match
host_rules: []
  # - match_host: "ai-gateway.internal.company.com"
  #   env_token: "CORP_AI_GATEWAY_TOKEN"
  # - match_host: "artifactory.internal.company.com"
  #   env_token: "INTERNAL_ARTIFACTORY_TOKEN"

# Optional custom regex patterns redacted before any external LLM request
redaction:
  custom_patterns: []
    # - "CORP-SECRET-[A-Z0-9]{10}"
    # - "internal\\.corp\\.local"

# Anti-noise & cost ceilings
limits:
  max_suggestions_per_run: 3     # 1–50 prioritized items per run
  snooze_dismissed_days: 90      # Dismissed suggestions stay suppressed for 90 days (0 = off)
  max_cost_per_run_usd: 0.50     # Hard pre-call & post-call USD cap (0.0 for free/Ollama)

# Recommended cron schedules for CI workflows
schedule:
  trend_audit: "0 9 * * 1"       # Weekly (Monday 9 AM)
  security_scan: "0 6 * * *"     # Daily (6 AM)

# Output format & minimum 15-point rubric score
output:
  format: "github-issue"         # markdown | json | github-issue
  min_score_to_report: 11        # Only report suggestions scoring >= 11 / 15
```

---

## 3. Ready-to-Use Team Profile Examples

### Example A — Skip Security Scans (Team Already Uses Snyk / Dependabot / Wiz)
If another security scanner already covers CVEs and security policies, disable `security_scan` in `.verishift.yml`. VeriShift skips security scans **and** automatically filters `"security"` suggestions out of trend audits:

```yaml
project_name: "Checkout Service"
audience_level: "senior"
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
checks:
  trend_audit: true
  drift_gate: true
  security_scan: false           # <-- Skips security scans & suppresses security recommendations
  auto_pr: false
output:
  format: "github-issue"
  min_score_to_report: 12
```

### Example B — Architecture & Performance Only (Mute Security, DX & Drift Gate)
```yaml
project_name: "Analytics Pipeline"
docs_paths:
  - "README.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
checks:
  trend_audit: true
  drift_gate: false              # <-- Never pause on doc drift
  security_scan: false           # <-- Skip security scans
  disabled_categories:
    - "dx"                       # <-- Also skip developer-experience suggestions
    - "observability"
```

### Example C — Zero-LLM / Drift Gate Only (No API Keys, `$0.00` Spend)
Run VeriShift purely as a deterministic documentation-drift check in CI without configuring any LLM provider:

```yaml
project_name: "Core Ledger"
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
checks:
  trend_audit: false             # <-- `verishift audit` exits 0 cleanly with status: skipped
  drift_gate: true
  security_scan: false
```

### Example D — Enterprise Keyless Corporate Gateway + Custom Redaction
```yaml
project_name: "Enterprise Payments"
audience_level: "all"
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
constraints:
  allow_ui_redesign: false
  allow_schema_changes: false
  budget: "enterprise"
checks:
  trend_audit: true
  drift_gate: true
  security_scan: true
  auto_pr: false
llm:
  provider: "openai_compatible"
  base_url: "https://ai-gateway.internal.company.com/v1"
  model: "org-approved-model"
  search_grounding: false
host_rules:
  - match_host: "ai-gateway.internal.company.com"
    env_token: "CORP_AI_GATEWAY_TOKEN"
redaction:
  custom_patterns:
    - "ACCT-[0-9]{12}"
limits:
  max_suggestions_per_run: 3
  snooze_dismissed_days: 90
  max_cost_per_run_usd: 0.25
```

### Example E — 100% Air-Gapped Local Ollama (`$0.00` Cost, Zero Outbound Traffic)
```yaml
project_name: "Offline Trading Engine"
docs_paths:
  - "README.md"
  - "BOT_RULES.md"
checks:
  trend_audit: true
  drift_gate: true
  security_scan: true
llm:
  provider: "ollama"
  model: "llama3.2"
  search_grounding: false
limits:
  max_cost_per_run_usd: 0.0
output:
  format: "markdown"
```

---

## 4. Related Guides
- [Enterprise Keyless OIDC & CI/CD Integration (`docs/ENTERPRISE_CICD.md`)](ENTERPRISE_CICD.md)
- [Security Architecture & Self-Hosting (`SECURITY.md`)](../SECURITY.md)
