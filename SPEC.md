# VeriShift: Self-Evolving, Pluggable App Improvement, Security & Verification Engine

## 1. Core Objective & Distribution Model
- **Repository:** `github.com/akashdoshi5/VeriShift` (starts private during Phase 1 dogfooding; open-sourced under **Apache-2.0** for enterprise patent protection and adoption).
- **Distribution:** Zero-intrusion Python CLI, reusable GitHub Action (`action.yml`), hardened self-hosted Docker image (`Dockerfile`), and native MCP Server. No hosted SaaS server required—organizations run VeriShift inside their own CI/CD runners using their own LLM endpoints.

## 2. Pluggable Config (`.verishift.yml` in User Repos)
```yaml
project_name: "My App"
audience_level: "all" # beginner | intermediate | senior | all
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
  - "AGENTS.md"
constraints:
  allow_ui_redesign: false
  allow_schema_changes: false
  budget: "free-only" # free-only | low-cost | enterprise
llm:
  provider: "gemini" # gemini | vertex_ai | azure_openai | bedrock | openai | anthropic | ollama
  model: "auto-latest"
  search_grounding: true
host_rules:
  # Domain-scoped credentials (Renovate pattern) so internal tokens never leak externally
  - match_host: "artifactory.internal.company.com"
    env_token: "INTERNAL_ARTIFACTORY_TOKEN"
limits:
  max_suggestions_per_run: 3
  snooze_dismissed_days: 90
  max_cost_per_run_usd: 0.50
schedule:
  trend_audit: "0 9 * * 1" # Weekly (Monday 9 AM)
  security_scan: "0 6 * * *" # Daily (6 AM)
output:
  format: "github-issue" # markdown | json | github-issue
  min_score_to_report: 11 # Out of 15
```
