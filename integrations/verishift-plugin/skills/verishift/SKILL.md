---
name: verishift
description: Run zero-intrusion app health audits, documentation drift checks, OSV.dev + CISA KEV/EPSS active-exploit security scans, and isolated verified dependency upgrades using VeriShift's MCP tools.
---

# VeriShift Skill

Use VeriShift's `verishift-engine` MCP tools whenever the user asks to audit a
repository's architecture health, check documentation drift, scan dependencies
for actively exploited CVEs, or safely upgrade a vulnerable dependency.

## Recommended Workflow

1. **Documentation Drift Check (`drift_check`):**
   - Call `drift_check(repo_path=".")` first to verify whether high-signal build,
     schema, or route files changed without matching `.md` updates.
2. **Keyless Health & Trend Audit (`prepare_audit` — preferred in IDEs):**
   - Call `prepare_audit(repo_path=".")`.
   - VeriShift ingests the project's `.verishift.yml` and `.md` docs, strips all
     secrets/tokens/private IPs via its redactor, and returns the sanitized
     rubric prompt.
   - Evaluate the project directly using the host IDE's LLM — **zero external
     API keys required**.
3. **Active-Exploit Security Scan (`security_scan`):**
   - Call `security_scan(repo_path=".")` to scan lockfiles across Python,
     Node.js, Maven/Gradle, Go, and Rust via OSV.dev + CISA KEV + FIRST.org EPSS,
     map code reachability, and compute 0–100% Upgrade Confidence Scores.
   - Respect `checks.security_scan: false` in `.verishift.yml` automatically.
4. **Verified Upgrade Implementation (CLI):**
   - For high-confidence CVE fixes, preview safely first:
     `verishift implement <CVE-ID> --target-dir . --dry-run`
   - Apply inside an isolated Git worktree with the 4-layer verification gate:
     `verishift implement <CVE-ID> --package <pkg> --target-version <ver> --target-dir .`
