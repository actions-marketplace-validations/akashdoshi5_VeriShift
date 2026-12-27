# Security Policy

VeriShift is engineered around a **stateless, zero-intrusion, self-hosted security model** (modeled after Renovate): organizations run VeriShift inside their own developer machines, CI/CD runners, or air-gapped containers using their own LLM endpoints. VeriShift operates **no hosted SaaS backend** and never persists user source code outside the ephemeral runner.

---

## Security Architecture Guarantees

### 1. Stateless & Ephemeral Execution
- VeriShift processes documentation and Git metadata strictly inside the local runner or ephemeral container.
- No telemetry, source code, or prompts are transmitted to VeriShift maintainers.
- Only `.verishift-history.json` (containing commit SHAs, suggestion IDs, scores, and snooze timestamps—never source code or secrets) is written locally when running live audits.

### 2. Mandatory Pre-LLM Secret Redaction (`core/redactor.py`)
- **Every** prompt and system prompt sent to an external LLM passes through `verishift.core.redactor.Redactor` inside `LLMAdapter.generate()` before leaving the machine.
- Built-in linear-time (ReDoS-safe) redaction strips:
  - API keys & tokens (Gemini, OpenAI, Anthropic, AWS access/secret keys, GitHub classic & fine-grained PATs, PEM private key blocks)
  - Bearer / Authorization tokens
  - Embedded URL & database credentials (`scheme://user:pass@host`)
  - Private & link-local IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`)
  - Organization-defined `redaction.custom_patterns` in `.verishift.yml`
- Logs and `RedactionSummary` objects record only category names and counts—never matched secret values.
- HTTP transport errors never chain raw request objects containing authentication headers onto exception `__cause__`.

### 3. Domain-Scoped Credentials (`host_rules`)
- Private registry, corporate gateway, and internal API tokens are scoped strictly by exact DNS hostname via `host_rules` in `.verishift.yml` (wildcards, paths, ports, and inline literal tokens are rejected by Pydantic validation).
- Tokens are read from environment variables into Pydantic `SecretStr` objects and attached **only** on exact hostname matches over HTTPS (or `localhost` HTTP for local testing), preventing accidental credential leakage to external domains.

### 4. Keyless & Air-Gapped Execution Modes
- **Keyless IDE MCP Mode (`prepare_audit`):** Runs Drift Gate, ingestion, and redaction locally with zero external API keys so an approved IDE LLM can perform reasoning inside the developer's existing session.
- **100% Offline Mode (`ollama`):** Runs against local `http://localhost:11434` with zero external network calls and `$0.00` token cost.
- **Hardened Self-Hosted Container (`Dockerfile`):** Runs as non-root UID/GID `10001`, supports read-only root filesystems, and drops all Linux capabilities:
  ```bash
  docker run --rm \
    --read-only \
    --tmpfs /tmp \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    -v "$PWD:/workspace:ro" \
    verishift:latest audit /workspace --dry-run
  ```

---

## Reporting a Vulnerability

Please **do not** open a public GitHub Issue for security vulnerabilities, redaction bypasses, or credential-handling bugs.

1. Use **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability`) on https://github.com/akashdoshi5/VeriShift/security/advisories/new.
2. Include a minimal reproduction (using synthetic/fake secret fixtures—never real production tokens), affected version/commit SHA, and expected vs. actual behavior.
3. We aim to acknowledge reports within **48 hours**, provide a triage assessment within **5 business days**, and coordinate a fix and disclosure timeline with the reporter.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` (`main`) | Yes |
