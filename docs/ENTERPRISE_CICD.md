# Enterprise CI/CD & Keyless OIDC Integration Guide

Organizations do **not** need to paste static consumer API keys (such as `GEMINI_API_KEY`) into individual repositories. VeriShift supports **keyless Cloud IAM / OIDC federation**, **corporate OpenAI-compatible LLM gateways** (LiteLLM, Apigee, Kong AI, Portkey), **keyless IDE MCP audits**, and **100% offline Ollama**.

---

## 1. GitHub Actions OIDC → Google Cloud Vertex AI (Zero Static Keys)

Configure `.verishift.yml`:
```yaml
project_name: "Orders API"
llm:
  provider: "vertex_ai"
  model: "auto-latest"
  project_id: "my-gcp-prod-project"
  location: "us-central1"
  search_grounding: true
```

Workflow (`.github/workflows/verishift-vertex.yml`):
```yaml
name: VeriShift Audit (Vertex AI OIDC)
on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write
  issues: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: gcp-auth
        uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.GCP_WORKLOAD_IDENTITY_PROVIDER }}
          service_account: ${{ vars.GCP_VERISHIFT_SA }}
          token_format: access_token
      - uses: akashdoshi5/VeriShift@main
        env:
          VERTEX_AI_ACCESS_TOKEN: ${{ steps.gcp-auth.outputs.access_token }}
        with:
          output-format: "github-issue"
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

---

## 2. GitHub Actions OIDC → AWS Bedrock (Zero Static Keys)

Configure `.verishift.yml`:
```yaml
project_name: "Billing Service"
llm:
  provider: "bedrock"
  model: "anthropic.claude-3-5-sonnet-20241022-v2:0"
  location: "us-east-1"
  search_grounding: false
```

Workflow (`.github/workflows/verishift-bedrock.yml`):
```yaml
name: VeriShift Audit (AWS Bedrock OIDC)
on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write
  issues: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.AWS_VERISHIFT_ROLE_ARN }}
          aws-region: us-east-1
      - uses: akashdoshi5/VeriShift@main
        with:
          output-format: "github-issue"
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

---

## 3. GitHub Actions OIDC → Azure OpenAI (Entra ID / Managed Identity)

Configure `.verishift.yml`:
```yaml
project_name: "Payments Portal"
llm:
  provider: "azure_openai"
  base_url: "https://my-org-openai.openai.azure.com"
  deployment: "gpt-4o-mini"
  api_version: "2024-10-21"
  search_grounding: false
```

Workflow (`.github/workflows/verishift-azure.yml`):
```yaml
name: VeriShift Audit (Azure OpenAI OIDC)
on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write
  issues: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - name: Mint short-lived Entra ID token
        run: |
          TOKEN="$(az account get-access-token --resource https://cognitiveservices.azure.com --query accessToken -o tsv)"
          echo "::add-mask::$TOKEN"
          echo "AZURE_OPENAI_BEARER_TOKEN=$TOKEN" >> "$GITHUB_ENV"
      - uses: akashdoshi5/VeriShift@main
        with:
          output-format: "github-issue"
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

---

## 4. Corporate Internal LLM Gateway (LiteLLM / Apigee / Kong AI) + `host_rules`

Scope your internal gateway token strictly to your corporate domain so it can **never** leak to any external URL:

```yaml
project_name: "Core Platform"
llm:
  provider: "openai_compatible"
  base_url: "https://ai-gateway.internal.company.com/v1"
  model: "org-approved-claude-or-gemini"
  search_grounding: false
host_rules:
  - match_host: "ai-gateway.internal.company.com"
    env_token: "CORP_AI_GATEWAY_TOKEN"
```

---

## 5. Self-Hosted Docker / GitLab CI / Air-Gapped Runners

Run the hardened non-root container (`USER 10001:10001`) against local Ollama or your internal gateway:

```bash
docker run --rm \
  --read-only \
  --tmpfs /tmp \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -e CORP_AI_GATEWAY_TOKEN \
  -v "$PWD:/workspace:ro" \
  verishift:latest audit /workspace --output markdown
```
