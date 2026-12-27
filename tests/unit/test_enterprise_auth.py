"""Unit tests for Step 12 keyless OIDC Cloud IAM adapters and corporate LLM gateways."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from verishift.core.config import LLMProvider, VeriShiftConfig
from verishift.core.llm_adapter import (
    AzureOpenAIAdapter,
    BedrockAdapter,
    LLMConfigurationError,
    LLMRequest,
    LLMRequestError,
    OpenAICompatibleGatewayAdapter,
    VertexAIAdapter,
    create_llm_adapter,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
LEAKED_SECRET = "ghp_" + "9876543210zyxwvutsrqponmlkjihgfedcba"


def _mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestVertexAIKeylessAdapter:
    """Tests for Vertex AI OIDC / Workload Identity Bearer token transport."""

    def test_vertex_ai_oidc_bearer_grounding_and_redaction(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["auth"] = request.headers.get("authorization")
            captured["raw_body"] = request.content.decode("utf-8")
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {"parts": [{"text": '{"ok": true}'}]},
                            "groundingMetadata": {
                                "groundingChunks": [
                                    {
                                        "web": {
                                            "title": "GCP Docs",
                                            "uri": "https://cloud.google.com",
                                        }
                                    }
                                ]
                            },
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 500, "candidatesTokenCount": 100},
                },
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "GCP Service",
                "llm": {
                    "provider": "vertex_ai",
                    "model": "auto-latest",
                    "project_id": "acme-prod-123",
                    "location": "europe-west4",
                    "search_grounding": True,
                },
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={"VERTEX_AI_ACCESS_TOKEN": "ya29.short-lived-oidc-token"},
        )
        assert isinstance(adapter, VertexAIAdapter)

        response = adapter.generate(LLMRequest(prompt=f"Audit repo with {LEAKED_SECRET}"))

        assert captured["url"].startswith(
            "https://europe-west4-aiplatform.googleapis.com/v1/"
            "projects/acme-prod-123/locations/europe-west4/publishers/google/models/"
        )
        assert captured["auth"] == "Bearer ya29.short-lived-oidc-token"
        assert LEAKED_SECRET not in captured["raw_body"]
        assert response.provider is LLMProvider.VERTEX_AI
        assert response.redaction.total_redactions == 1
        assert len(response.citations) == 1

    def test_vertex_ai_falls_back_to_gcp_metadata_server(self) -> None:
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            if "metadata.google.internal" in str(request.url):
                assert request.headers.get("metadata-flavor") == "Google"
                return httpx.Response(200, json={"access_token": "ya29.metadata-token"})
            assert request.headers.get("authorization") == "Bearer ya29.metadata-token"
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
            )

        adapter = VertexAIAdapter(
            project_id="acme-gcp",
            client=_mock_client(handler),
            environ={},
        )
        res = adapter.generate(LLMRequest(prompt="Ping"))
        assert res.text == "ok"
        assert len(calls) == 2

    def test_vertex_ai_missing_project_or_token_raises_config_error(self) -> None:
        with pytest.raises(LLMConfigurationError, match="project_id"):
            VertexAIAdapter(environ={})

        def fail_metadata(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("no metadata server")

        adapter = VertexAIAdapter(
            project_id="acme-gcp",
            client=_mock_client(fail_metadata),
            environ={},
        )
        with pytest.raises(LLMConfigurationError, match="OAuth2 access token"):
            adapter.generate(LLMRequest(prompt="Ping"))


class TestAzureOpenAIKeylessAdapter:
    """Tests for Azure OpenAI Entra ID Bearer and `host_rules`-scoped auth."""

    def test_azure_openai_entra_id_bearer_and_json_mode(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["auth"] = request.headers.get("authorization")
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "model": "gpt-4o-mini",
                    "choices": [{"message": {"content": '{"score": 90}'}}],
                    "usage": {"prompt_tokens": 300, "completion_tokens": 50},
                },
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Azure App",
                "llm": {
                    "provider": "azure_openai",
                    "base_url": "https://acme-ai.openai.azure.com",
                    "deployment": "gpt-4o-mini",
                    "api_version": "2024-10-21",
                },
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={"AZURE_OPENAI_BEARER_TOKEN": "eyJ.entra-id-oidc"},
        )
        assert isinstance(adapter, AzureOpenAIAdapter)

        res = adapter.generate(
            LLMRequest(prompt=f"Check {LEAKED_SECRET}", system_prompt="JSON", json_mode=True)
        )

        assert captured["url"] == (
            "https://acme-ai.openai.azure.com/openai/deployments/gpt-4o-mini"
            "/chat/completions?api-version=2024-10-21"
        )
        assert captured["auth"] == "Bearer eyJ.entra-id-oidc"
        assert captured["body"]["response_format"] == {"type": "json_object"}
        assert LEAKED_SECRET not in json.dumps(captured["body"])
        assert res.provider is LLMProvider.AZURE_OPENAI
        assert res.usage.total_tokens == 350

    def test_azure_openai_uses_host_rules_scoped_key_and_rejects_unconfigured(self) -> None:
        captured_headers: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_headers.update(dict(request.headers))
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": "ok"}}]},
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Azure Scoped",
                "llm": {
                    "provider": "azure_openai",
                    "base_url": "https://acme-ai.openai.azure.com",
                    "deployment": "gpt-4o",
                },
                "host_rules": [
                    {
                        "match_host": "acme-ai.openai.azure.com",
                        "env_token": "CORP_AZURE_OPENAI_KEY",
                    }
                ],
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={"CORP_AZURE_OPENAI_KEY": "scoped-azure-key"},
        )
        res = adapter.generate(LLMRequest(prompt="Ping"))
        assert res.text == "ok"
        assert captured_headers["api-key"] == "scoped-azure-key"

        with pytest.raises(LLMConfigurationError, match="endpoint"):
            AzureOpenAIAdapter(environ={})


class TestBedrockKeylessAdapter:
    """Tests for AWS Bedrock Converse API with OIDC STS credentials and SigV4 signing."""

    def test_bedrock_converse_sigv4_signing_and_redaction(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["headers"] = dict(request.headers)
            captured["raw_body"] = request.content.decode("utf-8")
            return httpx.Response(
                200,
                json={
                    "output": {"message": {"content": [{"text": "Bedrock audit ready"}]}},
                    "usage": {"inputTokens": 400, "outputTokens": 120},
                },
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "AWS Service",
                "llm": {
                    "provider": "bedrock",
                    "model": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                    "location": "us-west-2",
                },
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={
                "AWS_ACCESS_KEY_ID": "ASIAIOSFODNN7EXAMPLE",
                "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "AWS_SESSION_TOKEN": "FwoGZXIvYXdzE-short-lived-oidc-session",
            },
        )
        assert isinstance(adapter, BedrockAdapter)

        res = adapter.generate(
            LLMRequest(prompt=f"Audit {LEAKED_SECRET}", system_prompt="Be concise.")
        )

        assert captured["url"] == (
            "https://bedrock-runtime.us-west-2.amazonaws.com/model/"
            "anthropic.claude-3-5-sonnet-20241022-v2%3A0/converse"
        )
        auth_header = captured["headers"]["authorization"]
        assert auth_header.startswith("AWS4-HMAC-SHA256 Credential=ASIAIOSFODNN7EXAMPLE/")
        assert "/us-west-2/bedrock/aws4_request" in auth_header
        assert "x-amz-security-token" in auth_header
        assert captured["headers"]["x-amz-security-token"] == (
            "FwoGZXIvYXdzE-short-lived-oidc-session"
        )
        assert LEAKED_SECRET not in captured["raw_body"]
        assert res.provider is LLMProvider.BEDROCK
        assert res.text == "Bedrock audit ready"
        assert res.usage.total_tokens == 520

    def test_bedrock_missing_creds_and_http_error_sanitization(self) -> None:
        with pytest.raises(LLMConfigurationError, match="AWS Bedrock credentials"):
            BedrockAdapter(environ={})

        def error_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(403, text="AccessDenied")

        adapter = BedrockAdapter(
            client=_mock_client(error_handler),
            environ={
                "AWS_ACCESS_KEY_ID": "ASIAIOSFODNN7EXAMPLE",
                "AWS_SECRET_ACCESS_KEY": "secret-key-must-never-leak",
            },
        )
        with pytest.raises(LLMRequestError, match="HTTP 403") as exc_info:
            adapter.generate(LLMRequest(prompt="Ping"))
        assert exc_info.value.__cause__ is None
        assert "secret-key-must-never-leak" not in str(exc_info.value)


class TestCorporateOpenAICompatibleGateway:
    """Tests for OpenAI-compatible internal LLM gateways with `host_rules` scoping."""

    def test_gateway_attaches_host_rules_token_only_for_matching_host(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["auth"] = request.headers.get("authorization")
            captured["raw_body"] = request.content.decode("utf-8")
            return httpx.Response(
                200,
                json={
                    "model": "corp-claude-3.5",
                    "choices": [{"message": {"content": '{"status": "ok"}'}}],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 40},
                },
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Corp App",
                "llm": {
                    "provider": "openai_compatible",
                    "base_url": "https://ai-gateway.internal.company.com/v1",
                    "model": "corp-claude-3.5",
                },
                "host_rules": [
                    {
                        "match_host": "ai-gateway.internal.company.com",
                        "env_token": "CORP_AI_GATEWAY_TOKEN",
                    }
                ],
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={"CORP_AI_GATEWAY_TOKEN": "gw-secret-token"},
        )
        assert isinstance(adapter, OpenAICompatibleGatewayAdapter)
        assert adapter.is_external is True

        res = adapter.generate(LLMRequest(prompt=f"Check {LEAKED_SECRET}", json_mode=True))
        assert captured["url"] == "https://ai-gateway.internal.company.com/v1/chat/completions"
        assert captured["auth"] == "Bearer gw-secret-token"
        assert LEAKED_SECRET not in captured["raw_body"]
        assert res.provider is LLMProvider.OPENAI_COMPATIBLE
        assert res.redaction.total_redactions == 1

        # Non-matching host MUST NOT receive the corporate token
        captured.clear()
        unmatched_cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Other Host",
                "llm": {
                    "provider": "openai_compatible",
                    "base_url": "https://other-gateway.example.com/v1",
                    "model": "corp-claude-3.5",
                },
                "host_rules": [
                    {
                        "match_host": "ai-gateway.internal.company.com",
                        "env_token": "CORP_AI_GATEWAY_TOKEN",
                    }
                ],
            }
        )
        unmatched_adapter = create_llm_adapter(
            unmatched_cfg,
            client=_mock_client(handler),
            environ={"CORP_AI_GATEWAY_TOKEN": "gw-secret-token"},
        )
        unmatched_adapter.generate(LLMRequest(prompt="Ping"))
        assert captured["auth"] is None

    def test_gateway_rejects_plaintext_non_localhost_http(self) -> None:
        with pytest.raises(ValidationError, match="https://"):
            VeriShiftConfig.model_validate(
                {
                    "project_name": "Bad URL",
                    "llm": {
                        "provider": "openai_compatible",
                        "base_url": "http://ai-gateway.internal.company.com/v1",
                    },
                }
            )

        with pytest.raises(LLMConfigurationError, match="https://"):
            OpenAICompatibleGatewayAdapter(
                base_url="http://ai-gateway.internal.company.com/v1",
                api_key=SecretStr("tok"),
            )


def test_enterprise_cicd_doc_covers_all_keyless_patterns() -> None:
    doc_path = REPO_ROOT / "docs" / "ENTERPRISE_CICD.md"
    assert doc_path.is_file()
    content = doc_path.read_text(encoding="utf-8")

    assert "google-github-actions/auth@v2" in content
    assert "aws-actions/configure-aws-credentials@v4" in content
    assert "azure/login@v2" in content
    assert "openai_compatible" in content
    assert "host_rules" in content
    assert "id-token: write" in content
