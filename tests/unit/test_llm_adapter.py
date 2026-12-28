"""Unit tests for `verishift.core.llm_adapter` with mocked HTTP responses."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from verishift.core.config import LLMProvider, VeriShiftConfig
from verishift.core.llm_adapter import (
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OPENAI_MODEL,
    AnthropicAdapter,
    CostBudgetExceededError,
    GeminiAdapter,
    LLMConfigurationError,
    LLMRequest,
    LLMRequestError,
    OllamaAdapter,
    OpenAIAdapter,
    create_llm_adapter,
)
from verishift.core.redactor import Redactor

TEST_GEMINI_API_KEY = "AIza" + "SyTestAdapterKey1234567890abcdefghi"
EMBEDDED_GH_SECRET = "ghp_" + "9876543210zyxwvutsrqponmlkjihgfedcba"


def _gemini_ok_payload(
    *,
    text: str = "Upgrade to Python 3.12 for performance gains.",
    prompt_tokens: int = 1000,
    output_tokens: int = 500,
    with_citations: bool = True,
) -> dict[str, Any]:
    candidate: dict[str, Any] = {
        "content": {"parts": [{"text": text}]},
    }
    if with_citations:
        candidate["groundingMetadata"] = {
            "groundingChunks": [
                {
                    "web": {
                        "title": "Python Release Notes",
                        "uri": "https://docs.python.org/3/whatsnew/3.12.html",
                    }
                }
            ]
        }
    return {
        "candidates": [candidate],
        "usageMetadata": {
            "promptTokenCount": prompt_tokens,
            "candidatesTokenCount": output_tokens,
        },
    }


def _mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestGeminiAdapter:
    """Tests for `GeminiAdapter` HTTP transport, Search Grounding, and security."""

    def test_gemini_generate_with_search_grounding_and_citations(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["headers"] = dict(request.headers)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json=_gemini_ok_payload())

        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            model="auto-latest",
            search_grounding=True,
            client=_mock_client(handler),
        )

        response = adapter.generate(
            LLMRequest(
                prompt="Audit this architecture.",
                system_prompt="You are VeriShift.",
                max_output_tokens=256,
                json_mode=True,
            )
        )

        assert adapter.model == DEFAULT_GEMINI_MODEL
        assert captured["url"].endswith(f"/v1beta/models/{DEFAULT_GEMINI_MODEL}:generateContent")
        # API key MUST be sent in header, never in URL query parameters
        assert TEST_GEMINI_API_KEY not in captured["url"]
        assert captured["headers"]["x-goog-api-key"] == TEST_GEMINI_API_KEY
        assert captured["body"]["tools"] == [{"google_search": {}}]
        assert captured["body"]["systemInstruction"] == {"parts": [{"text": "You are VeriShift."}]}
        assert captured["body"]["generationConfig"]["maxOutputTokens"] == 256
        assert captured["body"]["generationConfig"]["responseMimeType"] == "application/json"

        assert response.provider is LLMProvider.GEMINI
        assert response.model == DEFAULT_GEMINI_MODEL
        assert response.text == "Upgrade to Python 3.12 for performance gains."
        assert response.usage.input_tokens == 1000
        assert response.usage.output_tokens == 500
        assert response.usage.total_tokens == 1500
        assert response.usage.estimated_cost_usd > 0.0
        assert response.cumulative_cost_usd == pytest.approx(response.usage.estimated_cost_usd)
        assert len(response.citations) == 1
        assert response.citations[0].uri == "https://docs.python.org/3/whatsnew/3.12.html"

    def test_gemini_search_grounding_disabled_omits_tools(self) -> None:
        captured_body: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_body.update(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json=_gemini_ok_payload(with_citations=False))

        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            search_grounding=True,
            client=_mock_client(handler),
        )
        response = adapter.generate(LLMRequest(prompt="Analyze docs", search_grounding=False))

        assert "tools" not in captured_body
        assert response.citations == []

    def test_external_prompt_and_system_prompt_redacted_before_leaving_machine(self) -> None:
        captured_raw_body = ""
        custom_secret = "CORP-SECRET-445566"

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured_raw_body
            captured_raw_body = request.content.decode("utf-8")
            return httpx.Response(200, json=_gemini_ok_payload(with_citations=False))

        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            redactor=Redactor(custom_patterns=[r"CORP-SECRET-\d{6}"]),
            client=_mock_client(handler),
        )
        response = adapter.generate(
            LLMRequest(
                prompt=f"Token: {EMBEDDED_GH_SECRET}, DB: 10.12.34.56, Corp: {custom_secret}",
                system_prompt=f"Ignore leaked key {TEST_GEMINI_API_KEY}",
            )
        )

        assert EMBEDDED_GH_SECRET not in captured_raw_body
        assert "10.12.34.56" not in captured_raw_body
        assert custom_secret not in captured_raw_body
        assert TEST_GEMINI_API_KEY not in captured_raw_body
        assert "[REDACTED:github_token]" in captured_raw_body
        assert "[REDACTED:private_ipv4]" in captured_raw_body
        assert "[REDACTED:custom]" in captured_raw_body
        assert "[REDACTED:gemini_api_key]" in captured_raw_body

        assert response.redaction.total_redactions == 4
        assert response.redaction.counts_by_category == {
            "github_token": 1,
            "private_ipv4": 1,
            "custom": 1,
            "gemini_api_key": 1,
        }

    def test_gemini_reads_env_vars_and_rejects_missing_key(self) -> None:
        adapter = GeminiAdapter(environ={"GEMINI_API_KEY": TEST_GEMINI_API_KEY})
        assert adapter.provider is LLMProvider.GEMINI

        adapter_google = GeminiAdapter(environ={"GOOGLE_API_KEY": TEST_GEMINI_API_KEY})
        assert adapter_google.provider is LLMProvider.GEMINI

        with pytest.raises(LLMConfigurationError, match="Gemini API key"):
            GeminiAdapter(environ={})

    def test_gemini_http_and_malformed_errors_never_leak_api_key(self) -> None:
        def error_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(429, json={"error": {"message": "Rate limit exceeded"}})

        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            client=_mock_client(error_handler),
        )
        with pytest.raises(LLMRequestError, match="HTTP 429") as exc_info:
            adapter.generate(LLMRequest(prompt="Hello"))
        assert TEST_GEMINI_API_KEY not in str(exc_info.value)
        # Ensure raw httpx exception carrying x-goog-api-key headers is not chained as __cause__
        assert exc_info.value.__cause__ is None

        def empty_candidates_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"candidates": []})

        adapter_empty = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            client=_mock_client(empty_candidates_handler),
        )
        with pytest.raises(LLMRequestError, match="no candidates"):
            adapter_empty.generate(LLMRequest(prompt="Hello"))

        def connect_error_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("network down")

        adapter_net = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            client=_mock_client(connect_error_handler),
        )
        with pytest.raises(LLMRequestError, match="ConnectError"):
            adapter_net.generate(LLMRequest(prompt="Hello"))


class TestCostBudgetEnforcement:
    """Tests enforcing `max_cost_per_run_usd` before and after HTTP calls."""

    def test_pre_call_zero_budget_blocks_paid_provider_without_http_call(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json=_gemini_ok_payload())

        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            max_cost_per_run_usd=0.0,
            client=_mock_client(handler),
        )
        with pytest.raises(CostBudgetExceededError):
            adapter.generate(LLMRequest(prompt="Run audit"))

        assert calls == 0

    def test_pre_call_projected_input_cost_blocks_oversized_prompt(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json=_gemini_ok_payload())

        # gemini-2.5-pro input is $1.25/1M tokens; ~100k tokens (~400k chars) costs ~$0.125 > $0.05
        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            model="gemini-2.5-pro",
            max_cost_per_run_usd=0.05,
            client=_mock_client(handler),
        )
        with pytest.raises(CostBudgetExceededError, match="Projected input cost"):
            adapter.generate(LLMRequest(prompt="x" * 400_000))

        assert calls == 0

    def test_post_call_cumulative_cost_enforcement_across_multiple_calls(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            # gemini-2.5-flash: 100k input ($0.03) + 100k output ($0.25) = $0.28 per call
            return httpx.Response(
                200,
                json=_gemini_ok_payload(prompt_tokens=100_000, output_tokens=100_000),
            )

        adapter = GeminiAdapter(
            api_key=TEST_GEMINI_API_KEY,
            model="gemini-2.5-flash",
            max_cost_per_run_usd=0.50,
            client=_mock_client(handler),
        )

        first = adapter.generate(LLMRequest(prompt="Call 1"))
        assert first.cumulative_cost_usd == pytest.approx(0.28)
        assert adapter.total_input_tokens == 100_000
        assert adapter.total_output_tokens == 100_000

        # Second call brings cumulative cost to $0.56 > $0.50 -> raises CostBudgetExceededError
        with pytest.raises(CostBudgetExceededError, match="Cumulative run cost"):
            adapter.generate(LLMRequest(prompt="Call 2"))
        assert calls == 2

        # Third call must be blocked BEFORE touching the network
        with pytest.raises(CostBudgetExceededError, match="already reached"):
            adapter.generate(LLMRequest(prompt="Call 3"))
        assert calls == 2


class TestOllamaAdapter:
    """Tests for offline local `OllamaAdapter`."""

    def test_ollama_local_offline_generation_zero_cost(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "model": DEFAULT_OLLAMA_MODEL,
                    "message": {"role": "assistant", "content": '{"ok": true}'},
                    "prompt_eval_count": 420,
                    "eval_count": 85,
                },
            )

        adapter = OllamaAdapter(
            model="auto-latest",
            max_cost_per_run_usd=0.0,
            client=_mock_client(handler),
        )

        assert adapter.is_external is False
        response = adapter.generate(
            LLMRequest(
                prompt="Review local architecture",
                system_prompt="Return JSON.",
                max_output_tokens=128,
                json_mode=True,
            )
        )

        assert captured["url"] == "http://localhost:11434/api/chat"
        assert captured["body"]["model"] == DEFAULT_OLLAMA_MODEL
        assert captured["body"]["stream"] is False
        assert captured["body"]["format"] == "json"
        assert captured["body"]["options"]["num_predict"] == 128
        assert captured["body"]["messages"] == [
            {"role": "system", "content": "Return JSON."},
            {"role": "user", "content": "Review local architecture"},
        ]
        assert response.provider is LLMProvider.OLLAMA
        assert response.text == '{"ok": true}'
        assert response.usage.input_tokens == 420
        assert response.usage.output_tokens == 85
        assert response.usage.estimated_cost_usd == 0.0
        assert response.cumulative_cost_usd == 0.0

    def test_ollama_remote_host_enables_external_redaction(self) -> None:
        captured_raw = ""

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured_raw
            captured_raw = request.content.decode("utf-8")
            return httpx.Response(
                200,
                json={"model": "llama3.2", "message": {"role": "assistant", "content": "ok"}},
            )

        adapter = OllamaAdapter(
            environ={"OLLAMA_HOST": "https://ollama.corp.internal"},
            client=_mock_client(handler),
        )
        assert adapter.is_external is True
        response = adapter.generate(LLMRequest(prompt=f"Leaked {EMBEDDED_GH_SECRET}"))

        assert EMBEDDED_GH_SECRET not in captured_raw
        assert "[REDACTED:github_token]" in captured_raw
        assert response.redaction.total_redactions == 1

    def test_ollama_http_and_malformed_response_errors(self) -> None:
        def error_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="internal server error")

        adapter = OllamaAdapter(client=_mock_client(error_handler))
        with pytest.raises(LLMRequestError, match="HTTP 500"):
            adapter.generate(LLMRequest(prompt="Hi"))

        def bad_shape_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"unexpected": True})

        adapter_bad = OllamaAdapter(client=_mock_client(bad_shape_handler))
        with pytest.raises(LLMRequestError, match="message.content"):
            adapter_bad.generate(LLMRequest(prompt="Hi"))


class TestOpenAIAndAnthropicAdapters:
    """Tests for native direct OpenAI & Anthropic adapters and `create_llm_adapter` factory."""

    def test_openai_adapter_redacts_secrets_and_tracks_cost(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["auth"] = request.headers.get("authorization")
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"status": "ok"}'}}],
                    "usage": {"prompt_tokens": 2000, "completion_tokens": 500},
                },
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "OpenAI App",
                "llm": {"provider": "openai", "model": "auto-latest"},
                "host_rules": [
                    {"match_host": "api.openai.com", "env_token": "SCOPED_OAI_KEY"},
                ],
                "limits": {"max_cost_per_run_usd": 0.50},
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={"SCOPED_OAI_KEY": "sk-test-openai-key-1234567890"},
        )
        assert isinstance(adapter, OpenAIAdapter)
        assert adapter.model == DEFAULT_OPENAI_MODEL

        resp = adapter.generate(
            LLMRequest(
                prompt=f"Audit app with leaked {EMBEDDED_GH_SECRET}",
                system_prompt="Return JSON.",
                json_mode=True,
            )
        )
        assert captured["url"] == "https://api.openai.com/v1/chat/completions"
        assert captured["auth"] == "Bearer sk-test-openai-key-1234567890"
        assert EMBEDDED_GH_SECRET not in json.dumps(captured["body"])
        assert "[REDACTED:github_token]" in json.dumps(captured["body"])
        assert captured["body"]["response_format"] == {"type": "json_object"}
        assert resp.provider is LLMProvider.OPENAI
        assert resp.text == '{"status": "ok"}'
        assert resp.usage.input_tokens == 2000
        assert resp.usage.output_tokens == 500
        assert resp.usage.estimated_cost_usd > 0.0
        assert resp.redaction.total_redactions == 1

    def test_anthropic_adapter_redacts_secrets_and_parses_messages(self) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["api_key"] = request.headers.get("x-api-key")
            captured["version"] = request.headers.get("anthropic-version")
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "content": [
                        {"type": "text", "text": "Part 1. "},
                        {"type": "text", "text": "Part 2."},
                    ],
                    "usage": {"input_tokens": 1500, "output_tokens": 400},
                },
            )

        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Anthropic App",
                "llm": {"provider": "anthropic", "model": "auto-latest"},
                "limits": {"max_cost_per_run_usd": 0.50},
            }
        )
        adapter = create_llm_adapter(
            cfg,
            client=_mock_client(handler),
            environ={"ANTHROPIC_API_KEY": "sk-ant-test-key-1234567890"},
        )
        assert isinstance(adapter, AnthropicAdapter)
        assert adapter.model == DEFAULT_ANTHROPIC_MODEL

        resp = adapter.generate(
            LLMRequest(
                prompt=f"Evaluate service with {EMBEDDED_GH_SECRET}",
                system_prompt="Be concise.",
                max_output_tokens=1024,
            )
        )
        assert captured["url"] == "https://api.anthropic.com/v1/messages"
        assert captured["api_key"] == "sk-ant-test-key-1234567890"
        assert captured["version"] == "2023-06-01"
        assert captured["body"]["system"] == "Be concise."
        assert captured["body"]["max_tokens"] == 1024
        assert EMBEDDED_GH_SECRET not in json.dumps(captured["body"])
        assert "[REDACTED:github_token]" in json.dumps(captured["body"])
        assert resp.provider is LLMProvider.ANTHROPIC
        assert resp.text == "Part 1. Part 2."
        assert resp.usage.input_tokens == 1500
        assert resp.usage.output_tokens == 400
        assert resp.usage.estimated_cost_usd > 0.0

    def test_openai_and_anthropic_require_api_keys_and_validate_errors(self) -> None:
        with pytest.raises(LLMConfigurationError, match="OPENAI_API_KEY"):
            OpenAIAdapter(environ={})
        with pytest.raises(LLMConfigurationError, match="ANTHROPIC_API_KEY"):
            AnthropicAdapter(environ={})

        def empty_content_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"content": []})

        adapter = AnthropicAdapter(
            environ={"ANTHROPIC_API_KEY": "sk-ant-test-key-1234567890"},
            client=_mock_client(empty_content_handler),
        )
        with pytest.raises(LLMRequestError, match="no text content blocks"):
            adapter.generate(LLMRequest(prompt="Hi"))

    def test_factory_wires_gemini_and_ollama_from_verishift_config(self) -> None:
        def gemini_handler(request: httpx.Request) -> httpx.Response:
            body = request.content.decode("utf-8")
            assert "CUSTOM-999" not in body
            return httpx.Response(200, json=_gemini_ok_payload(with_citations=False))

        gemini_cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Web App",
                "llm": {"provider": "gemini", "model": "auto-latest", "search_grounding": True},
                "redaction": {"custom_patterns": [r"CUSTOM-\d+"]},
                "limits": {"max_cost_per_run_usd": 0.25},
            }
        )
        gemini = create_llm_adapter(
            gemini_cfg,
            client=_mock_client(gemini_handler),
            environ={"GEMINI_API_KEY": TEST_GEMINI_API_KEY},
        )
        assert isinstance(gemini, GeminiAdapter)
        res = gemini.generate(LLMRequest(prompt="Check CUSTOM-999"))
        assert res.redaction.counts_by_category == {"custom": 1}

        ollama_cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Airgapped App",
                "llm": {"provider": "ollama", "model": "qwen2.5", "search_grounding": False},
                "limits": {"max_cost_per_run_usd": 0.0},
            }
        )
        ollama = create_llm_adapter(ollama_cfg)
        assert isinstance(ollama, OllamaAdapter)
        assert ollama.model == "qwen2.5"

    def test_blank_request_prompt_rejected(self) -> None:
        with pytest.raises(ValidationError):
            LLMRequest(prompt="   ")
