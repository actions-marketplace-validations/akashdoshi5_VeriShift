"""Model-agnostic LLM adapter layer with mandatory redaction and cost enforcement."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Mapping
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from verishift.core.config import LLMProvider, VeriShiftConfig
from verishift.core.redactor import RedactionSummary, Redactor, merge_redaction_summaries

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OLLAMA_MODEL = "llama3.2"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_HTTP_TIMEOUT_SECONDS = 60.0

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class LLMAdapterError(Exception):
    """Base exception for VeriShift LLM adapter errors."""


class LLMConfigurationError(LLMAdapterError):
    """Raised when an adapter is missing required configuration or credentials."""


class CostBudgetExceededError(LLMAdapterError):
    """Raised when an LLM request would exceed `max_cost_per_run_usd`."""


class LLMRequestError(LLMAdapterError):
    """Raised when an upstream LLM HTTP request fails or returns malformed data."""


class ModelPricing(BaseModel):
    """Per-million-token pricing used for run cost estimation and enforcement."""

    model_config = ConfigDict(extra="forbid")

    input_per_million_usd: float = Field(ge=0.0)
    output_per_million_usd: float = Field(ge=0.0)

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        """Calculate estimated USD cost for the given input and output token counts."""
        return (input_tokens / 1_000_000.0) * self.input_per_million_usd + (
            output_tokens / 1_000_000.0
        ) * self.output_per_million_usd


GEMINI_PRICING_TABLE: dict[str, ModelPricing] = {
    "gemini-2.5-flash": ModelPricing(input_per_million_usd=0.30, output_per_million_usd=2.50),
    "gemini-2.5-pro": ModelPricing(input_per_million_usd=1.25, output_per_million_usd=10.00),
    "gemini-2.0-flash": ModelPricing(input_per_million_usd=0.10, output_per_million_usd=0.40),
}
DEFAULT_PAID_PRICING = ModelPricing(input_per_million_usd=0.50, output_per_million_usd=2.50)
FREE_PRICING = ModelPricing(input_per_million_usd=0.0, output_per_million_usd=0.0)


class LLMRequest(BaseModel):
    """Model-agnostic prompt request payload."""

    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1)
    system_prompt: str | None = None
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_output_tokens: int | None = Field(default=None, ge=1)
    search_grounding: bool | None = None
    json_mode: bool = False

    @field_validator("prompt")
    @classmethod
    def _validate_prompt(cls, value: str) -> str:
        if not value.strip():
            msg = "LLM prompt must not be blank."
            raise ValueError(msg)
        return value


class TokenUsage(BaseModel):
    """Token consumption and estimated USD cost for a single LLM call."""

    model_config = ConfigDict(extra="forbid")

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)

    @property
    def total_tokens(self) -> int:
        """Return total input + output tokens."""
        return self.input_tokens + self.output_tokens


class GroundingCitation(BaseModel):
    """Web citation returned when Search Grounding is enabled."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    uri: str = Field(min_length=1)


class LLMResponse(BaseModel):
    """Structured response returned by all `LLMAdapter` implementations."""

    model_config = ConfigDict(extra="forbid")

    text: str
    provider: LLMProvider
    model: str
    usage: TokenUsage = Field(default_factory=TokenUsage)
    redaction: RedactionSummary = Field(default_factory=RedactionSummary)
    citations: list[GroundingCitation] = Field(default_factory=list)
    cumulative_cost_usd: float = Field(default=0.0, ge=0.0)


def _estimate_tokens_from_text(text: str) -> int:
    """Rough conservative token estimate (~4 characters per token) for pre-call budget checks."""
    return max(1, (len(text) + 3) // 4)


def _is_local_url(url: str) -> bool:
    """Return True iff the URL points to a local loopback host."""
    hostname = (urlparse(url).hostname or "").lower()
    return hostname in _LOCAL_HOSTS


class LLMAdapter(ABC):
    """Abstract base class enforcing redaction and cost budgets for all LLM backends."""

    provider: LLMProvider
    is_external: bool = True

    def __init__(
        self,
        *,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = True,
        redactor: Redactor | None = None,
    ) -> None:
        if max_cost_per_run_usd < 0.0:
            msg = "max_cost_per_run_usd must be non-negative."
            raise ValueError(msg)
        self.model = self._resolve_model_name(model)
        self.max_cost_per_run_usd = max_cost_per_run_usd
        self.default_search_grounding = search_grounding
        self._redactor = Redactor() if redactor is None else redactor
        self._cumulative_cost_usd = 0.0
        self._total_input_tokens = 0
        self._total_output_tokens = 0

    @property
    def cumulative_cost_usd(self) -> float:
        """Return total estimated USD spent across all calls on this adapter instance."""
        return self._cumulative_cost_usd

    @property
    def total_input_tokens(self) -> int:
        """Return cumulative input tokens across all calls."""
        return self._total_input_tokens

    @property
    def total_output_tokens(self) -> int:
        """Return cumulative output tokens across all calls."""
        return self._total_output_tokens

    def _resolve_model_name(self, model: str) -> str:
        """Resolve symbolic model names such as `auto-latest`."""
        stripped = model.strip()
        if not stripped:
            msg = "Model name must not be blank."
            raise ValueError(msg)
        return stripped

    def _get_pricing(self) -> ModelPricing:
        """Return token pricing for this adapter's resolved model."""
        return DEFAULT_PAID_PRICING

    def _check_pre_call_budget(self, request: LLMRequest) -> None:
        """Fail fast before sending a network request if the cost budget would be exceeded."""
        pricing = self._get_pricing()
        if pricing.input_per_million_usd == 0.0 and pricing.output_per_million_usd == 0.0:
            return

        if self._cumulative_cost_usd > self.max_cost_per_run_usd or (
            self.max_cost_per_run_usd == 0.0
        ):
            msg = (
                f"Run cost budget (${self.max_cost_per_run_usd:.4f}) already reached "
                f"(spent ${self._cumulative_cost_usd:.4f})."
            )
            raise CostBudgetExceededError(msg)

        estimated_input_tokens = _estimate_tokens_from_text(request.prompt)
        if request.system_prompt:
            estimated_input_tokens += _estimate_tokens_from_text(request.system_prompt)
        projected_cost = self._cumulative_cost_usd + pricing.estimate_cost(
            estimated_input_tokens, 0
        )
        if projected_cost > self.max_cost_per_run_usd:
            msg = (
                f"Projected input cost (${projected_cost:.4f}) exceeds "
                f"max_cost_per_run_usd (${self.max_cost_per_run_usd:.4f})."
            )
            raise CostBudgetExceededError(msg)

    def _redact_request(self, request: LLMRequest) -> tuple[LLMRequest, RedactionSummary]:
        """Sanitize prompt and optional system prompt before leaving the machine."""
        prompt_result = self._redactor.redact(request.prompt)
        summary = prompt_result.summary
        sanitized_system = request.system_prompt

        if request.system_prompt is not None:
            system_result = self._redactor.redact(request.system_prompt)
            sanitized_system = system_result.sanitized_text
            summary = merge_redaction_summaries(summary, system_result.summary)

        sanitized_request = request.model_copy(
            update={
                "prompt": prompt_result.sanitized_text,
                "system_prompt": sanitized_system,
            }
        )
        return sanitized_request, summary

    def generate(self, request: LLMRequest) -> LLMResponse:
        """Redact external prompts, enforce cost budgets, and invoke the concrete backend."""
        if self.is_external:
            prepared_request, redaction_summary = self._redact_request(request)
        else:
            prepared_request = request
            redaction_summary = RedactionSummary()

        self._check_pre_call_budget(prepared_request)

        response = self._invoke(prepared_request)

        pricing = self._get_pricing()
        call_cost = pricing.estimate_cost(
            response.usage.input_tokens,
            response.usage.output_tokens,
        )
        new_cumulative = self._cumulative_cost_usd + call_cost

        self._total_input_tokens += response.usage.input_tokens
        self._total_output_tokens += response.usage.output_tokens
        self._cumulative_cost_usd = new_cumulative

        if call_cost > 0.0 and new_cumulative > self.max_cost_per_run_usd:
            msg = (
                f"Cumulative run cost (${new_cumulative:.4f}) exceeded "
                f"max_cost_per_run_usd (${self.max_cost_per_run_usd:.4f})."
            )
            raise CostBudgetExceededError(msg)

        updated_usage = response.usage.model_copy(update={"estimated_cost_usd": call_cost})
        return response.model_copy(
            update={
                "usage": updated_usage,
                "redaction": redaction_summary,
                "cumulative_cost_usd": new_cumulative,
            }
        )

    @abstractmethod
    def _invoke(self, request: LLMRequest) -> LLMResponse:
        """Execute a single provider call using an already-sanitized request."""


class GeminiAdapter(LLMAdapter):
    """Gemini REST API adapter via `httpx` with Google Search Grounding support."""

    provider = LLMProvider.GEMINI
    is_external = True

    def __init__(
        self,
        *,
        api_key: str | SecretStr | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = True,
        redactor: Redactor | None = None,
        base_url: str = DEFAULT_GEMINI_BASE_URL,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            model=model,
            max_cost_per_run_usd=max_cost_per_run_usd,
            search_grounding=search_grounding,
            redactor=redactor,
        )
        env = os.environ if environ is None else environ
        resolved_key: SecretStr | None
        if isinstance(api_key, SecretStr):
            resolved_key = api_key if api_key.get_secret_value().strip() else None
        elif isinstance(api_key, str):
            resolved_key = SecretStr(api_key) if api_key.strip() else None
        else:
            raw_env = env.get("GEMINI_API_KEY") or env.get("GOOGLE_API_KEY") or ""
            resolved_key = SecretStr(raw_env) if raw_env.strip() else None

        if resolved_key is None:
            msg = "Gemini API key is required (set GEMINI_API_KEY or pass api_key)."
            raise LLMConfigurationError(msg)

        self._api_key = resolved_key
        self.base_url = base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_GEMINI_MODEL if resolved == "auto-latest" else resolved

    def _get_pricing(self) -> ModelPricing:
        return GEMINI_PRICING_TABLE.get(self.model, DEFAULT_PAID_PRICING)

    def _build_payload(self, request: LLMRequest) -> dict[str, object]:
        generation_config: dict[str, object] = {"temperature": request.temperature}
        if request.max_output_tokens is not None:
            generation_config["maxOutputTokens"] = request.max_output_tokens
        if request.json_mode:
            generation_config["responseMimeType"] = "application/json"

        payload: dict[str, object] = {
            "contents": [{"role": "user", "parts": [{"text": request.prompt}]}],
            "generationConfig": generation_config,
        }
        if request.system_prompt:
            payload["systemInstruction"] = {"parts": [{"text": request.system_prompt}]}

        use_grounding = (
            self.default_search_grounding
            if request.search_grounding is None
            else request.search_grounding
        )
        if use_grounding:
            payload["tools"] = [{"google_search": {}}]

        return payload

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        url = f"{self.base_url}/v1beta/models/{self.model}:generateContent"
        headers = {
            "x-goog-api-key": self._api_key.get_secret_value(),
            "Content-Type": "application/json",
        }
        payload = self._build_payload(request)

        try:
            if self._client is not None:
                http_response = self._client.post(url, headers=headers, json=payload)
            else:
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    http_response = client.post(url, headers=headers, json=payload)
            http_response.raise_for_status()
            data = http_response.json()
        except httpx.HTTPStatusError as exc:
            msg = f"Gemini API returned HTTP {exc.response.status_code}."
            raise LLMRequestError(msg) from None
        except (httpx.HTTPError, ValueError) as exc:
            msg = f"Gemini API request failed: {type(exc).__name__}"
            raise LLMRequestError(msg) from None

        if not isinstance(data, dict):
            msg = "Gemini API returned an unexpected non-object JSON payload."
            raise LLMRequestError(msg)

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            msg = "Gemini API response contained no candidates."
            raise LLMRequestError(msg)

        first_candidate = candidates[0]
        if not isinstance(first_candidate, dict):
            msg = "Gemini API candidate entry is malformed."
            raise LLMRequestError(msg)

        parts = first_candidate.get("content", {}).get("parts", [])
        text_chunks = [
            part["text"]
            for part in parts
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        ]
        if not text_chunks:
            msg = "Gemini API candidate contained no text parts."
            raise LLMRequestError(msg)

        citations: list[GroundingCitation] = []
        grounding_metadata = first_candidate.get("groundingMetadata")
        if isinstance(grounding_metadata, dict):
            chunks = grounding_metadata.get("groundingChunks", [])
            if isinstance(chunks, list):
                for chunk in chunks:
                    if not isinstance(chunk, dict):
                        continue
                    web = chunk.get("web")
                    if isinstance(web, dict) and isinstance(web.get("uri"), str) and web["uri"]:
                        title = web.get("title")
                        citations.append(
                            GroundingCitation(
                                title=title if isinstance(title, str) else None,
                                uri=web["uri"],
                            )
                        )

        usage_meta = data.get("usageMetadata", {})
        input_tokens = (
            int(usage_meta.get("promptTokenCount", 0)) if isinstance(usage_meta, dict) else 0
        )
        output_tokens = (
            int(usage_meta.get("candidatesTokenCount", 0)) if isinstance(usage_meta, dict) else 0
        )

        return LLMResponse(
            text="".join(text_chunks),
            provider=self.provider,
            model=self.model,
            usage=TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens),
            citations=citations,
        )


class OllamaAdapter(LLMAdapter):
    """Offline local Ollama adapter via `httpx` (`$0.00` inference cost)."""

    provider = LLMProvider.OLLAMA

    def __init__(
        self,
        *,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.0,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
        base_url: str | None = None,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        env = os.environ if environ is None else environ
        resolved_base = (
            base_url if base_url is not None else env.get("OLLAMA_HOST") or DEFAULT_OLLAMA_BASE_URL
        )
        self.base_url = resolved_base.rstrip("/")
        # Only skip external redaction when talking strictly to loopback localhost.
        self.is_external = not _is_local_url(self.base_url)
        super().__init__(
            model=model,
            max_cost_per_run_usd=max_cost_per_run_usd,
            search_grounding=search_grounding,
            redactor=redactor,
        )
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_OLLAMA_MODEL if resolved == "auto-latest" else resolved

    def _get_pricing(self) -> ModelPricing:
        return FREE_PRICING

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        url = f"{self.base_url}/api/chat"
        messages: list[dict[str, str]] = []
        if request.system_prompt:
            messages.append({"role": "system", "content": request.system_prompt})
        messages.append({"role": "user", "content": request.prompt})

        options: dict[str, object] = {"temperature": request.temperature}
        if request.max_output_tokens is not None:
            options["num_predict"] = request.max_output_tokens

        payload: dict[str, object] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": options,
        }
        if request.json_mode:
            payload["format"] = "json"

        try:
            if self._client is not None:
                http_response = self._client.post(url, json=payload)
            else:
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    http_response = client.post(url, json=payload)
            http_response.raise_for_status()
            data = http_response.json()
        except httpx.HTTPStatusError as exc:
            msg = f"Ollama API returned HTTP {exc.response.status_code}."
            raise LLMRequestError(msg) from None
        except (httpx.HTTPError, ValueError) as exc:
            msg = f"Ollama API request failed: {type(exc).__name__}"
            raise LLMRequestError(msg) from None

        if not isinstance(data, dict):
            msg = "Ollama API returned an unexpected non-object JSON payload."
            raise LLMRequestError(msg)

        message = data.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            msg = "Ollama API response did not contain a valid message.content string."
            raise LLMRequestError(msg)

        input_tokens = int(data.get("prompt_eval_count", 0))
        output_tokens = int(data.get("eval_count", 0))

        return LLMResponse(
            text=message["content"],
            provider=self.provider,
            model=str(data.get("model", self.model)),
            usage=TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens),
        )


class VertexAIAdapter(LLMAdapter):
    """Extensible stub hook for Google Cloud Vertex AI."""

    provider = LLMProvider.VERTEX_AI
    is_external = True

    def __init__(
        self,
        *,
        project_id: str | None = None,
        location: str = "us-central1",
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = True,
        redactor: Redactor | None = None,
    ) -> None:
        super().__init__(
            model=model,
            max_cost_per_run_usd=max_cost_per_run_usd,
            search_grounding=search_grounding,
            redactor=redactor,
        )
        self.project_id = project_id
        self.location = location

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        msg = (
            "VertexAIAdapter is an extensible stub hook not yet wired to a Vertex AI transport. "
            "Use 'gemini' or 'ollama', or subclass VertexAIAdapter._invoke."
        )
        raise NotImplementedError(msg)


class AzureOpenAIAdapter(LLMAdapter):
    """Extensible stub hook for Azure OpenAI Service."""

    provider = LLMProvider.AZURE_OPENAI
    is_external = True

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        deployment: str | None = None,
        api_version: str = "2024-10-21",
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
    ) -> None:
        super().__init__(
            model=model,
            max_cost_per_run_usd=max_cost_per_run_usd,
            search_grounding=search_grounding,
            redactor=redactor,
        )
        self.endpoint = endpoint
        self.deployment = deployment
        self.api_version = api_version

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        msg = (
            "AzureOpenAIAdapter is an extensible stub hook not yet wired to Azure OpenAI. "
            "Use 'gemini' or 'ollama', or subclass AzureOpenAIAdapter._invoke."
        )
        raise NotImplementedError(msg)


class BedrockAdapter(LLMAdapter):
    """Extensible stub hook for AWS Bedrock."""

    provider = LLMProvider.BEDROCK
    is_external = True

    def __init__(
        self,
        *,
        region: str = "us-east-1",
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
    ) -> None:
        super().__init__(
            model=model,
            max_cost_per_run_usd=max_cost_per_run_usd,
            search_grounding=search_grounding,
            redactor=redactor,
        )
        self.region = region

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        msg = (
            "BedrockAdapter is an extensible stub hook not yet wired to AWS Bedrock. "
            "Use 'gemini' or 'ollama', or subclass BedrockAdapter._invoke."
        )
        raise NotImplementedError(msg)


class OpenAIAdapter(LLMAdapter):
    """Extensible stub hook for OpenAI."""

    provider = LLMProvider.OPENAI
    is_external = True

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        msg = (
            "OpenAIAdapter is an extensible stub hook not yet wired to OpenAI. "
            "Use 'gemini' or 'ollama', or subclass OpenAIAdapter._invoke."
        )
        raise NotImplementedError(msg)


class AnthropicAdapter(LLMAdapter):
    """Extensible stub hook for Anthropic."""

    provider = LLMProvider.ANTHROPIC
    is_external = True

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        msg = (
            "AnthropicAdapter is an extensible stub hook not yet wired to Anthropic. "
            "Use 'gemini' or 'ollama', or subclass AnthropicAdapter._invoke."
        )
        raise NotImplementedError(msg)


def create_llm_adapter(
    config: VeriShiftConfig,
    *,
    redactor: Redactor | None = None,
    client: httpx.Client | None = None,
    environ: Mapping[str, str] | None = None,
) -> LLMAdapter:
    """Instantiate the configured `LLMAdapter` with `.verishift.yml` redaction & budget rules."""
    resolved_redactor = Redactor.from_config(config) if redactor is None else redactor
    provider = config.llm.provider
    model = config.llm.model
    max_cost = config.limits.max_cost_per_run_usd
    grounding = config.llm.search_grounding

    if provider is LLMProvider.GEMINI:
        return GeminiAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.OLLAMA:
        return OllamaAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.VERTEX_AI:
        return VertexAIAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
        )
    if provider is LLMProvider.AZURE_OPENAI:
        return AzureOpenAIAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
        )
    if provider is LLMProvider.BEDROCK:
        return BedrockAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
        )
    if provider is LLMProvider.OPENAI:
        return OpenAIAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
        )
    if provider is LLMProvider.ANTHROPIC:
        return AnthropicAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
        )

    msg = f"Unsupported LLM provider: {provider!r}"
    raise LLMConfigurationError(msg)


__all__ = [
    "AnthropicAdapter",
    "AzureOpenAIAdapter",
    "BedrockAdapter",
    "CostBudgetExceededError",
    "DEFAULT_GEMINI_BASE_URL",
    "DEFAULT_GEMINI_MODEL",
    "DEFAULT_OLLAMA_BASE_URL",
    "DEFAULT_OLLAMA_MODEL",
    "GEMINI_PRICING_TABLE",
    "GeminiAdapter",
    "GroundingCitation",
    "LLMAdapter",
    "LLMAdapterError",
    "LLMConfigurationError",
    "LLMRequest",
    "LLMRequestError",
    "LLMResponse",
    "ModelPricing",
    "OllamaAdapter",
    "OpenAIAdapter",
    "TokenUsage",
    "VertexAIAdapter",
    "create_llm_adapter",
]
