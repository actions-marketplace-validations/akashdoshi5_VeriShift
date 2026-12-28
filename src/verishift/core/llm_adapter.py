"""Model-agnostic LLM adapter layer with mandatory redaction, OIDC auth, and cost budgets."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from urllib.parse import quote, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from verishift.core.config import LLMProvider, VeriShiftConfig
from verishift.core.redactor import RedactionSummary, Redactor, merge_redaction_summaries

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OLLAMA_MODEL = "llama3.2"
DEFAULT_BEDROCK_MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"
DEFAULT_GATEWAY_MODEL = "gpt-4o-mini"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_ANTHROPIC_MODEL = "claude-3-5-haiku-latest"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com"
DEFAULT_AZURE_API_VERSION = "2024-10-21"
DEFAULT_ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_ANTHROPIC_MAX_TOKENS = 4096
DEFAULT_HTTP_TIMEOUT_SECONDS = 60.0

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_GCP_METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
)

TokenProvider = Callable[[], SecretStr]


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
OPENAI_PRICING_TABLE: dict[str, ModelPricing] = {
    "gpt-4o-mini": ModelPricing(input_per_million_usd=0.15, output_per_million_usd=0.60),
    "gpt-4o": ModelPricing(input_per_million_usd=2.50, output_per_million_usd=10.00),
    "gpt-4.1-mini": ModelPricing(input_per_million_usd=0.40, output_per_million_usd=1.60),
    "gpt-4.1": ModelPricing(input_per_million_usd=2.00, output_per_million_usd=8.00),
    "o3-mini": ModelPricing(input_per_million_usd=1.10, output_per_million_usd=4.40),
}
ANTHROPIC_PRICING_TABLE: dict[str, ModelPricing] = {
    "claude-3-5-haiku-latest": ModelPricing(
        input_per_million_usd=0.80, output_per_million_usd=4.00
    ),
    "claude-3-5-sonnet-latest": ModelPricing(
        input_per_million_usd=3.00, output_per_million_usd=15.00
    ),
    "claude-sonnet-4-0": ModelPricing(input_per_million_usd=3.00, output_per_million_usd=15.00),
    "claude-opus-4-0": ModelPricing(input_per_million_usd=15.00, output_per_million_usd=75.00),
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


def _validate_https_or_local_url(url: str, label: str) -> str:
    """Require HTTPS URLs (allowing HTTP only on loopback localhost)."""
    stripped = url.strip().rstrip("/")
    parsed = urlparse(stripped)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        msg = f"{label} must be a valid URL with a hostname."
        raise LLMConfigurationError(msg)
    if scheme == "https" or (scheme == "http" and hostname in _LOCAL_HOSTS):
        return stripped
    msg = f"{label} must use https:// (http:// is allowed only for localhost)."
    raise LLMConfigurationError(msg)


def _build_gemini_request_body(
    request: LLMRequest,
    *,
    default_search_grounding: bool,
) -> dict[str, object]:
    """Build a Gemini / Vertex AI `generateContent` JSON request payload."""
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
        default_search_grounding if request.search_grounding is None else request.search_grounding
    )
    if use_grounding:
        payload["tools"] = [{"google_search": {}}]

    return payload


def _parse_gemini_response_body(
    data: object,
    *,
    provider: LLMProvider,
    model: str,
    api_label: str,
) -> LLMResponse:
    """Parse a Gemini or Vertex AI `generateContent` JSON response into `LLMResponse`."""
    if not isinstance(data, dict):
        msg = f"{api_label} returned an unexpected non-object JSON payload."
        raise LLMRequestError(msg)

    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        msg = f"{api_label} response contained no candidates."
        raise LLMRequestError(msg)

    first_candidate = candidates[0]
    if not isinstance(first_candidate, dict):
        msg = f"{api_label} candidate entry is malformed."
        raise LLMRequestError(msg)

    parts = first_candidate.get("content", {}).get("parts", [])
    text_chunks = [
        part["text"]
        for part in parts
        if isinstance(part, dict) and isinstance(part.get("text"), str)
    ]
    if not text_chunks:
        msg = f"{api_label} candidate contained no text parts."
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
    input_tokens = int(usage_meta.get("promptTokenCount", 0)) if isinstance(usage_meta, dict) else 0
    output_tokens = (
        int(usage_meta.get("candidatesTokenCount", 0)) if isinstance(usage_meta, dict) else 0
    )

    return LLMResponse(
        text="".join(text_chunks),
        provider=provider,
        model=model,
        usage=TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens),
        citations=citations,
    )


def _build_openai_chat_body(request: LLMRequest, *, model: str | None = None) -> dict[str, object]:
    """Build an OpenAI-compatible Chat Completions request payload."""
    messages: list[dict[str, str]] = []
    if request.system_prompt:
        messages.append({"role": "system", "content": request.system_prompt})
    messages.append({"role": "user", "content": request.prompt})

    payload: dict[str, object] = {
        "messages": messages,
        "temperature": request.temperature,
    }
    if model is not None:
        payload["model"] = model
    if request.max_output_tokens is not None:
        payload["max_tokens"] = request.max_output_tokens
    if request.json_mode:
        payload["response_format"] = {"type": "json_object"}
    return payload


def _parse_openai_chat_response(
    data: object,
    *,
    provider: LLMProvider,
    model: str,
    api_label: str,
) -> LLMResponse:
    """Parse an OpenAI-compatible Chat Completions JSON response into `LLMResponse`."""
    if not isinstance(data, dict):
        msg = f"{api_label} returned an unexpected non-object JSON payload."
        raise LLMRequestError(msg)

    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        msg = f"{api_label} response contained no choices."
        raise LLMRequestError(msg)

    first_choice = choices[0]
    if not isinstance(first_choice, dict):
        msg = f"{api_label} choice entry is malformed."
        raise LLMRequestError(msg)

    message = first_choice.get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        msg = f"{api_label} response did not contain a valid message.content string."
        raise LLMRequestError(msg)

    usage = data.get("usage", {})
    input_tokens = int(usage.get("prompt_tokens", 0)) if isinstance(usage, dict) else 0
    output_tokens = int(usage.get("completion_tokens", 0)) if isinstance(usage, dict) else 0

    return LLMResponse(
        text=message["content"],
        provider=provider,
        model=str(data.get("model", model)),
        usage=TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens),
    )


def _sign_aws_sigv4(
    *,
    method: str,
    url: str,
    body_bytes: bytes,
    region: str,
    service: str,
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers using Python's standard library only."""
    timestamp = datetime.now(UTC) if now is None else now.astimezone(UTC)
    amz_date = timestamp.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = timestamp.strftime("%Y%m%d")

    parsed = urlparse(url)
    host = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")
    canonical_querystring = parsed.query
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    headers_to_sign: dict[str, str] = {
        "content-type": "application/json",
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token

    sorted_keys = sorted(headers_to_sign)
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def _hmac_sha256(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    out_headers = {
        "Content-Type": "application/json",
        "X-Amz-Date": amz_date,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": authorization,
    }
    if session_token:
        out_headers["X-Amz-Security-Token"] = session_token
    return out_headers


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


def _post_json(
    *,
    url: str,
    headers: dict[str, str],
    payload: dict[str, object] | None = None,
    content: bytes | None = None,
    client: httpx.Client | None,
    timeout_seconds: float,
    api_label: str,
) -> object:
    """Send an HTTP POST and return parsed JSON without chaining auth-bearing exceptions."""
    try:
        if client is not None:
            http_response = (
                client.post(url, headers=headers, content=content)
                if content is not None
                else client.post(url, headers=headers, json=payload)
            )
        else:
            with httpx.Client(timeout=timeout_seconds) as owned_client:
                http_response = (
                    owned_client.post(url, headers=headers, content=content)
                    if content is not None
                    else owned_client.post(url, headers=headers, json=payload)
                )
        http_response.raise_for_status()
        return http_response.json()
    except httpx.HTTPStatusError as exc:
        msg = f"{api_label} returned HTTP {exc.response.status_code}."
        raise LLMRequestError(msg) from None
    except (httpx.HTTPError, ValueError) as exc:
        msg = f"{api_label} request failed: {type(exc).__name__}"
        raise LLMRequestError(msg) from None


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
        self.base_url = _validate_https_or_local_url(base_url, "Gemini base_url")
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_GEMINI_MODEL if resolved == "auto-latest" else resolved

    def _get_pricing(self) -> ModelPricing:
        return GEMINI_PRICING_TABLE.get(self.model, DEFAULT_PAID_PRICING)

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        url = f"{self.base_url}/v1beta/models/{self.model}:generateContent"
        headers = {
            "x-goog-api-key": self._api_key.get_secret_value(),
            "Content-Type": "application/json",
        }
        payload = _build_gemini_request_body(
            request,
            default_search_grounding=self.default_search_grounding,
        )
        data = _post_json(
            url=url,
            headers=headers,
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="Gemini API",
        )
        return _parse_gemini_response_body(
            data,
            provider=self.provider,
            model=self.model,
            api_label="Gemini API",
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

        data = _post_json(
            url=url,
            headers={"Content-Type": "application/json"},
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="Ollama API",
        )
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
    """Keyless Google Cloud Vertex AI adapter using OIDC / Workload Identity Bearer tokens."""

    provider = LLMProvider.VERTEX_AI
    is_external = True

    def __init__(
        self,
        *,
        project_id: str | None = None,
        location: str | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = True,
        redactor: Redactor | None = None,
        token_provider: TokenProvider | None = None,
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
        resolved_project = (
            project_id
            or env.get("GOOGLE_CLOUD_PROJECT")
            or env.get("GCLOUD_PROJECT")
            or env.get("VERTEX_AI_PROJECT")
        )
        if not resolved_project or not resolved_project.strip():
            msg = (
                "Vertex AI project_id is required "
                "(configure llm.project_id or set GOOGLE_CLOUD_PROJECT)."
            )
            raise LLMConfigurationError(msg)

        self.project_id = resolved_project.strip()
        self.location = (location or env.get("GOOGLE_CLOUD_LOCATION") or "us-central1").strip()
        self._token_provider = token_provider
        self._env_access_token = (
            env.get("VERTEX_AI_ACCESS_TOKEN") or env.get("GOOGLE_OAUTH_ACCESS_TOKEN") or ""
        ).strip()
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_GEMINI_MODEL if resolved == "auto-latest" else resolved

    def _get_pricing(self) -> ModelPricing:
        return GEMINI_PRICING_TABLE.get(self.model, DEFAULT_PAID_PRICING)

    def _resolve_bearer_token(self) -> SecretStr:
        if self._token_provider is not None:
            token = self._token_provider()
            if token.get_secret_value().strip():
                return token
        if self._env_access_token:
            return SecretStr(self._env_access_token)

        # Fallback to GCP Compute/GKE Metadata Server (keyless workload identity)
        try:
            if self._client is not None:
                resp = self._client.get(
                    _GCP_METADATA_TOKEN_URL,
                    headers={"Metadata-Flavor": "Google"},
                )
            else:
                with httpx.Client(timeout=5.0) as client:
                    resp = client.get(
                        _GCP_METADATA_TOKEN_URL,
                        headers={"Metadata-Flavor": "Google"},
                    )
            resp.raise_for_status()
            payload = resp.json()
            access_token = payload.get("access_token") if isinstance(payload, dict) else None
            if isinstance(access_token, str) and access_token.strip():
                return SecretStr(access_token)
        except (httpx.HTTPError, ValueError):
            pass

        msg = (
            "Vertex AI OAuth2 access token unavailable. Authenticate via GCP Workload Identity "
            "(OIDC) setting VERTEX_AI_ACCESS_TOKEN / GOOGLE_OAUTH_ACCESS_TOKEN or pass "
            "token_provider."
        )
        raise LLMConfigurationError(msg)

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        token = self._resolve_bearer_token()
        url = (
            f"https://{self.location}-aiplatform.googleapis.com/v1/"
            f"projects/{self.project_id}/locations/{self.location}/"
            f"publishers/google/models/{self.model}:generateContent"
        )
        headers = {
            "Authorization": f"Bearer {token.get_secret_value()}",
            "Content-Type": "application/json",
        }
        payload = _build_gemini_request_body(
            request,
            default_search_grounding=self.default_search_grounding,
        )
        data = _post_json(
            url=url,
            headers=headers,
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="Vertex AI API",
        )
        return _parse_gemini_response_body(
            data,
            provider=self.provider,
            model=self.model,
            api_label="Vertex AI API",
        )


class AzureOpenAIAdapter(LLMAdapter):
    """Keyless Azure OpenAI adapter supporting Entra ID / Managed Identity Bearer or host_rules."""

    provider = LLMProvider.AZURE_OPENAI
    is_external = True

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        deployment: str | None = None,
        api_version: str | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
        token_provider: TokenProvider | None = None,
        api_key: SecretStr | None = None,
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
        raw_endpoint = endpoint or env.get("AZURE_OPENAI_ENDPOINT") or ""
        if not raw_endpoint.strip():
            msg = (
                "Azure OpenAI endpoint is required "
                "(configure llm.base_url or set AZURE_OPENAI_ENDPOINT)."
            )
            raise LLMConfigurationError(msg)

        self.endpoint = _validate_https_or_local_url(raw_endpoint, "Azure OpenAI endpoint")
        resolved_deployment = deployment or env.get("AZURE_OPENAI_DEPLOYMENT") or self.model
        if not resolved_deployment or resolved_deployment == "auto-latest":
            msg = (
                "Azure OpenAI deployment name is required "
                "(configure llm.deployment or set AZURE_OPENAI_DEPLOYMENT)."
            )
            raise LLMConfigurationError(msg)

        self.deployment = resolved_deployment.strip()
        self.api_version = (
            api_version or env.get("AZURE_OPENAI_API_VERSION") or DEFAULT_AZURE_API_VERSION
        ).strip()
        self._token_provider = token_provider
        self._bearer_env = (
            env.get("AZURE_OPENAI_BEARER_TOKEN") or env.get("AZURE_ACCESS_TOKEN") or ""
        ).strip()
        env_key = (env.get("AZURE_OPENAI_API_KEY") or "").strip()
        self._api_key = (
            api_key if api_key is not None else (SecretStr(env_key) if env_key else None)
        )
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _build_auth_headers(self) -> dict[str, str]:
        if self._token_provider is not None:
            token = self._token_provider()
            if token.get_secret_value().strip():
                return {"Authorization": f"Bearer {token.get_secret_value()}"}
        if self._bearer_env:
            return {"Authorization": f"Bearer {self._bearer_env}"}
        if self._api_key is not None and self._api_key.get_secret_value().strip():
            return {"api-key": self._api_key.get_secret_value()}

        msg = (
            "Azure OpenAI credentials unavailable. Authenticate via Entra ID OIDC "
            "(AZURE_OPENAI_BEARER_TOKEN / AZURE_ACCESS_TOKEN), host_rules, or AZURE_OPENAI_API_KEY."
        )
        raise LLMConfigurationError(msg)

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        url = (
            f"{self.endpoint}/openai/deployments/{self.deployment}"
            f"/chat/completions?api-version={self.api_version}"
        )
        headers = {"Content-Type": "application/json", **self._build_auth_headers()}
        payload = _build_openai_chat_body(request)
        data = _post_json(
            url=url,
            headers=headers,
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="Azure OpenAI API",
        )
        return _parse_openai_chat_response(
            data,
            provider=self.provider,
            model=self.deployment,
            api_label="Azure OpenAI API",
        )


class BedrockAdapter(LLMAdapter):
    """Keyless AWS Bedrock Converse API adapter signed via AWS SigV4 (IAM Role / OIDC STS)."""

    provider = LLMProvider.BEDROCK
    is_external = True

    def __init__(
        self,
        *,
        region: str | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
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
        self.region = (
            region or env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION") or "us-east-1"
        ).strip()
        access_key = (env.get("AWS_ACCESS_KEY_ID") or "").strip()
        secret_key = (env.get("AWS_SECRET_ACCESS_KEY") or "").strip()
        session_token = (env.get("AWS_SESSION_TOKEN") or "").strip()

        if not access_key or not secret_key:
            msg = (
                "AWS Bedrock credentials unavailable. Authenticate via GitHub Actions OIDC "
                "(aws-actions/configure-aws-credentials) or IAM role providing "
                "AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and AWS_SESSION_TOKEN."
            )
            raise LLMConfigurationError(msg)

        self._access_key = SecretStr(access_key)
        self._secret_key = SecretStr(secret_key)
        self._session_token = SecretStr(session_token) if session_token else None
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_BEDROCK_MODEL if resolved == "auto-latest" else resolved

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        encoded_model = quote(self.model, safe="-._~")
        url = f"https://bedrock-runtime.{self.region}.amazonaws.com/model/{encoded_model}/converse"
        inference_config: dict[str, object] = {"temperature": request.temperature}
        if request.max_output_tokens is not None:
            inference_config["maxTokens"] = request.max_output_tokens

        payload: dict[str, object] = {
            "messages": [{"role": "user", "content": [{"text": request.prompt}]}],
            "inferenceConfig": inference_config,
        }
        if request.system_prompt:
            payload["system"] = [{"text": request.system_prompt}]

        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = _sign_aws_sigv4(
            method="POST",
            url=url,
            body_bytes=body_bytes,
            region=self.region,
            service="bedrock",
            access_key_id=self._access_key.get_secret_value(),
            secret_access_key=self._secret_key.get_secret_value(),
            session_token=(
                self._session_token.get_secret_value() if self._session_token is not None else None
            ),
        )
        data = _post_json(
            url=url,
            headers=headers,
            content=body_bytes,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="AWS Bedrock API",
        )
        if not isinstance(data, dict):
            msg = "AWS Bedrock API returned an unexpected non-object JSON payload."
            raise LLMRequestError(msg)

        output = data.get("output", {})
        message = output.get("message", {}) if isinstance(output, dict) else {}
        content_blocks = message.get("content", []) if isinstance(message, dict) else []
        text_chunks = [
            block["text"]
            for block in content_blocks
            if isinstance(block, dict) and isinstance(block.get("text"), str)
        ]
        if not text_chunks:
            msg = "AWS Bedrock API response contained no text content blocks."
            raise LLMRequestError(msg)

        usage = data.get("usage", {})
        input_tokens = int(usage.get("inputTokens", 0)) if isinstance(usage, dict) else 0
        output_tokens = int(usage.get("outputTokens", 0)) if isinstance(usage, dict) else 0

        return LLMResponse(
            text="".join(text_chunks),
            provider=self.provider,
            model=self.model,
            usage=TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens),
        )


class OpenAICompatibleGatewayAdapter(LLMAdapter):
    """Corporate OpenAI-compatible LLM gateway adapter (LiteLLM, Apigee, Kong AI, vLLM)."""

    provider = LLMProvider.OPENAI_COMPATIBLE

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: SecretStr | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        env = os.environ if environ is None else environ
        raw_base = base_url or env.get("VERISHIFT_LLM_GATEWAY_URL") or ""
        if not raw_base.strip():
            msg = (
                "Corporate gateway base_url is required "
                "(configure llm.base_url or set VERISHIFT_LLM_GATEWAY_URL)."
            )
            raise LLMConfigurationError(msg)

        self.base_url = _validate_https_or_local_url(raw_base, "Corporate gateway base_url")
        self.is_external = not _is_local_url(self.base_url)
        super().__init__(
            model=model,
            max_cost_per_run_usd=max_cost_per_run_usd,
            search_grounding=search_grounding,
            redactor=redactor,
        )
        env_tok = (env.get("VERISHIFT_LLM_GATEWAY_TOKEN") or "").strip()
        self._api_key = (
            api_key if api_key is not None else (SecretStr(env_tok) if env_tok else None)
        )
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_GATEWAY_MODEL if resolved == "auto-latest" else resolved

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        if self.base_url.endswith("/chat/completions"):
            url = self.base_url
        else:
            url = f"{self.base_url}/chat/completions"

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key is not None and self._api_key.get_secret_value().strip():
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"

        payload = _build_openai_chat_body(request, model=self.model)
        data = _post_json(
            url=url,
            headers=headers,
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="OpenAI-compatible Gateway API",
        )
        return _parse_openai_chat_response(
            data,
            provider=self.provider,
            model=self.model,
            api_label="OpenAI-compatible Gateway API",
        )


class OpenAIAdapter(LLMAdapter):
    """First-class direct OpenAI Chat Completions adapter using httpx (no vendor SDK)."""

    provider = LLMProvider.OPENAI
    is_external = True

    def __init__(
        self,
        *,
        api_key: SecretStr | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
        base_url: str = DEFAULT_OPENAI_BASE_URL,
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
        raw_key = api_key.get_secret_value() if api_key is not None else env.get("OPENAI_API_KEY")
        if not raw_key or not raw_key.strip():
            msg = (
                "OpenAI API key is required. Set OPENAI_API_KEY or configure a matching "
                "host_rules entry for api.openai.com."
            )
            raise LLMConfigurationError(msg)

        self._api_key = SecretStr(raw_key.strip())
        self.base_url = _validate_https_or_local_url(base_url, "OpenAI base_url")
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_OPENAI_MODEL if resolved == "auto-latest" else resolved

    def _get_pricing(self) -> ModelPricing:
        return OPENAI_PRICING_TABLE.get(self.model, DEFAULT_PAID_PRICING)

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        if self.base_url.endswith("/chat/completions"):
            url = self.base_url
        else:
            url = f"{self.base_url}/chat/completions"

        headers = {
            "Authorization": f"Bearer {self._api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }
        payload = _build_openai_chat_body(request, model=self.model)
        data = _post_json(
            url=url,
            headers=headers,
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="OpenAI API",
        )
        return _parse_openai_chat_response(
            data,
            provider=self.provider,
            model=self.model,
            api_label="OpenAI API",
        )


class AnthropicAdapter(LLMAdapter):
    """First-class direct Anthropic Messages API adapter using httpx (no vendor SDK)."""

    provider = LLMProvider.ANTHROPIC
    is_external = True

    def __init__(
        self,
        *,
        api_key: SecretStr | None = None,
        model: str = "auto-latest",
        max_cost_per_run_usd: float = 0.50,
        search_grounding: bool = False,
        redactor: Redactor | None = None,
        base_url: str = DEFAULT_ANTHROPIC_BASE_URL,
        anthropic_version: str = DEFAULT_ANTHROPIC_VERSION,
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
        raw_key = (
            api_key.get_secret_value() if api_key is not None else env.get("ANTHROPIC_API_KEY")
        )
        if not raw_key or not raw_key.strip():
            msg = (
                "Anthropic API key is required. Set ANTHROPIC_API_KEY or configure a matching "
                "host_rules entry for api.anthropic.com."
            )
            raise LLMConfigurationError(msg)

        self._api_key = SecretStr(raw_key.strip())
        self.base_url = _validate_https_or_local_url(base_url, "Anthropic base_url")
        self.anthropic_version = anthropic_version.strip() or DEFAULT_ANTHROPIC_VERSION
        self._timeout_seconds = timeout_seconds
        self._client = client

    def _resolve_model_name(self, model: str) -> str:
        resolved = super()._resolve_model_name(model)
        return DEFAULT_ANTHROPIC_MODEL if resolved == "auto-latest" else resolved

    def _get_pricing(self) -> ModelPricing:
        return ANTHROPIC_PRICING_TABLE.get(self.model, DEFAULT_PAID_PRICING)

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        if self.base_url.endswith("/v1/messages"):
            url = self.base_url
        else:
            url = f"{self.base_url}/v1/messages"

        headers = {
            "x-api-key": self._api_key.get_secret_value(),
            "anthropic-version": self.anthropic_version,
            "Content-Type": "application/json",
        }
        payload: dict[str, object] = {
            "model": self.model,
            "max_tokens": request.max_output_tokens or DEFAULT_ANTHROPIC_MAX_TOKENS,
            "temperature": request.temperature,
            "messages": [{"role": "user", "content": request.prompt}],
        }
        if request.system_prompt:
            payload["system"] = request.system_prompt

        data = _post_json(
            url=url,
            headers=headers,
            payload=payload,
            client=self._client,
            timeout_seconds=self._timeout_seconds,
            api_label="Anthropic API",
        )
        if not isinstance(data, dict):
            msg = "Anthropic API returned an unexpected non-object JSON payload."
            raise LLMRequestError(msg)

        content_blocks = data.get("content")
        if not isinstance(content_blocks, list):
            msg = "Anthropic API response contained no content blocks."
            raise LLMRequestError(msg)

        text_chunks = [
            block["text"]
            for block in content_blocks
            if isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        ]
        if not text_chunks:
            msg = "Anthropic API response contained no text content blocks."
            raise LLMRequestError(msg)

        usage = data.get("usage", {})
        input_tokens = int(usage.get("input_tokens", 0)) if isinstance(usage, dict) else 0
        output_tokens = int(usage.get("output_tokens", 0)) if isinstance(usage, dict) else 0

        return LLMResponse(
            text="".join(text_chunks),
            provider=self.provider,
            model=self.model,
            usage=TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens),
        )


def create_llm_adapter(
    config: VeriShiftConfig,
    *,
    redactor: Redactor | None = None,
    client: httpx.Client | None = None,
    environ: Mapping[str, str] | None = None,
) -> LLMAdapter:
    """Instantiate the configured `LLMAdapter` with `.verishift.yml` redaction, budget & auth."""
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
            base_url=config.llm.base_url or DEFAULT_GEMINI_BASE_URL,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.OLLAMA:
        return OllamaAdapter(
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            base_url=config.llm.base_url,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.VERTEX_AI:
        return VertexAIAdapter(
            project_id=config.llm.project_id,
            location=config.llm.location,
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.AZURE_OPENAI:
        endpoint = config.llm.base_url or (
            (os.environ if environ is None else environ).get("AZURE_OPENAI_ENDPOINT")
        )
        scoped_key = config.resolve_token_for_url(endpoint, environ=environ) if endpoint else None
        return AzureOpenAIAdapter(
            endpoint=endpoint,
            deployment=config.llm.deployment,
            api_version=config.llm.api_version,
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            api_key=scoped_key,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.BEDROCK:
        return BedrockAdapter(
            region=config.llm.location,
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.OPENAI_COMPATIBLE:
        gateway_url = config.llm.base_url or (
            (os.environ if environ is None else environ).get("VERISHIFT_LLM_GATEWAY_URL")
        )
        scoped_token = (
            config.resolve_token_for_url(gateway_url, environ=environ) if gateway_url else None
        )
        return OpenAICompatibleGatewayAdapter(
            base_url=gateway_url,
            api_key=scoped_token,
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.OPENAI:
        openai_url = config.llm.base_url or DEFAULT_OPENAI_BASE_URL
        scoped_openai_key = config.resolve_token_for_url(openai_url, environ=environ)
        return OpenAIAdapter(
            api_key=scoped_openai_key,
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            base_url=openai_url,
            client=client,
            environ=environ,
        )
    if provider is LLMProvider.ANTHROPIC:
        anthropic_url = config.llm.base_url or DEFAULT_ANTHROPIC_BASE_URL
        scoped_anthropic_key = config.resolve_token_for_url(anthropic_url, environ=environ)
        return AnthropicAdapter(
            api_key=scoped_anthropic_key,
            model=model,
            max_cost_per_run_usd=max_cost,
            search_grounding=grounding,
            redactor=resolved_redactor,
            base_url=anthropic_url,
            client=client,
            environ=environ,
        )

    msg = f"Unsupported LLM provider: {provider!r}"
    raise LLMConfigurationError(msg)


__all__ = [
    "ANTHROPIC_PRICING_TABLE",
    "AnthropicAdapter",
    "AzureOpenAIAdapter",
    "BedrockAdapter",
    "CostBudgetExceededError",
    "DEFAULT_ANTHROPIC_BASE_URL",
    "DEFAULT_ANTHROPIC_MAX_TOKENS",
    "DEFAULT_ANTHROPIC_MODEL",
    "DEFAULT_ANTHROPIC_VERSION",
    "DEFAULT_AZURE_API_VERSION",
    "DEFAULT_BEDROCK_MODEL",
    "DEFAULT_GATEWAY_MODEL",
    "DEFAULT_GEMINI_BASE_URL",
    "DEFAULT_GEMINI_MODEL",
    "DEFAULT_OLLAMA_BASE_URL",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OPENAI_BASE_URL",
    "DEFAULT_OPENAI_MODEL",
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
    "OPENAI_PRICING_TABLE",
    "OllamaAdapter",
    "OpenAIAdapter",
    "OpenAICompatibleGatewayAdapter",
    "TokenProvider",
    "TokenUsage",
    "VertexAIAdapter",
    "create_llm_adapter",
]
