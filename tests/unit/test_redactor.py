"""Unit tests for `verishift.core.redactor` verifying zero secret leakage."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from verishift.core.config import VeriShiftConfig, load_config
from verishift.core.redactor import Redactor, redact_text

# Synthetic test fixtures constructed dynamically so scanners do not flag test code as real keys.
FAKE_GEMINI_KEY = "AIza" + "SyB7x9K2mN4pQ6rS8tU0vW2xY4zA6bC8dE0"
FAKE_OPENAI_KEY = "sk-" + "proj-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
FAKE_OPENAI_LEGACY_KEY = "sk-" + "9876543210abcdefghijKLMNOPQRST"
FAKE_ANTHROPIC_KEY = "sk-ant-" + "api03-" + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKkJjIi"
FAKE_AWS_ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_AWS_SESSION_KEY = "ASIA" + "IOSFODNN7EXAMPLE"
FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
FAKE_GH_CLASSIC = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
FAKE_GH_FINE_GRAINED = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop"
FAKE_JWT_BEARER = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
FAKE_PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA7fakeKeyMaterialLineOne1234567890\n"
    "MIIEowIBAAKCAQEA7fakeKeyMaterialLineTwo0987654321\n"
    "-----END RSA PRIVATE KEY-----"
)


class TestBuiltinRedaction:
    """Verify every built-in secret category is redacted without leakage."""

    @pytest.mark.parametrize(
        ("secret", "expected_category"),
        [
            (FAKE_GEMINI_KEY, "gemini_api_key"),
            (FAKE_OPENAI_KEY, "openai_api_key"),
            (FAKE_OPENAI_LEGACY_KEY, "openai_api_key"),
            (FAKE_ANTHROPIC_KEY, "anthropic_api_key"),
            (FAKE_AWS_ACCESS_KEY, "aws_access_key"),
            (FAKE_AWS_SESSION_KEY, "aws_access_key"),
            (FAKE_GH_CLASSIC, "github_token"),
            (FAKE_GH_FINE_GRAINED, "github_token"),
            (FAKE_PEM_KEY, "pem_private_key"),
        ],
    )
    def test_individual_api_keys_and_tokens_redacted(
        self,
        secret: str,
        expected_category: str,
    ) -> None:
        payload = f"Config snippet: {secret} (end)"
        result = Redactor().redact(payload)

        assert secret not in result.sanitized_text
        assert f"[REDACTED:{expected_category}]" in result.sanitized_text
        assert result.summary.total_redactions == 1
        assert result.summary.counts_by_category == {expected_category: 1}
        assert result.summary.has_redactions is True

    def test_aws_secret_access_key_redacted_preserving_assignment(self) -> None:
        payload = f'AWS_SECRET_ACCESS_KEY="{FAKE_AWS_SECRET}"'
        result = Redactor().redact(payload)

        assert FAKE_AWS_SECRET not in result.sanitized_text
        assert result.sanitized_text == 'AWS_SECRET_ACCESS_KEY="[REDACTED:aws_secret_access_key]"'
        assert result.summary.counts_by_category == {"aws_secret_access_key": 1}

    def test_bearer_tokens_redacted_without_false_positives_in_prose(self) -> None:
        payload = (
            f"Authorization: Bearer {FAKE_JWT_BEARER}\n"
            "Authorization: Bearer mysecrettokenvalue\n"
            f"Use header: Bearer {FAKE_JWT_BEARER}\n"
            f"Lowercase header: bearer {FAKE_JWT_BEARER}\n"
            "The service uses Bearer authentication for API calls.\n"
            "Lowercase prose uses bearer authentication too."
        )
        result = Redactor().redact(payload)

        assert FAKE_JWT_BEARER not in result.sanitized_text
        assert "mysecrettokenvalue" not in result.sanitized_text
        assert "The service uses Bearer authentication for API calls." in result.sanitized_text
        assert "Lowercase prose uses bearer authentication too." in result.sanitized_text
        assert result.summary.total_redactions == 4
        assert result.summary.counts_by_category == {"bearer_token": 4}

    def test_trailing_hyphen_api_keys_not_bypassed(self) -> None:
        gemini_hyphen = "AIza" + "SyB7x9K2mN4pQ6rS8tU0vW2xY4zA6bC8dE-"
        openai_hyphen = "sk-" + "proj-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ01234567-"
        payload = f'GEMINI="{gemini_hyphen}" OPENAI="{openai_hyphen}"'

        result = Redactor().redact(payload)

        assert gemini_hyphen not in result.sanitized_text
        assert openai_hyphen not in result.sanitized_text
        assert result.summary.total_redactions == 2
        assert result.summary.counts_by_category == {
            "gemini_api_key": 1,
            "openai_api_key": 1,
        }

    def test_url_and_database_embedded_credentials_redacted(self) -> None:
        payload = (
            "DB=postgres://admin:SuperSecretPass!@db.example.com:5432/prod\n"
            "Mirror=https://ci-user:my-token-99@registry.example.com/simple\n"
            "Safe=https://docs.example.com/guide"
        )

        result = Redactor().redact(payload)

        assert "SuperSecretPass!" not in result.sanitized_text
        assert "my-token-99" not in result.sanitized_text
        assert "postgres://[REDACTED:url_credentials]@db.example.com:5432/prod" in (
            result.sanitized_text
        )
        assert "https://[REDACTED:url_credentials]@registry.example.com/simple" in (
            result.sanitized_text
        )
        assert "https://docs.example.com/guide" in result.sanitized_text
        assert result.summary.counts_by_category == {"url_credentials": 2}

    def test_large_input_redacts_in_linear_time_without_redos(self) -> None:
        large_payload = "x" * 400_000
        result = Redactor().redact(large_payload)
        assert result.summary.total_redactions == 0
        assert len(result.sanitized_text) == 400_000

    def test_bearer_with_known_api_key_not_double_redacted(self) -> None:
        payload = f"Authorization: Bearer {FAKE_OPENAI_KEY}"
        result = Redactor().redact(payload)

        assert FAKE_OPENAI_KEY not in result.sanitized_text
        assert result.sanitized_text == "Authorization: Bearer [REDACTED:openai_api_key]"
        assert result.summary.total_redactions == 1
        assert result.summary.counts_by_category == {"openai_api_key": 1}

    @pytest.mark.parametrize(
        "private_ip",
        [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.24.10.5",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.100.42",
            "169.254.169.254",
        ],
    )
    def test_private_ipv4_addresses_redacted(self, private_ip: str) -> None:
        payload = f"Internal host is http://{private_ip}:8080/health"
        result = Redactor().redact(payload)

        assert private_ip not in result.sanitized_text
        assert "[REDACTED:private_ipv4]" in result.sanitized_text
        assert result.summary.counts_by_category == {"private_ipv4": 1}

    @pytest.mark.parametrize(
        "safe_text",
        [
            "Public DNS: 8.8.8.8 and 1.1.1.1",
            "Non-private boundary IPs: 172.15.0.1, 172.32.0.1, 192.169.1.1",
            "Out-of-range octets: 10.256.0.1 and 192.168.999.1",
            "Version string: 10.0.1.2.3",
            "Clean markdown documentation with zero secrets.",
        ],
    )
    def test_safe_text_and_public_ips_not_redacted(self, safe_text: str) -> None:
        result = Redactor().redact(safe_text)

        assert result.sanitized_text == safe_text
        assert result.summary.total_redactions == 0
        assert result.summary.counts_by_category == {}
        assert result.summary.has_redactions is False


class TestCustomPatternsAndConfigIntegration:
    """Verify custom regex patterns loaded from `.verishift.yml` and direct calls."""

    def test_custom_patterns_loaded_from_verishift_yml(self, tmp_path: Path) -> None:
        config_path = tmp_path / ".verishift.yml"
        config_path.write_text(
            'project_name: "Corp App"\n'
            "redaction:\n"
            "  custom_patterns:\n"
            '    - "CORP-[A-Z0-9]{10}"\n'
            '    - "internal\\\\.corp\\\\.local"\n',
            encoding="utf-8",
        )
        cfg = load_config(config_path)
        redactor = Redactor.from_config(cfg)

        payload = "Ticket CORP-AB12CD34EF deployed on host internal.corp.local"
        result = redactor.redact(payload)

        assert "CORP-AB12CD34EF" not in result.sanitized_text
        assert "internal.corp.local" not in result.sanitized_text
        assert result.sanitized_text == (
            "Ticket [REDACTED:custom] deployed on host [REDACTED:custom]"
        )
        assert result.summary.total_redactions == 2
        assert result.summary.counts_by_category == {"custom": 2}

    def test_redact_text_convenience_combines_config_and_extra_patterns(self) -> None:
        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Demo",
                "redaction": {"custom_patterns": [r"CUST-\d{6}"]},
            }
        )
        payload = f"Customer CUST-123456 with key {FAKE_GEMINI_KEY} and secret ACME_999"
        result = redact_text(payload, config=cfg, custom_patterns=[r"ACME_\d+"])

        assert "CUST-123456" not in result.sanitized_text
        assert FAKE_GEMINI_KEY not in result.sanitized_text
        assert "ACME_999" not in result.sanitized_text
        assert result.summary.total_redactions == 3
        assert result.summary.counts_by_category == {
            "gemini_api_key": 1,
            "custom": 2,
        }

    @pytest.mark.parametrize("bad_pattern", ["", "   ", "[unclosed", ".*"])
    def test_invalid_custom_patterns_rejected(self, bad_pattern: str) -> None:
        with pytest.raises(ValueError):
            Redactor(custom_patterns=[bad_pattern])

        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate(
                {
                    "project_name": "Demo",
                    "redaction": {"custom_patterns": [bad_pattern]},
                }
            )


class TestZeroLeakageGuarantee:
    """End-to-end guarantee that secrets never leak into output, summaries, or logs."""

    def test_combined_payload_zero_leakage_across_output_summary_and_logs(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        custom_secret = "INT-TOKEN-99887766"
        private_ip = "10.42.8.15"
        secrets = [
            FAKE_GEMINI_KEY,
            FAKE_OPENAI_KEY,
            FAKE_ANTHROPIC_KEY,
            FAKE_AWS_ACCESS_KEY,
            FAKE_AWS_SECRET,
            FAKE_GH_CLASSIC,
            FAKE_GH_FINE_GRAINED,
            FAKE_JWT_BEARER,
            "MIIEowIBAAKCAQEA7fakeKeyMaterialLineOne1234567890",
            private_ip,
            custom_secret,
        ]
        document = (
            "# Architecture Notes\n"
            f"- Gemini: {FAKE_GEMINI_KEY}\n"
            f"- OpenAI: {FAKE_OPENAI_KEY}\n"
            f"- Anthropic: {FAKE_ANTHROPIC_KEY}\n"
            f"- AWS ID: {FAKE_AWS_ACCESS_KEY}\n"
            f"- AWS_SECRET_ACCESS_KEY={FAKE_AWS_SECRET}\n"
            f"- GitHub Classic: {FAKE_GH_CLASSIC}\n"
            f"- GitHub Fine-Grained: {FAKE_GH_FINE_GRAINED}\n"
            f"- Header: Authorization: Bearer {FAKE_JWT_BEARER}\n"
            f"- DB Host: {private_ip}\n"
            f"- Internal Token: {custom_secret}\n"
            f"{FAKE_PEM_KEY}\n"
        )

        with caplog.at_level(logging.DEBUG, logger="verishift.core.redactor"):
            result = Redactor(custom_patterns=[r"INT-TOKEN-\d{8}"]).redact(document)

        summary_json = result.summary.model_dump_json()
        combined_logs = "\n".join(record.getMessage() for record in caplog.records)

        for secret in secrets:
            assert secret not in result.sanitized_text
            assert secret not in summary_json
            assert secret not in combined_logs

        assert result.summary.total_redactions == 11
        assert result.summary.counts_by_category == {
            "pem_private_key": 1,
            "gemini_api_key": 1,
            "anthropic_api_key": 1,
            "openai_api_key": 1,
            "github_token": 2,
            "aws_access_key": 1,
            "aws_secret_access_key": 1,
            "bearer_token": 1,
            "private_ipv4": 1,
            "custom": 1,
        }
