"""Unit tests for Step 13 Golden Benchmark Suite (`tests/benchmarks/`)."""

from __future__ import annotations

import json
from pathlib import Path

from tests.benchmarks.evaluate import (
    DEFAULT_FIXTURES_DIR,
    BenchmarkSummary,
    compare_ab_gate,
    main,
    run_benchmark_suite,
)

from verishift.core.config import LLMProvider, load_config
from verishift.core.llm_adapter import LLMAdapter, LLMRequest, LLMResponse, TokenUsage


class _DeterministicBenchAdapter(LLMAdapter):
    provider = LLMProvider.GEMINI
    is_external = True

    def __init__(self, payload: dict[str, object]) -> None:
        super().__init__(model="gemini-2.5-flash", max_cost_per_run_usd=0.25)
        self._payload = payload

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(
            text=json.dumps(self._payload),
            provider=self.provider,
            model=self.model,
            usage=TokenUsage(input_tokens=1200, output_tokens=300),
        )


def test_three_anonymized_golden_fixtures_are_valid() -> None:
    expected_ids = {"legacy_java_jsp", "react_spa", "python_automation"}
    actual_ids = {p.name for p in DEFAULT_FIXTURES_DIR.iterdir() if p.is_dir()}
    assert expected_ids == actual_ids

    for fixture_id in expected_ids:
        fixture_dir = DEFAULT_FIXTURES_DIR / fixture_id
        cfg = load_config(fixture_dir / ".verishift.yml")
        assert cfg.project_name
        assert (fixture_dir / "expected.json").is_file()
        for rel_doc in cfg.docs_paths:
            assert (fixture_dir / rel_doc).is_file()


def test_benchmark_suite_dry_run_measures_accuracy_latency_and_redaction() -> None:
    summary = run_benchmark_suite(mode="dry-run")

    assert summary.mode == "dry-run"
    assert summary.fixtures_evaluated == 3
    assert summary.fixtures_passed == 3
    assert summary.mean_accuracy == 1.0
    assert summary.avg_latency_ms >= 0.0
    assert summary.total_cost_usd == 0.0

    java_result = next(r for r in summary.results if r.fixture_id == "legacy_java_jsp")
    assert java_result.redactions_applied >= 1


def test_benchmark_suite_live_mode_with_mocked_adapter_and_ab_gate(tmp_path: Path) -> None:
    good_payload = {
        "baseline_health_score": 60,
        "executive_summary": "Actionable modernization without breaking constraints.",
        "suggestions": [
            {
                "id": "add-osv-ci",
                "title": "Add OSV CVE scanning in CI",
                "category": "security",
                "summary": "Drop-in CVE check for outdated dependencies.",
                "score": {"impact": 5, "drop_in_safety": 5, "effort": 4},
                "guided_steps": ["Add OSV step to CI."],
                "technical_tradeoffs": "Zero runtime change.",
            }
        ],
    }

    live_summary = run_benchmark_suite(
        mode="live",
        adapter_factory=lambda _fixture_id: _DeterministicBenchAdapter(good_payload),
    )
    assert live_summary.fixtures_passed == 3
    assert live_summary.mean_accuracy == 1.0
    assert live_summary.total_tokens == 4500
    assert live_summary.total_cost_usd > 0.0

    # Baseline comparison passes when metrics are equivalent
    ok_gate = compare_ab_gate(live_summary, live_summary)
    assert ok_gate.passed is True

    # Baseline comparison fails when accuracy regresses sharply
    regressed = BenchmarkSummary(
        mode="live",
        fixtures_evaluated=3,
        fixtures_passed=1,
        mean_accuracy=0.60,
        avg_latency_ms=100.0,
        total_tokens=4500,
        total_cost_usd=0.01,
    )
    failed_gate = compare_ab_gate(regressed, live_summary)
    assert failed_gate.passed is False
    assert any("Accuracy regressed" in r for r in failed_gate.reasons)

    # CLI entry point works end-to-end with --output-json and --baseline
    out_json = tmp_path / "bench.json"
    assert main(["--mode", "dry-run", "--output-json", str(out_json)]) == 0
    assert main(["--mode", "dry-run", "--baseline", str(out_json)]) == 0
