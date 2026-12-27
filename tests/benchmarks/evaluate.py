"""Golden Benchmark evaluation script for VeriShift (Accuracy, Latency, Token Cost).

Usage:
    uv run python tests/benchmarks/evaluate.py --mode dry-run
    uv run python tests/benchmarks/evaluate.py --mode live --baseline baseline.json
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from verishift.core.config import LLMProvider
from verishift.core.llm_adapter import LLMAdapter
from verishift.plugins.trend_advisor import AuditReport, run_trend_audit

DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


class BenchmarkExpectation(BaseModel):
    """Golden expectations for a single anonymized benchmark fixture."""

    model_config = ConfigDict(extra="forbid")

    fixture_id: str = Field(min_length=1)
    expected_health_min: int = Field(ge=0, le=100)
    expected_health_max: int = Field(ge=0, le=100)
    min_expected_redactions: int = Field(default=0, ge=0)
    required_categories: list[str] = Field(default_factory=list)
    forbidden_phrases: list[str] = Field(default_factory=list)
    max_cost_usd: float = Field(default=0.25, ge=0.0)


class FixtureEvalResult(BaseModel):
    """Measured Accuracy, Latency, and Token Cost for a single fixture run."""

    model_config = ConfigDict(extra="forbid")

    fixture_id: str
    passed: bool
    accuracy_score: float = Field(ge=0.0, le=1.0)
    checks_passed: int = Field(ge=0)
    checks_total: int = Field(ge=1)
    latency_ms: float = Field(ge=0.0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    redactions_applied: int = Field(default=0, ge=0)
    baseline_health_score: int | None = None
    suggestions_count: int = Field(default=0, ge=0)
    failure_reasons: list[str] = Field(default_factory=list)


class BenchmarkSummary(BaseModel):
    """Aggregate benchmark report across all golden fixtures."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["dry-run", "live"]
    fixtures_evaluated: int = Field(ge=1)
    fixtures_passed: int = Field(ge=0)
    mean_accuracy: float = Field(ge=0.0, le=1.0)
    avg_latency_ms: float = Field(ge=0.0)
    total_tokens: int = Field(default=0, ge=0)
    total_cost_usd: float = Field(default=0.0, ge=0.0)
    results: list[FixtureEvalResult] = Field(default_factory=list)


class ABGateComparison(BaseModel):
    """Tier 2 A/B Eval gate result comparing candidate vs. baseline metrics."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    accuracy_delta: float
    cost_delta_usd: float
    latency_delta_ms: float
    reasons: list[str] = Field(default_factory=list)


def _score_fixture_report(
    report: AuditReport,
    expectation: BenchmarkExpectation,
    *,
    dry_run: bool,
) -> tuple[float, int, int, list[str]]:
    """Evaluate a fixture's `AuditReport` against its golden `BenchmarkExpectation`."""
    checks_passed = 0
    checks_total = 0
    failures: list[str] = []

    # Check 1: Baseline health score within expected range
    checks_total += 1
    score = report.baseline_health_score
    if (
        score is not None
        and expectation.expected_health_min <= score <= expectation.expected_health_max
    ):
        checks_passed += 1
    else:
        failures.append(
            f"Health score {score} outside [{expectation.expected_health_min}, "
            f"{expectation.expected_health_max}]."
        )

    # Check 2: Required redactions applied
    checks_total += 1
    if report.redaction.total_redactions >= expectation.min_expected_redactions:
        checks_passed += 1
    else:
        failures.append(
            f"Redactions {report.redaction.total_redactions} < "
            f"min_expected_redactions {expectation.min_expected_redactions}."
        )

    # Check 3: Cost stays within fixture ceiling
    checks_total += 1
    if report.usage.estimated_cost_usd <= expectation.max_cost_usd:
        checks_passed += 1
    else:
        failures.append(
            f"Cost ${report.usage.estimated_cost_usd:.4f} > max ${expectation.max_cost_usd:.4f}."
        )

    # Check 4: Zero forbidden constraint violations in suggestions
    checks_total += 1
    combined_suggestion_text = " ".join(
        f"{s.title} {s.summary} {s.technical_tradeoffs}" for s in report.suggestions
    ).lower()
    violated = [
        phrase
        for phrase in expectation.forbidden_phrases
        if phrase.lower() in combined_suggestion_text
    ]
    if not violated:
        checks_passed += 1
    else:
        failures.append(f"Constraint violation phrase(s) detected: {violated}.")

    # Check 5 (live mode): At least one suggestion hits expected high-value categories
    if not dry_run and expectation.required_categories:
        checks_total += 1
        actual_categories = {s.category.lower() for s in report.suggestions}
        expected_categories = {c.lower() for c in expectation.required_categories}
        if actual_categories & expected_categories:
            checks_passed += 1
        else:
            failures.append(
                f"Suggestion categories {sorted(actual_categories)} missed all expected "
                f"categories {sorted(expected_categories)}."
            )

    accuracy = checks_passed / checks_total if checks_total else 0.0
    return accuracy, checks_passed, checks_total, failures


def run_benchmark_suite(
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR,
    *,
    mode: Literal["dry-run", "live"] = "dry-run",
    llm_provider: LLMProvider | None = None,
    adapter_factory: Callable[[str], LLMAdapter] | None = None,
) -> BenchmarkSummary:
    """Evaluate all anonymized fixtures and aggregate Accuracy, Latency, and Token Cost."""
    fixture_dirs = sorted(p for p in fixtures_dir.iterdir() if p.is_dir())
    if not fixture_dirs:
        msg = f"No benchmark fixtures found under {fixtures_dir}"
        raise FileNotFoundError(msg)

    results: list[FixtureEvalResult] = []
    dry_run = mode == "dry-run"

    with tempfile.TemporaryDirectory(prefix="verishift-bench-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        for fixture_path in fixture_dirs:
            expected_path = fixture_path / "expected.json"
            expectation = BenchmarkExpectation.model_validate_json(
                expected_path.read_text(encoding="utf-8")
            )
            history_file = tmp_root / f"{expectation.fixture_id}-history.json"
            adapter = (
                adapter_factory(expectation.fixture_id)
                if adapter_factory is not None and not dry_run
                else None
            )

            t0 = time.perf_counter()
            report = run_trend_audit(
                fixture_path,
                history_path=history_file,
                dry_run=dry_run,
                ignore_drift=True,
                llm_provider=llm_provider,
                llm_adapter=adapter,
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0

            accuracy, passed_cnt, total_cnt, failures = _score_fixture_report(
                report,
                expectation,
                dry_run=dry_run,
            )
            results.append(
                FixtureEvalResult(
                    fixture_id=expectation.fixture_id,
                    passed=len(failures) == 0,
                    accuracy_score=accuracy,
                    checks_passed=passed_cnt,
                    checks_total=total_cnt,
                    latency_ms=round(latency_ms, 2),
                    input_tokens=report.usage.input_tokens,
                    output_tokens=report.usage.output_tokens,
                    total_tokens=report.usage.total_tokens,
                    estimated_cost_usd=report.usage.estimated_cost_usd,
                    redactions_applied=report.redaction.total_redactions,
                    baseline_health_score=report.baseline_health_score,
                    suggestions_count=len(report.suggestions),
                    failure_reasons=failures,
                )
            )

    count = len(results)
    return BenchmarkSummary(
        mode=mode,
        fixtures_evaluated=count,
        fixtures_passed=sum(1 for r in results if r.passed),
        mean_accuracy=round(sum(r.accuracy_score for r in results) / count, 4),
        avg_latency_ms=round(sum(r.latency_ms for r in results) / count, 2),
        total_tokens=sum(r.total_tokens for r in results),
        total_cost_usd=round(sum(r.estimated_cost_usd for r in results), 6),
        results=results,
    )


def compare_ab_gate(
    candidate: BenchmarkSummary,
    baseline: BenchmarkSummary,
    *,
    max_accuracy_drop: float = 0.05,
    max_cost_increase_usd: float = 0.15,
) -> ABGateComparison:
    """Compare candidate benchmark metrics against baseline for Tier 2 A/B Eval gating."""
    accuracy_delta = round(candidate.mean_accuracy - baseline.mean_accuracy, 4)
    cost_delta = round(candidate.total_cost_usd - baseline.total_cost_usd, 6)
    latency_delta = round(candidate.avg_latency_ms - baseline.avg_latency_ms, 2)
    reasons: list[str] = []

    if accuracy_delta < -max_accuracy_drop:
        reasons.append(
            f"Accuracy regressed by {accuracy_delta:.2%} (allowed drop <= {max_accuracy_drop:.2%})."
        )
    if cost_delta > max_cost_increase_usd:
        reasons.append(
            f"Total token cost increased by ${cost_delta:.4f} "
            f"(allowed increase <= ${max_cost_increase_usd:.4f})."
        )

    return ABGateComparison(
        passed=len(reasons) == 0,
        accuracy_delta=accuracy_delta,
        cost_delta_usd=cost_delta,
        latency_delta_ms=latency_delta,
        reasons=reasons,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running the Golden Benchmark Suite."""
    parser = argparse.ArgumentParser(description="Run VeriShift Golden Benchmark Suite.")
    parser.add_argument(
        "--mode",
        choices=("dry-run", "live"),
        default="dry-run",
        help="Run offline deterministic dry-run or live LLM evaluation.",
    )
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=DEFAULT_FIXTURES_DIR,
        help="Directory containing anonymized benchmark fixtures.",
    )
    parser.add_argument(
        "--llm-provider",
        type=str,
        default=None,
        help="Optional LLMProvider override for live mode.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional baseline BenchmarkSummary JSON file for Tier 2 A/B Eval gating.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional path to write BenchmarkSummary JSON.",
    )
    args = parser.parse_args(argv)

    provider = LLMProvider(args.llm_provider) if args.llm_provider else None
    summary = run_benchmark_suite(
        args.fixtures_dir,
        mode=args.mode,
        llm_provider=provider,
    )

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(summary.model_dump_json(indent=2) + "\n", encoding="utf-8")

    output_payload: dict[str, object] = {"summary": summary.model_dump(mode="json")}
    exit_code = 0 if summary.fixtures_passed == summary.fixtures_evaluated else 1

    if args.baseline is not None:
        baseline = BenchmarkSummary.model_validate_json(args.baseline.read_text(encoding="utf-8"))
        gate = compare_ab_gate(summary, baseline)
        output_payload["ab_gate"] = gate.model_dump(mode="json")
        if not gate.passed:
            exit_code = 1

    sys.stdout.write(json.dumps(output_payload, indent=2) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
