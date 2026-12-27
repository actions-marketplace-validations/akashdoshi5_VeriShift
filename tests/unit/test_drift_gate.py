"""Unit tests for `verishift.core.drift_gate` using mocked Git outputs."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from verishift.core.config import VeriShiftConfig, VeriShiftHistory
from verishift.core.drift_gate import (
    DriftStatus,
    GitCommandResult,
    check_drift,
    check_drift_from_config,
    is_high_signal_file,
)

BASE_SHA = "1111111111111111111111111111111111111111"
HEAD_SHA = "2222222222222222222222222222222222222222"
DEFAULT_DOCS = ["docs/DOMAIN.md", "docs/ARCHITECTURE_AND_DATA.md", "AGENTS.md"]


def _make_mock_git(
    *,
    is_git_repo: bool = True,
    head_sha: str | None = HEAD_SHA,
    detached_head: bool = False,
    diff_stdout: str = "",
    diff_returncode: int = 0,
    diff_stderr: str = "",
) -> tuple[list[list[str]], object]:
    """Create a deterministic mock GitRunner and record every invoked git command."""
    calls: list[list[str]] = []

    def runner(args: Sequence[str], cwd: Path) -> GitCommandResult:
        cmd = list(args)
        calls.append(cmd)

        if cmd == ["rev-parse", "--is-inside-work-tree"]:
            if is_git_repo:
                return GitCommandResult(returncode=0, stdout="true\n")
            return GitCommandResult(returncode=128, stderr="fatal: not a git repository")

        if cmd == ["rev-parse", "--verify", "HEAD"]:
            if head_sha is None:
                return GitCommandResult(returncode=128, stderr="fatal: Needed a single revision")
            return GitCommandResult(returncode=0, stdout=f"{head_sha}\n")

        if cmd == ["symbolic-ref", "-q", "HEAD"]:
            if detached_head:
                return GitCommandResult(returncode=1, stdout="")
            return GitCommandResult(returncode=0, stdout="refs/heads/main\n")

        if cmd[:2] == ["diff", "--name-only"]:
            return GitCommandResult(
                returncode=diff_returncode,
                stdout=diff_stdout,
                stderr=diff_stderr,
            )

        msg = f"Unexpected git command in test: {cmd}"
        raise AssertionError(msg)

    return calls, runner


class TestHighSignalDetection:
    """Tests for `is_high_signal_file` pattern matching."""

    @pytest.mark.parametrize(
        "path",
        [
            "pom.xml",
            "services/billing/pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "package.json",
            "frontend/package.json",
            "pyproject.toml",
            "schema.sql",
            "db/schema.sql",
            "db/002_add_users.sql",
            "migrations/2026_init.sql",
            "src/routes/auth.ts",
            "app/routers/billing.py",
            "app/urls.py",
            "src/main/java/com/acme/OrderController.java",
            "src/api/user_controller.py",
            "config/nightly-batch.xml",
            "batch/sync_jobs.yml",
            "openapi.yaml",
            "Dockerfile",
            "docker-compose.yml",
        ],
    )
    def test_high_signal_files_detected(self, path: str) -> None:
        assert is_high_signal_file(path) is True

    @pytest.mark.parametrize(
        "path",
        [
            "",
            ".",
            "README.md",
            "docs/DOMAIN.md",
            "AGENTS.md",
            "docs/batch-architecture.md",
            "src/utils/strings.py",
            "tests/unit/test_order_controller.py",
            "tests/test_routes.py",
            "src/api/user_controller_test.py",
            "src/routes/auth.spec.ts",
            "assets/logo.png",
        ],
    )
    def test_non_high_signal_files_ignored(self, path: str) -> None:
        assert is_high_signal_file(path) is False

    def test_extra_patterns_extend_detection(self) -> None:
        assert is_high_signal_file("helm/values.yaml") is False
        assert is_high_signal_file("helm/values.yaml", extra_patterns=["helm/*.yaml"]) is True


class TestDriftGateEvaluation:
    """Tests for `check_drift` and `check_drift_from_config`."""

    def test_drift_detected_when_high_signal_changes_without_doc_updates(
        self,
        tmp_path: Path,
    ) -> None:
        calls, runner = _make_mock_git(
            diff_stdout="pom.xml\ndb/schema.sql\nsrc/controllers/OrderController.java\nCHANGELOG.md\n"
        )

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.DRIFT_DETECTED
        assert report.is_stale is True
        assert report.head_commit == HEAD_SHA
        assert report.last_verified_commit == BASE_SHA
        assert report.is_detached_head is False
        assert report.changed_docs_files == []
        assert report.changed_high_signal_files == [
            "db/schema.sql",
            "pom.xml",
            "src/controllers/OrderController.java",
        ]
        assert ["diff", "--name-only", BASE_SHA, "HEAD"] in calls

    def test_clean_when_high_signal_and_configured_doc_both_change(self, tmp_path: Path) -> None:
        _, runner = _make_mock_git(diff_stdout="pyproject.toml\ndocs/ARCHITECTURE_AND_DATA.md\n")

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.CLEAN
        assert report.is_stale is False
        assert report.changed_high_signal_files == ["pyproject.toml"]
        assert report.changed_docs_files == ["docs/ARCHITECTURE_AND_DATA.md"]

    def test_clean_when_only_non_high_signal_files_change(self, tmp_path: Path) -> None:
        _, runner = _make_mock_git(diff_stdout="src/verishift/utils.py\ntests/unit/test_cli.py\n")

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.CLEAN
        assert report.is_stale is False
        assert report.changed_high_signal_files == []
        assert report.changed_docs_files == []

    def test_clean_when_head_matches_last_verified_commit(self, tmp_path: Path) -> None:
        calls, runner = _make_mock_git(head_sha=BASE_SHA)

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.CLEAN
        assert report.is_stale is False
        assert not any(cmd[:1] == ["diff"] for cmd in calls)

    def test_first_run_without_last_verified_commit(self, tmp_path: Path) -> None:
        calls, runner = _make_mock_git()

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=None,
            git_runner=runner,
        )

        assert report.status is DriftStatus.FIRST_RUN
        assert report.is_stale is False
        assert report.head_commit == HEAD_SHA
        assert report.last_verified_commit is None
        assert not any(cmd[:1] == ["diff"] for cmd in calls)

    def test_detached_head_still_detects_drift_cleanly(self, tmp_path: Path) -> None:
        _, runner = _make_mock_git(
            detached_head=True,
            diff_stdout="package.json\nconfig/batch-runner.yml\n",
        )

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.DRIFT_DETECTED
        assert report.is_stale is True
        assert report.is_detached_head is True
        assert report.changed_high_signal_files == [
            "config/batch-runner.yml",
            "package.json",
        ]

    def test_non_git_directory_handled_cleanly(self, tmp_path: Path) -> None:
        _, runner = _make_mock_git(is_git_repo=False)

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.NON_GIT_REPO
        assert report.is_stale is False
        assert report.head_commit is None

    def test_unborn_repo_without_head_commit(self, tmp_path: Path) -> None:
        _, runner = _make_mock_git(head_sha=None)

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=None,
            git_runner=runner,
        )

        assert report.status is DriftStatus.UNRESOLVABLE_COMMIT
        assert report.is_stale is False
        assert report.head_commit is None

    def test_missing_baseline_commit_in_shallow_clone(self, tmp_path: Path) -> None:
        _, runner = _make_mock_git(
            diff_returncode=128,
            diff_stderr=f"fatal: bad object {BASE_SHA}",
        )

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
            git_runner=runner,
        )

        assert report.status is DriftStatus.UNRESOLVABLE_COMMIT
        assert report.is_stale is False
        assert report.head_commit == HEAD_SHA
        assert "shallow clone" in report.reason

    def test_missing_git_executable_returns_non_git_repo(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def _raise_missing(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("git")

        monkeypatch.setattr(subprocess, "run", _raise_missing)

        report = check_drift(
            tmp_path,
            docs_paths=DEFAULT_DOCS,
            last_verified_commit=BASE_SHA,
        )

        assert report.status is DriftStatus.NON_GIT_REPO
        assert report.is_stale is False

    def test_check_drift_from_config_helper(self, tmp_path: Path) -> None:
        cfg = VeriShiftConfig(project_name="Demo", docs_paths=["docs/DOMAIN.md", "AGENTS.md"])
        history = VeriShiftHistory(last_verified_commit=BASE_SHA)
        _, runner = _make_mock_git(diff_stdout="build.gradle\n")

        report = check_drift_from_config(tmp_path, cfg, history, git_runner=runner)

        assert report.status is DriftStatus.DRIFT_DETECTED
        assert report.is_stale is True
        assert report.changed_high_signal_files == ["build.gradle"]

    def test_check_drift_from_config_skips_when_disabled_in_checks(self, tmp_path: Path) -> None:
        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Skip Drift",
                "checks": {"drift_gate": False},
            }
        )
        history = VeriShiftHistory(last_verified_commit=BASE_SHA)
        calls, runner = _make_mock_git(diff_stdout="pom.xml\n")

        report = check_drift_from_config(tmp_path, cfg, history, git_runner=runner)

        assert report.status is DriftStatus.SKIPPED
        assert report.is_stale is False
        assert calls == []
