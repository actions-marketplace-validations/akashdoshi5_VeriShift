"""Unit tests for Step 16 (code usage mapping, confidence score, CLI & MCP security_scan)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from verishift.cli import app
from verishift.core.config import DEFAULT_CONFIG_FILENAME
from verishift.plugins.security_guard import (
    CodeUsageMatch,
    Dependency,
    Ecosystem,
    ExploitPriority,
    SecurityScanReport,
    SecurityScanStatus,
    SignatureDiffFinding,
    VulnerabilityFinding,
    classify_semver_jump,
    compute_upgrade_confidence,
    format_security_report,
    parse_japicmp_output,
    run_security_scan,
    scan_code_usage,
)

runner = CliRunner()


def _mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestCodeUsageAndSignatureMapping:
    """Tests for Python AST, JS/TS, Java/jdeps usage mapping and japicmp diff parsing."""

    def test_scan_code_usage_maps_python_js_and_java_while_ignoring_caches(
        self,
        tmp_path: Path,
    ) -> None:
        # Python source using aliased PyPI packages
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "app.py").write_text(
            "import yaml\nfrom upstox_client.api import OrderApi\n",
            encoding="utf-8",
        )
        # JS/TS source using npm packages
        (tmp_path / "web").mkdir()
        (tmp_path / "web" / "client.ts").write_text(
            "import axios from 'axios';\nconst util = require('@acme/core/helpers');\n",
            encoding="utf-8",
        )
        # Java source importing Log4j2
        (tmp_path / "java").mkdir()
        (tmp_path / "java" / "App.java").write_text(
            "import org.apache.logging.log4j.LogManager;\npublic class App {}\n",
            encoding="utf-8",
        )
        # Ignored cache dir should NOT produce usage matches
        (tmp_path / "cache_alpha").mkdir()
        (tmp_path / "cache_alpha" / "ignored.py").write_text("import requests\n", encoding="utf-8")

        deps = [
            Dependency(
                name="pyyaml", version="5.3.1", ecosystem=Ecosystem.PYPI, source_file="r.txt"
            ),
            Dependency(
                name="upstox-python-sdk",
                version="2.10.0",
                ecosystem=Ecosystem.PYPI,
                source_file="r.txt",
            ),
            Dependency(
                name="requests",
                version="2.31.0",
                ecosystem=Ecosystem.PYPI,
                source_file="r.txt",
            ),
            Dependency(
                name="axios",
                version="0.21.4",
                ecosystem=Ecosystem.NPM,
                source_file="package-lock.json",
            ),
            Dependency(
                name="@acme/core",
                version="1.0.0",
                ecosystem=Ecosystem.NPM,
                source_file="package-lock.json",
            ),
            Dependency(
                name="org.apache.logging.log4j:log4j-core",
                version="2.14.1",
                ecosystem=Ecosystem.MAVEN,
                source_file="pom.xml",
            ),
        ]

        usage = scan_code_usage(
            tmp_path,
            deps,
            jdeps_runner=lambda cmd, cwd: (
                0,
                "classes -> org.apache.logging.log4j.core log4j-core.jar\n",
                "",
            ),
        )

        assert len(usage["pyyaml"]) == 1
        assert usage["pyyaml"][0].file_path == "src/app.py"
        assert usage["pyyaml"][0].line_number == 1
        assert len(usage["upstox-python-sdk"]) == 1
        assert usage["requests"] == []  # cache_alpha ignored!
        assert len(usage["axios"]) == 1
        assert len(usage["@acme/core"]) == 1
        assert len(usage["org.apache.logging.log4j:log4j-core"]) == 2  # source + jdeps

    def test_parse_japicmp_and_upgrade_confidence_scoring(self) -> None:
        diffs = parse_japicmp_output(
            "REMOVED: org.apache.logging.log4j.LogManager.oldMethod() removed in 3.0\n"
            "DEPRECATED: org.apache.logging.log4j.Logger.legacy() deprecated\n"
        )
        assert len(diffs) == 2
        assert diffs[0].change_type == "removed"
        assert diffs[1].change_type == "deprecated"

        assert classify_semver_jump("2.14.1", "2.14.2") == "patch"
        assert classify_semver_jump("2.14.1", "2.17.1") == "minor"
        assert classify_semver_jump("2.14.1", "3.0.0") == "major"
        assert classify_semver_jump("2.14.1", None) == "no_fix"

        # Case 1: Patch fix, unused transitive dep -> 100% confidence
        patch_finding = VulnerabilityFinding(
            vuln_id="GHSA-1",
            package_name="urllib3",
            ecosystem=Ecosystem.PYPI,
            installed_version="2.2.1",
            min_fixed_version="2.2.2",
            source_file="uv.lock",
        )
        pct, _, _ = compute_upgrade_confidence(patch_finding, usage_matches=[])
        assert pct == 100

        # Case 2: Major bump + widely used + breaking removed used symbol -> low confidence
        major_finding = VulnerabilityFinding(
            vuln_id="GHSA-2",
            cve_ids=["CVE-2026-99999"],
            package_name="org.apache.logging.log4j:log4j-core",
            ecosystem=Ecosystem.MAVEN,
            installed_version="2.14.1",
            min_fixed_version="3.0.0",
            source_file="pom.xml",
            in_cisa_kev=True,
            is_actively_exploited=True,
        )
        many_matches = [
            CodeUsageMatch(
                file_path=f"src/F{i}.java",
                line_number=1,
                symbol="org.apache.logging.log4j.LogManager",
            )
            for i in range(4)
        ]
        low_pct, factors, action = compute_upgrade_confidence(
            major_finding,
            usage_matches=many_matches,
            breaking_changes=[
                SignatureDiffFinding(
                    symbol="org.apache.logging.log4j.LogManager",
                    change_type="removed",
                )
            ],
        )
        # 100 - 35 (major) - 15 (4+ files) - 25 (removed used symbol) = 25%
        assert low_pct == 25
        assert "URGENT [CISA KEV" in action
        assert any("Major version bump" in f for f in factors)

        # Case 3: No fix published yet -> 15% confidence
        no_fix = patch_finding.model_copy(update={"min_fixed_version": None})
        no_fix_pct, _, no_fix_action = compute_upgrade_confidence(no_fix, usage_matches=[])
        assert no_fix_pct == 15
        assert "no fixed version" in no_fix_action


class TestEndToEndSecurityScanAndCLI:
    """Tests for `run_security_scan`, formatting, team skip toggle, and CLI command."""

    def test_security_scan_skipped_when_disabled_in_verishift_yml(self, tmp_path: Path) -> None:
        (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
            'project_name: "Snyk Managed"\n'
            "docs_paths:\n"
            '  - "README.md"\n'
            "checks:\n"
            "  security_scan: false\n",
            encoding="utf-8",
        )
        (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

        network_calls = 0

        def fail_if_called(request: httpx.Request) -> httpx.Response:
            nonlocal network_calls
            network_calls += 1
            raise AssertionError("Network must not be called when checks.security_scan is false")

        report = run_security_scan(tmp_path, client=_mock_client(fail_if_called))
        assert report.status is SecurityScanStatus.SKIPPED
        assert network_calls == 0

        cli_res = runner.invoke(app, ["security-scan", str(tmp_path), "--output", "json"])
        assert cli_res.exit_code == 0
        parsed = SecurityScanReport.model_validate_json(cli_res.stdout)
        assert parsed.status is SecurityScanStatus.SKIPPED

    def test_full_security_scan_sorts_active_exploits_first_and_renders_reports(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (tmp_path / "requirements.txt").write_text(
            "requests==2.31.0\npyyaml==5.3.1\n",
            encoding="utf-8",
        )
        (tmp_path / "app.py").write_text("import yaml\n", encoding="utf-8")

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/v1/querybatch"):
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "vulns": [
                                    {
                                        "id": "GHSA-low-req",
                                        "aliases": ["CVE-2024-0001"],
                                        "summary": "Minor requests issue",
                                        "database_specific": {"severity": "LOW"},
                                        "affected": [
                                            {
                                                "package": {"name": "requests"},
                                                "ranges": [{"events": [{"fixed": "2.31.1"}]}],
                                            }
                                        ],
                                    }
                                ]
                            },
                            {
                                "vulns": [
                                    {
                                        "id": "GHSA-kev-yaml",
                                        "aliases": ["CVE-2020-14343"],
                                        "summary": "Arbitrary code execution in PyYAML",
                                        "database_specific": {"severity": "CRITICAL"},
                                        "affected": [
                                            {
                                                "package": {"name": "pyyaml"},
                                                "ranges": [{"events": [{"fixed": "5.4"}]}],
                                            }
                                        ],
                                    }
                                ]
                            },
                        ]
                    },
                )
            if "known_exploited_vulnerabilities.json" in url:
                return httpx.Response(
                    200,
                    json={
                        "vulnerabilities": [{"cveID": "CVE-2020-14343", "dateAdded": "2024-01-15"}]
                    },
                )
            if "api.first.org/data/v1/epss" in url:
                return httpx.Response(
                    200,
                    json={
                        "data": [
                            {"cve": "CVE-2020-14343", "epss": "0.95", "percentile": "0.99"},
                            {"cve": "CVE-2024-0001", "epss": "0.02", "percentile": "0.10"},
                        ]
                    },
                )
            return httpx.Response(404)

        client = _mock_client(handler)
        report = run_security_scan(tmp_path, client=client)

        assert report.status is SecurityScanStatus.COMPLETED
        assert report.total_dependencies == 2
        assert report.actively_exploited_count == 1
        assert report.kev_checked is True
        assert report.epss_checked is True
        # KEV / actively exploited PyYAML MUST be sorted first
        assert [f.vuln_id for f in report.findings] == ["GHSA-kev-yaml", "GHSA-low-req"]
        assert report.findings[0].priority is ExploitPriority.CRITICAL_EXPLOITED
        assert report.findings[0].is_used_in_code is True
        assert report.findings[0].upgrade_confidence_pct == 85  # minor (-10) + 1 file (-5)
        assert report.findings[1].is_used_in_code is False
        assert report.findings[1].upgrade_confidence_pct == 100  # patch + unused

        md = format_security_report(report, output_format="markdown")
        assert "ACTIVE EXPLOIT ALERT" in md
        assert "CISA KEV" in md
        assert "app.py:1" in md
        assert "**85%**" in md

        round_trip = SecurityScanReport.model_validate_json(
            format_security_report(report, output_format="json")
        )
        assert round_trip.actively_exploited_count == 1

        # Verify CLI --fail-on-exploited exits code 3 when active exploit is detected
        monkeypatch.setattr(
            "verishift.cli.run_security_scan",
            lambda *args, **kwargs: report,
        )
        out_file = tmp_path / "sec.json"
        cli_fail = runner.invoke(
            app,
            [
                "security-scan",
                str(tmp_path),
                "--output",
                "json",
                "--out-file",
                str(out_file),
                "--fail-on-exploited",
            ],
        )
        assert cli_fail.exit_code == 3
        assert json.loads(out_file.read_text(encoding="utf-8"))["actively_exploited_count"] == 1

    def test_unpinned_requirements_emit_clear_warning(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text(
            "upstox-python-sdk>=2.10.0\nyfinance>=0.2.30\n",
            encoding="utf-8",
        )
        report = run_security_scan(tmp_path)
        assert report.status is SecurityScanStatus.COMPLETED
        assert report.total_dependencies == 0
        assert any("unpinned dependency" in w for w in report.warnings)
