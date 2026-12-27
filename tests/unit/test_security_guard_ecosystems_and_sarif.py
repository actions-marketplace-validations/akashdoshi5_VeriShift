"""Unit tests for Go/Rust/Yarn/pnpm/Gradle parsers, CISA KEV TTL cache, and SARIF v2.1.0."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import yaml
from typer.testing import CliRunner

from verishift.cli import app
from verishift.plugins.security_guard import (
    CodeUsageMatch,
    Ecosystem,
    ExploitPriority,
    SecurityScanReport,
    SecurityScanStatus,
    VulnerabilityFinding,
    discover_dependencies,
    fetch_cisa_kev_catalog,
    format_security_sarif,
    parse_cargo_lock,
    parse_go_sum,
    parse_gradle_lockfile,
    parse_pnpm_lock,
    parse_yarn_lock,
    scan_code_usage,
)

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parents[2]


def _mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestMultiEcosystemParsersAndUsage:
    """Tests for Go, Rust, Yarn, pnpm, and Gradle lockfiles plus Go & Rust code reachability."""

    def test_parse_go_sum_and_go_usage(self, tmp_path: Path) -> None:
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(
            "golang.org/x/net v0.17.0 h1:abc=\n"
            "golang.org/x/net v0.17.0/go.mod h1:def=\n"
            "github.com/gin-gonic/gin v1.9.1 h1:ghi=\n",
            encoding="utf-8",
        )
        deps = parse_go_sum(go_sum)
        assert {(d.name, d.version, d.ecosystem) for d in deps} == {
            ("golang.org/x/net", "0.17.0", Ecosystem.GO),
            ("github.com/gin-gonic/gin", "1.9.1", Ecosystem.GO),
        }

        (tmp_path / "main.go").write_text(
            'package main\nimport (\n  "golang.org/x/net/http2"\n)\n',
            encoding="utf-8",
        )
        usage = scan_code_usage(tmp_path, deps)
        assert len(usage["golang.org/x/net"]) == 1
        assert usage["github.com/gin-gonic/gin"] == []

    def test_parse_cargo_lock_and_rust_usage(self, tmp_path: Path) -> None:
        cargo = tmp_path / "Cargo.lock"
        cargo.write_text(
            '[[package]]\nname = "my-local-app"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "serde-json"\nversion = "1.0.100"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
            encoding="utf-8",
        )
        deps = parse_cargo_lock(cargo)
        assert [(d.name, d.version, d.ecosystem) for d in deps] == [
            ("serde-json", "1.0.100", Ecosystem.CRATES_IO)
        ]

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "main.rs").write_text("use serde_json::Value;\n", encoding="utf-8")
        usage = scan_code_usage(tmp_path, deps)
        assert len(usage["serde-json"]) == 1
        assert usage["serde-json"][0].file_path == "src/main.rs"

    def test_parse_yarn_pnpm_and_gradle_lockfiles(self, tmp_path: Path) -> None:
        yarn = tmp_path / "yarn.lock"
        yarn.write_text(
            "# yarn lockfile v1\n\n"
            '"@babel/core@^7.20.0":\n'
            '  version "7.23.2"\n\n'
            "lodash@^4.17.20:\n"
            "  version: 4.17.21\n",
            encoding="utf-8",
        )
        yarn_deps = parse_yarn_lock(yarn)
        assert {(d.name, d.version) for d in yarn_deps} == {
            ("@babel/core", "7.23.2"),
            ("lodash", "4.17.21"),
        }

        pnpm = tmp_path / "pnpm-lock.yaml"
        pnpm.write_text(
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "  axios@1.6.2:\n"
            "    resolution: {}\n"
            "  '/@scope/ui@2.0.1(react@18.2.0)':\n"
            "    resolution: {}\n",
            encoding="utf-8",
        )
        pnpm_deps = parse_pnpm_lock(pnpm)
        assert {(d.name, d.version) for d in pnpm_deps} == {
            ("axios", "1.6.2"),
            ("@scope/ui", "2.0.1"),
        }

        gradle = tmp_path / "gradle.lockfile"
        gradle.write_text(
            "# This is a Gradle generated file.\n"
            "org.springframework:spring-core:6.0.10=compileClasspath,runtimeClasspath\n"
            "org.junit.jupiter:junit-jupiter:5.10.0=testCompileClasspath\n"
            "empty=\n",
            encoding="utf-8",
        )
        gradle_deps = parse_gradle_lockfile(gradle)
        assert [(d.name, d.version, d.ecosystem) for d in gradle_deps] == [
            ("org.springframework:spring-core", "6.0.10", Ecosystem.MAVEN)
        ]

        discovered, manifests = discover_dependencies(tmp_path)
        assert {"yarn.lock", "pnpm-lock.yaml", "gradle.lockfile"}.issubset(set(manifests))
        assert len(discovered) == 5


class TestKEVCacheAndSARIF:
    """Tests for 6-hour `/tmp` CISA KEV cache, SARIF v2.1.0, and `action.yml` SARIF wiring."""

    def test_cisa_kev_cache_hit_and_ttl_expiry(self, tmp_path: Path) -> None:
        http_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return httpx.Response(
                200,
                json={"vulnerabilities": [{"cveID": "CVE-2024-99999", "dateAdded": "2026-01-01"}]},
            )

        cache_file = tmp_path / "kev-cache.json"
        client = _mock_client(handler)

        # First call populates cache
        cat1, ok1 = fetch_cisa_kev_catalog(client=client, cache_path=cache_file)
        assert ok1 is True
        assert "CVE-2024-99999" in cat1
        assert http_calls == 1
        assert cache_file.is_file()

        # Second call within TTL hits cache with ZERO HTTP calls
        cat2, ok2 = fetch_cisa_kev_catalog(client=client, cache_path=cache_file)
        assert ok2 is True
        assert "CVE-2024-99999" in cat2
        assert http_calls == 1

        # Backdate cache mtime beyond TTL -> forces fresh fetch
        old_ts = cache_file.stat().st_mtime - 30_000
        os.utime(cache_file, (old_ts, old_ts))
        _, ok3 = fetch_cisa_kev_catalog(client=client, cache_path=cache_file)
        assert ok3 is True
        assert http_calls == 2

    def test_sarif_v2_1_0_output_format_and_cli_and_action_yml(
        self,
        tmp_path: Path,
        monkeypatch: Any,
    ) -> None:
        report = SecurityScanReport(
            project_name="SarifDemo",
            status=SecurityScanStatus.COMPLETED,
            scanned_manifests=["uv.lock"],
            total_dependencies=1,
            actively_exploited_count=1,
            findings=[
                VulnerabilityFinding(
                    vuln_id="GHSA-kev-1234",
                    cve_ids=["CVE-2026-12345"],
                    package_name="pyyaml",
                    ecosystem=Ecosystem.PYPI,
                    installed_version="5.3.1",
                    min_fixed_version="5.4",
                    source_file="uv.lock",
                    summary="Arbitrary code execution",
                    severity="CRITICAL",
                    in_cisa_kev=True,
                    epss_score=0.96,
                    is_actively_exploited=True,
                    priority=ExploitPriority.CRITICAL_EXPLOITED,
                    is_used_in_code=True,
                    usage_locations=[
                        CodeUsageMatch(file_path="src/loader.py", line_number=14, symbol="yaml")
                    ],
                    upgrade_confidence_pct=85,
                    recommended_action="URGENT [CISA KEV]: Upgrade pyyaml 5.3.1 -> 5.4",
                )
            ],
        )

        sarif = json.loads(format_security_sarif(report))
        assert sarif["version"] == "2.1.0"
        assert sarif["$schema"].endswith("sarif-2.1.0.json")
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "VeriShift Security Guard"
        assert len(run["tool"]["driver"]["rules"]) == 1
        res = run["results"][0]
        assert res["ruleId"] == "CVE-2026-12345"
        assert res["level"] == "error"
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "src/loader.py"
        assert loc["region"]["startLine"] == 14
        assert res["properties"]["inCisaKev"] is True
        assert res["properties"]["upgradeConfidencePct"] == 85

        # CLI `--output sarif`
        monkeypatch.setattr("verishift.cli.run_security_scan", lambda *a, **kw: report)
        out_sarif = tmp_path / "results.sarif"
        cli_res = runner.invoke(
            app,
            ["security-scan", str(tmp_path), "--output", "sarif", "--out-file", str(out_sarif)],
        )
        assert cli_res.exit_code == 0
        assert json.loads(out_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"

        # Verify action.yml wires run-security-scan and upload-sarif cleanly
        action_data = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
        assert "run-security-scan" in action_data["inputs"]
        assert "upload-sarif" in action_data["inputs"]
        assert "sarif-path" in action_data["outputs"]
        step_ids = [s.get("id") for s in action_data["runs"]["steps"]]
        assert "run-security-scan" in step_ids
        assert any(
            s.get("uses", "").startswith("github/codeql-action/upload-sarif@")
            for s in action_data["runs"]["steps"]
        )
