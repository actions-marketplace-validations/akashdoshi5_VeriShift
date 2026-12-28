"""Unit tests for Step 15 (`plugins/security_guard/` parsers, OSV.dev, CISA KEV & EPSS)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from verishift.core.config import VeriShiftConfig
from verishift.plugins.security_guard import (
    Dependency,
    Ecosystem,
    ExploitPriority,
    SecurityFeedError,
    discover_dependencies,
    enrich_with_exploit_intelligence,
    fetch_cisa_kev_catalog,
    fetch_epss_scores,
    parse_mvn_dependency_tree,
    parse_package_lock_json,
    parse_pom_xml_dependencies,
    parse_requirements_txt,
    parse_uv_lock,
    query_osv_vulnerabilities,
)


def _mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestDependencyParsers:
    """Tests for Maven, npm, and Python lockfile/manifest parsers."""

    def test_parse_requirements_txt_and_uv_lock(self, tmp_path: Path) -> None:
        req = tmp_path / "requirements.txt"
        req.write_text(
            "# comment\n"
            "requests==2.31.0\n"
            "pydantic[email]==2.9.2\n"
            "unpinned-pkg>=1.0.0\n"
            "-r base.txt\n",
            encoding="utf-8",
        )
        req_deps = parse_requirements_txt(req)
        assert [(d.name, d.version, d.ecosystem) for d in req_deps] == [
            ("requests", "2.31.0", Ecosystem.PYPI),
            ("pydantic", "2.9.2", Ecosystem.PYPI),
        ]

        uv_lock = tmp_path / "uv.lock"
        uv_lock.write_text(
            '[[package]]\nname = "verishift"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
            '[[package]]\nname = "httpx"\nversion = "0.28.1"\nsource = { registry = "pypi" }\n',
            encoding="utf-8",
        )
        lock_deps = parse_uv_lock(uv_lock)
        assert [(d.name, d.version) for d in lock_deps] == [("httpx", "0.28.1")]

    def test_parse_package_lock_v3_and_v1(self, tmp_path: Path) -> None:
        v3 = tmp_path / "package-lock.json"
        v3.write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"axios": "^0.21.4"}},
                        "node_modules/axios": {"version": "0.21.4"},
                        "node_modules/@scope/pkg": {"version": "1.2.3"},
                        "node_modules/a/node_modules/lodash": {"version": "4.17.20"},
                    },
                }
            ),
            encoding="utf-8",
        )
        v3_deps = parse_package_lock_json(v3)
        by_name = {d.name: d for d in v3_deps}
        assert by_name["axios"].version == "0.21.4"
        assert by_name["axios"].is_direct is True
        assert by_name["@scope/pkg"].version == "1.2.3"
        assert by_name["lodash"].is_direct is False

        v1 = tmp_path / "v1-lock.json"
        v1.write_text(
            json.dumps(
                {
                    "lockfileVersion": 1,
                    "dependencies": {
                        "express": {
                            "version": "4.17.1",
                            "dependencies": {"qs": {"version": "6.7.0"}},
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        v1_deps = parse_package_lock_json(v1)
        assert {(d.name, d.version, d.is_direct) for d in v1_deps} == {
            ("express", "4.17.1", True),
            ("qs", "6.7.0", False),
        }

    def test_parse_mvn_dependency_tree_and_pom_fallback(self, tmp_path: Path) -> None:
        tree_out = (
            "[INFO] com.acme:portal:war:1.0.0\n"
            "[INFO] +- org.apache.logging.log4j:log4j-core:jar:2.14.1:compile\n"
            "[INFO] |  \\- org.apache.logging.log4j:log4j-api:jar:2.14.1:compile\n"
            "[INFO] \\- junit:junit:jar:4.13.2:test\n"
        )
        mvn_deps = parse_mvn_dependency_tree(tree_out)
        assert [(d.name, d.version, d.is_direct) for d in mvn_deps] == [
            ("org.apache.logging.log4j:log4j-core", "2.14.1", True),
            ("org.apache.logging.log4j:log4j-api", "2.14.1", False),
        ]

        pom = tmp_path / "pom.xml"
        pom.write_text(
            "<project><properties><log4j.version>2.14.1</log4j.version></properties>"
            "<dependencies>"
            "<dependency><groupId>org.apache.logging.log4j</groupId>"
            "<artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>"
            "<dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
            "<version>4.13.2</version><scope>test</scope></dependency>"
            "</dependencies></project>",
            encoding="utf-8",
        )
        pom_deps = parse_pom_xml_dependencies(pom)
        assert [(d.name, d.version) for d in pom_deps] == [
            ("org.apache.logging.log4j:log4j-core", "2.14.1")
        ]

        # When `mvn` fails/is missing, discover_dependencies falls back cleanly to pom.xml
        discovered, manifests = discover_dependencies(
            tmp_path,
            mvn_runner=lambda cmd, cwd: (127, "", "mvn not found"),
        )
        assert manifests == ["pom.xml"]
        assert len(discovered) == 1
        assert discovered[0].name == "org.apache.logging.log4j:log4j-core"


class TestOSVAndActiveExploitIntelligence:
    """Tests for OSV.dev batch + hydration, CISA KEV, EPSS, and `host_rules` scoping."""

    def test_osv_batch_hydrates_details_and_enriches_kev_and_epss(self) -> None:
        deps = [
            Dependency(
                name="org.apache.logging.log4j:log4j-core",
                version="2.14.1",
                ecosystem=Ecosystem.MAVEN,
                source_file="pom.xml",
            ),
            Dependency(
                name="requests",
                version="2.31.0",
                ecosystem=Ecosystem.PYPI,
                source_file="requirements.txt",
            ),
        ]

        captured_headers: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/v1/querybatch"):
                captured_headers.update(dict(request.headers))
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {"vulns": [{"id": "GHSA-jfh8-c2jp-5v3q"}]},
                            {"vulns": [{"id": "GHSA-9wx4-h78v-vm56"}]},
                        ]
                    },
                )
            if url.endswith("/v1/vulns/GHSA-jfh8-c2jp-5v3q"):
                return httpx.Response(
                    200,
                    json={
                        "id": "GHSA-jfh8-c2jp-5v3q",
                        "aliases": ["CVE-2021-44228"],
                        "summary": "Remote code execution in Log4j2",
                        "database_specific": {"severity": "CRITICAL"},
                        "affected": [
                            {
                                "package": {
                                    "name": "org.apache.logging.log4j:log4j-core",
                                    "ecosystem": "Maven",
                                },
                                "ranges": [
                                    {
                                        "events": [
                                            {"introduced": "2.0"},
                                            {"fixed": "2.17.1"},
                                            {"fixed": "2.15.0"},
                                        ]
                                    }
                                ],
                            }
                        ],
                    },
                )
            if url.endswith("/v1/vulns/GHSA-9wx4-h78v-vm56"):
                return httpx.Response(
                    200,
                    json={
                        "id": "GHSA-9wx4-h78v-vm56",
                        "aliases": ["CVE-2024-35195"],
                        "summary": "Requests Session verify=False reuse",
                        "database_specific": {"severity": "MODERATE"},
                        "affected": [
                            {
                                "package": {"name": "requests", "ecosystem": "PyPI"},
                                "ranges": [{"events": [{"fixed": "2.32.0"}]}],
                            }
                        ],
                    },
                )
            if "known_exploited_vulnerabilities.json" in url:
                return httpx.Response(
                    200,
                    json={
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2021-44228",
                                "dateAdded": "2021-12-10",
                                "dueDate": "2021-12-24",
                                "knownRansomwareCampaignUse": "Known",
                            }
                        ]
                    },
                )
            if "api.first.org/data/v1/epss" in url:
                return httpx.Response(
                    200,
                    json={
                        "data": [
                            {"cve": "CVE-2021-44228", "epss": "0.975", "percentile": "0.999"},
                            {"cve": "CVE-2024-35195", "epss": "0.780", "percentile": "0.940"},
                        ]
                    },
                )
            return httpx.Response(404)

        # Ensure internal corporate host_rules token does NOT leak to public api.osv.dev
        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Demo",
                "host_rules": [
                    {"match_host": "artifactory.internal.corp", "env_token": "INTERNAL_TOKEN"}
                ],
            }
        )
        client = _mock_client(handler)
        raw_findings = query_osv_vulnerabilities(deps, client=client, config=cfg)
        assert "authorization" not in captured_headers

        kev_catalog, kev_ok = fetch_cisa_kev_catalog(client=client)
        assert kev_ok is True

        all_cves = [cve for f in raw_findings for cve in f.cve_ids]
        epss_scores, epss_ok = fetch_epss_scores(all_cves, client=client)
        assert epss_ok is True

        enriched = enrich_with_exploit_intelligence(
            raw_findings,
            kev_catalog=kev_catalog,
            epss_scores=epss_scores,
        )
        by_id = {f.vuln_id: f for f in enriched}

        log4j = by_id["GHSA-jfh8-c2jp-5v3q"]
        assert log4j.min_fixed_version == "2.15.0"
        assert log4j.in_cisa_kev is True
        assert log4j.epss_score == pytest.approx(0.975)
        assert log4j.is_actively_exploited is True
        assert log4j.priority is ExploitPriority.CRITICAL_EXPLOITED

        # Even if not in CISA KEV, EPSS >= 0.70 marks a vulnerability as actively exploitable
        reqs = by_id["GHSA-9wx4-h78v-vm56"]
        assert reqs.min_fixed_version == "2.32.0"
        assert reqs.in_cisa_kev is False
        assert reqs.epss_score == pytest.approx(0.780)
        assert reqs.is_actively_exploited is True
        assert reqs.priority is ExploitPriority.CRITICAL_EXPLOITED

    def test_osv_never_recommends_downgrade_and_chunks_large_batches(self) -> None:
        batch_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal batch_calls
            batch_calls += 1
            body = json.loads(request.content.decode("utf-8"))
            count = len(body["queries"])
            results: list[dict[str, object]] = [{"vulns": []} for _ in range(count)]
            if batch_calls == 1:
                results[0] = {
                    "vulns": [
                        {
                            "id": "GHSA-branch-fix",
                            "summary": "Multi-branch fix",
                            "affected": [
                                {
                                    "package": {"name": "pkg-0"},
                                    "ranges": [
                                        {
                                            "events": [
                                                {"fixed": "1.2.18"},
                                                {"fixed": "2.15.0"},
                                                {"fixed": "2.17.1"},
                                            ]
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            return httpx.Response(200, json={"results": results})

        deps = [
            Dependency(
                name=f"pkg-{i}",
                version="2.14.1",
                ecosystem=Ecosystem.PYPI,
                source_file="uv.lock",
            )
            for i in range(5)
        ]
        findings = query_osv_vulnerabilities(deps, client=_mock_client(handler), batch_size=2)
        assert batch_calls == 3  # 5 deps with batch_size=2 -> 3 chunks
        assert len(findings) == 1
        # Must pick 2.15.0 (upgrade), NOT 1.2.18 (downgrade)!
        assert findings[0].min_fixed_version == "2.15.0"

    def test_osv_http_error_raises_and_kev_epss_degrade_gracefully(self) -> None:
        dep = Dependency(
            name="requests",
            version="2.31.0",
            ecosystem=Ecosystem.PYPI,
            source_file="requirements.txt",
        )

        def fail_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(503, text="Service Unavailable")

        client = _mock_client(fail_handler)
        with pytest.raises(SecurityFeedError, match="HTTP 503") as exc_info:
            query_osv_vulnerabilities([dep], client=client)
        assert exc_info.value.__cause__ is None

        kev, kev_ok = fetch_cisa_kev_catalog(client=client)
        assert kev == {}
        assert kev_ok is False

        epss, epss_ok = fetch_epss_scores(["CVE-2024-35195"], client=client)
        assert epss == {}
        assert epss_ok is False


def test_security_guard_strict_plugin_isolation() -> None:
    plugin_dir = (
        Path(__file__).resolve().parents[2] / "src" / "verishift" / "plugins" / "security_guard"
    )
    for py_file in plugin_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("verishift.plugins."):
                    assert node.module.startswith("verishift.plugins.security_guard")


def test_run_security_scan_deduplicates_overlapping_ghsa_and_pysec(tmp_path: Path) -> None:
    from verishift.plugins.security_guard import run_security_scan

    (tmp_path / "requirements.txt").write_text("urllib3==2.0.2\n", encoding="utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        if "querybatch" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [
                                {
                                    "id": "GHSA-38jv-5279-wg99",
                                    "aliases": ["CVE-2026-21441"],
                                    "database_specific": {"severity": "HIGH"},
                                    "summary": "High severity GHSA advisory",
                                    "affected": [
                                        {
                                            "package": {"name": "urllib3"},
                                            "ranges": [{"events": [{"fixed": "2.6.3"}]}],
                                        }
                                    ],
                                },
                                {
                                    "id": "PYSEC-2026-9999",
                                    "aliases": ["CVE-2026-21441"],
                                    "database_specific": {"severity": "MEDIUM"},
                                    "summary": "Duplicate PYSEC advisory for same CVE",
                                    "affected": [
                                        {
                                            "package": {"name": "urllib3"},
                                            "ranges": [{"events": [{"fixed": "2.6.3"}]}],
                                        }
                                    ],
                                },
                            ]
                        }
                    ]
                },
            )
        return httpx.Response(404)

    report = run_security_scan(
        tmp_path,
        include_kev_epss=False,
        client=_mock_client(handler),
    )
    assert len(report.findings) == 1
    assert report.findings[0].vuln_id == "GHSA-38jv-5279-wg99"
    assert report.findings[0].cve_ids == ["CVE-2026-21441"]
