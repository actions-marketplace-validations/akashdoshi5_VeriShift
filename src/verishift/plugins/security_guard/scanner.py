"""Orchestrator and multi-format renderer for the isolated `security_guard` plugin."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import httpx

from verishift import __version__
from verishift.core.config import DEFAULT_CONFIG_FILENAME, VeriShiftConfig, load_config
from verishift.plugins.security_guard.models import (
    ExploitPriority,
    SecurityScanReport,
    SecurityScanStatus,
    SignatureDiffFinding,
    VulnerabilityFinding,
)
from verishift.plugins.security_guard.osv_client import (
    DEFAULT_CISA_KEV_URL,
    DEFAULT_EPSS_API_URL,
    DEFAULT_OSV_BASE_URL,
    enrich_with_exploit_intelligence,
    fetch_cisa_kev_catalog,
    fetch_epss_scores,
    query_osv_vulnerabilities,
)
from verishift.plugins.security_guard.parsers import (
    CommandRunner,
    count_unpinned_requirements,
    discover_dependencies,
)
from verishift.plugins.security_guard.usage_mapper import (
    compute_upgrade_confidence,
    parse_japicmp_output,
    scan_code_usage,
)

_PRIORITY_RANK: dict[ExploitPriority, int] = {
    ExploitPriority.CRITICAL_EXPLOITED: 0,
    ExploitPriority.HIGH: 1,
    ExploitPriority.MEDIUM: 2,
    ExploitPriority.LOW: 3,
}


def run_security_scan(
    target_dir: Path,
    *,
    config: VeriShiftConfig | None = None,
    config_path: Path | None = None,
    client: httpx.Client | None = None,
    mvn_runner: CommandRunner | None = None,
    jdeps_runner: CommandRunner | None = None,
    japicmp_runner: CommandRunner | None = None,
    include_kev_epss: bool = True,
    osv_base_url: str = DEFAULT_OSV_BASE_URL,
    kev_url: str = DEFAULT_CISA_KEV_URL,
    epss_url: str = DEFAULT_EPSS_API_URL,
) -> SecurityScanReport:
    """Run dependency parsing, OSV.dev + CISA KEV/EPSS enrichment, usage mapping & confidence."""
    resolved_dir = target_dir.resolve()
    resolved_config_path = (
        config_path if config_path is not None else resolved_dir / DEFAULT_CONFIG_FILENAME
    )

    loaded_config: VeriShiftConfig | None = config
    if loaded_config is None and resolved_config_path.is_file():
        loaded_config = load_config(resolved_config_path)

    project_name = loaded_config.project_name if loaded_config is not None else resolved_dir.name

    # Respect team customization: skip completely when checks.security_scan is false
    if loaded_config is not None and not loaded_config.checks.security_scan:
        return SecurityScanReport(
            project_name=project_name,
            status=SecurityScanStatus.SKIPPED,
            summary=(
                "Security scan skipped because `checks.security_scan` is set to `false` "
                "in `.verishift.yml`."
            ),
        )

    dependencies, manifests = discover_dependencies(resolved_dir, mvn_runner=mvn_runner)
    warnings: list[str] = []
    req_path = resolved_dir / "requirements.txt"
    if req_path.is_file():
        unpinned = count_unpinned_requirements(req_path)
        if unpinned:
            sample = ", ".join(unpinned[:5])
            warnings.append(
                f"requirements.txt has {len(unpinned)} unpinned dependency range(s) "
                f"(e.g., {sample}); pin exact `==` versions or commit `uv.lock` for "
                "complete OSV.dev CVE coverage."
            )

    if not dependencies:
        return SecurityScanReport(
            project_name=project_name,
            status=SecurityScanStatus.COMPLETED,
            scanned_manifests=manifests,
            total_dependencies=0,
            summary=(
                "No pinned dependencies discovered in Maven, npm (`package-lock.json`), "
                "or Python (`uv.lock` / `requirements.txt`) manifests."
            ),
            warnings=warnings,
        )

    raw_findings = query_osv_vulnerabilities(
        dependencies,
        client=client,
        config=loaded_config,
        base_url=osv_base_url,
    )

    kev_catalog = {}
    kev_checked = False
    epss_scores = {}
    epss_checked = False

    if include_kev_epss and raw_findings:
        kev_catalog, kev_checked = fetch_cisa_kev_catalog(client=client, kev_url=kev_url)
        if not kev_checked:
            warnings.append("CISA KEV feed was unreachable; active-exploit check used EPSS/OSV.")
        all_cves = [cve for f in raw_findings for cve in f.cve_ids]
        epss_scores, epss_checked = fetch_epss_scores(all_cves, client=client, epss_url=epss_url)
        if not epss_checked:
            warnings.append("FIRST.org EPSS feed was unreachable; EPSS scores omitted.")

    enriched = enrich_with_exploit_intelligence(
        raw_findings,
        kev_catalog=kev_catalog,
        epss_scores=epss_scores,
    )

    # Scan code usage only for dependencies that actually have vulnerability findings
    affected_pkg_names = {f.package_name.lower() for f in enriched}
    affected_deps = [d for d in dependencies if d.name.lower() in affected_pkg_names]
    usage_by_pkg = scan_code_usage(resolved_dir, affected_deps, jdeps_runner=jdeps_runner)

    final_findings: list[VulnerabilityFinding] = []
    for finding in enriched:
        usage_matches = usage_by_pkg.get(finding.package_name, [])
        breaking: list[SignatureDiffFinding] = []
        if japicmp_runner is not None and finding.min_fixed_version:
            rc, stdout, _ = japicmp_runner(
                [
                    "japicmp",
                    "--old",
                    f"{finding.package_name}:{finding.installed_version}",
                    "--new",
                    f"{finding.package_name}:{finding.min_fixed_version}",
                ],
                resolved_dir,
            )
            if rc == 0 and stdout:
                breaking = parse_japicmp_output(stdout)

        confidence_pct, factors, action = compute_upgrade_confidence(
            finding,
            usage_matches=usage_matches,
            breaking_changes=breaking,
        )
        final_findings.append(
            finding.model_copy(
                update={
                    "is_used_in_code": len(usage_matches) > 0,
                    "usage_locations": usage_matches,
                    "breaking_changes": breaking,
                    "upgrade_confidence_pct": confidence_pct,
                    "confidence_factors": factors,
                    "recommended_action": action,
                }
            )
        )

    # Sort: CISA KEV & actively exploited first, then priority, EPSS desc, direct usage, confidence
    final_findings.sort(
        key=lambda f: (
            not f.in_cisa_kev,
            not f.is_actively_exploited,
            _PRIORITY_RANK[f.priority],
            -(f.epss_score or 0.0),
            not f.is_used_in_code,
            f.package_name.lower(),
            f.vuln_id,
        )
    )

    # Deduplicate overlapping OSV advisories (e.g., GHSA-* and PYSEC-* aliasing the same CVE)
    deduped_findings: list[VulnerabilityFinding] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    for finding in final_findings:
        primary_id = finding.cve_ids[0].upper() if finding.cve_ids else finding.vuln_id.upper()
        dedup_key = (
            finding.ecosystem.value,
            finding.package_name.lower(),
            finding.installed_version,
            primary_id,
        )
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        deduped_findings.append(finding)
    final_findings = deduped_findings

    actively_exploited_count = sum(1 for f in final_findings if f.is_actively_exploited)
    summary = (
        f"Scanned {len(dependencies)} dependency(ies) across {len(manifests)} manifest(s): "
        f"{len(final_findings)} vulnerability finding(s), "
        f"{actively_exploited_count} actively exploited (CISA KEV / high EPSS)."
    )

    return SecurityScanReport(
        project_name=project_name,
        status=SecurityScanStatus.COMPLETED,
        scanned_manifests=manifests,
        total_dependencies=len(dependencies),
        findings=final_findings,
        actively_exploited_count=actively_exploited_count,
        kev_checked=kev_checked,
        epss_checked=epss_checked,
        summary=summary,
        warnings=warnings,
    )


def format_security_sarif(report: SecurityScanReport) -> str:
    """Format a `SecurityScanReport` as SARIF v2.1.0 for GitHub Code Scanning / Security tab."""
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    level_map = {
        ExploitPriority.CRITICAL_EXPLOITED: "error",
        ExploitPriority.HIGH: "error",
        ExploitPriority.MEDIUM: "warning",
        ExploitPriority.LOW: "note",
    }

    for f in report.findings:
        rule_id = f.cve_ids[0] if f.cve_ids else f.vuln_id
        if rule_id not in rules_by_id:
            tags = ["security", f"ecosystem:{f.ecosystem.value}"]
            if f.in_cisa_kev:
                tags.append("cisa-kev")
            if f.is_actively_exploited:
                tags.append("actively-exploited")
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f.vuln_id,
                "shortDescription": {"text": f.summary or f"Vulnerability {rule_id}"},
                "fullDescription": {
                    "text": f.recommended_action or f.summary or f"Upgrade {f.package_name}."
                },
                "helpUri": f"https://osv.dev/vulnerability/{f.vuln_id}",
                "properties": {
                    "tags": tags,
                    "precision": "high" if f.is_used_in_code else "medium",
                },
            }

        if f.usage_locations:
            artifact_uri = f.usage_locations[0].file_path
            start_line = f.usage_locations[0].line_number
        else:
            artifact_uri = f.source_file
            start_line = 1

        results.append(
            {
                "ruleId": rule_id,
                "level": level_map[f.priority],
                "message": {"text": f.recommended_action or f.summary},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
                "properties": {
                    "packageName": f.package_name,
                    "ecosystem": f.ecosystem.value,
                    "installedVersion": f.installed_version,
                    "minFixedVersion": f.min_fixed_version,
                    "inCisaKev": f.in_cisa_kev,
                    "epssScore": f.epss_score,
                    "isActivelyExploited": f.is_actively_exploited,
                    "isUsedInCode": f.is_used_in_code,
                    "upgradeConfidencePct": f.upgrade_confidence_pct,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VeriShift Security Guard",
                        "version": __version__,
                        "informationUri": "https://github.com/akashdoshi5/VeriShift",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"


def format_security_report(
    report: SecurityScanReport,
    *,
    output_format: Literal["markdown", "json", "sarif"] = "markdown",
) -> str:
    """Format a `SecurityScanReport` as JSON, SARIF v2.1.0, or Markdown."""
    if output_format == "json":
        return report.model_dump_json(indent=2)
    if output_format == "sarif":
        return format_security_sarif(report)

    manifests_display = ", ".join(f"`{m}`" for m in report.scanned_manifests) or "None"
    lines: list[str] = [
        f"# VeriShift Security & Breaking-Change Guard — {report.project_name}",
        "",
        f"- **Status:** `{report.status.value}`",
        f"- **Manifests Scanned:** {manifests_display}",
        f"- **Dependencies Analyzed:** {report.total_dependencies}",
        f"- **Vulnerabilities Found:** {len(report.findings)}",
        f"- **Actively Exploited (CISA KEV / High EPSS):** **{report.actively_exploited_count}**",
    ]

    if report.summary:
        lines.extend(["", report.summary])

    if report.actively_exploited_count > 0:
        lines.extend(
            [
                "",
                f"> **ACTIVE EXPLOIT ALERT:** {report.actively_exploited_count} vulnerability(ies) "
                "are in CISA KEV or have high exploit probability (EPSS >= 70%). "
                "Prioritize remediation immediately.",
            ]
        )

    for warning in report.warnings:
        lines.append(f"> **Note:** {warning}")

    if not report.findings:
        return "\n".join(lines) + "\n"

    table_header = (
        "| Priority | Advisory / CVE | Package | Installed → Fixed "
        "| Active Exploit | Used in Code | Upgrade Confidence |"
    )
    lines.extend(
        [
            "",
            "## Prioritized Findings",
            "",
            table_header,
            "| :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
        ]
    )

    for f in report.findings:
        cve_label = ", ".join(f.cve_ids) if f.cve_ids else f.vuln_id
        fixed_str = f.min_fixed_version or "No fix yet"
        exploit_parts: list[str] = []
        if f.in_cisa_kev:
            exploit_parts.append("CISA KEV")
        if f.epss_score is not None:
            exploit_parts.append(f"EPSS {f.epss_score:.1%}")
        exploit_str = " / ".join(exploit_parts) if exploit_parts else "No"
        used_str = f"Yes ({len(f.usage_locations)})" if f.is_used_in_code else "No"
        lines.append(
            f"| `{f.priority.value}` | `{cve_label}` | `{f.package_name}` | "
            f"`{f.installed_version}` → `{fixed_str}` | {exploit_str} | "
            f"{used_str} | **{f.upgrade_confidence_pct}%** |"
        )

    for idx, f in enumerate(report.findings, start=1):
        heading = (
            f"### {idx}. `{f.package_name}` — `{f.vuln_id}` "
            f"({f.upgrade_confidence_pct}% Confidence)"
        )
        lines.extend(
            [
                "",
                heading,
                f"- **Recommendation:** {f.recommended_action}",
            ]
        )
        if f.summary:
            lines.append(f"- **Summary:** {f.summary}")
        if f.confidence_factors:
            lines.append(f"- **Confidence Factors:** {'; '.join(f.confidence_factors)}")
        if f.usage_locations:
            lines.append("- **Code Reachability:**")
            for match in f.usage_locations[:5]:
                lines.append(f"  - `{match.file_path}:{match.line_number}` (`{match.symbol}`)")
        if f.breaking_changes:
            lines.append("- **Breaking Signature Changes:**")
            for diff in f.breaking_changes:
                lines.append(f"  - `{diff.change_type}` `{diff.symbol}` {diff.detail}".rstrip())

    return "\n".join(lines) + "\n"


__all__ = [
    "format_security_report",
    "format_security_sarif",
    "run_security_scan",
]
