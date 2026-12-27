"""OSV.dev, CISA KEV, and FIRST.org EPSS vulnerability intelligence clients."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

import httpx
from pydantic import SecretStr

from verishift.core.config import VeriShiftConfig
from verishift.plugins.security_guard.models import (
    Dependency,
    EPSSScore,
    ExploitPriority,
    KEVEntry,
    VulnerabilityFinding,
)

logger = logging.getLogger(__name__)

DEFAULT_OSV_BASE_URL = "https://api.osv.dev"
DEFAULT_CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
DEFAULT_EPSS_API_URL = "https://api.first.org/data/v1/epss"
DEFAULT_HTTP_TIMEOUT_SECONDS = 20.0
DEFAULT_KEV_CACHE_TTL_SECONDS = 6 * 3600
ACTIVE_EXPLOIT_EPSS_THRESHOLD = 0.70

_VERSION_PART_RE = re.compile(r"\d+")


class SecurityFeedError(Exception):
    """Raised when the primary OSV.dev vulnerability query fails."""


def _version_sort_key(version: str) -> tuple[int, ...]:
    """Numeric tuple sort key for comparing minimum fixed version strings."""
    parts = [int(p) for p in _VERSION_PART_RE.findall(version)]
    return tuple(parts) if parts else (0,)


def _extract_min_fixed_version(
    vuln: dict[str, object],
    package_name: str,
    installed_version: str,
) -> str | None:
    """Extract the lowest fixed version > `installed_version` for `package_name` from OSV data."""
    fixed_versions: list[str] = []
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return None

    target_lower = package_name.lower()
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package")
        if isinstance(pkg, dict):
            pkg_name = str(pkg.get("name", "")).lower()
            if pkg_name and pkg_name != target_lower:
                continue
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            for ev in events:
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str) and ev["fixed"]:
                    fixed_versions.append(ev["fixed"].strip())

    if not fixed_versions:
        return None
    installed_key = _version_sort_key(installed_version)
    upgrades = [v for v in set(fixed_versions) if _version_sort_key(v) > installed_key]
    candidates = upgrades if upgrades else list(set(fixed_versions))
    return min(candidates, key=_version_sort_key)


def _extract_cve_ids(vuln: dict[str, object]) -> list[str]:
    """Collect normalized CVE IDs from an OSV vulnerability ID and aliases."""
    cves: list[str] = []
    vid = str(vuln.get("id", "")).strip()
    if vid.upper().startswith("CVE-"):
        cves.append(vid.upper())
    aliases = vuln.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.upper().startswith("CVE-"):
                norm = alias.upper()
                if norm not in cves:
                    cves.append(norm)
    return cves


def _extract_severity(vuln: dict[str, object]) -> str:
    """Extract normalized severity label (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN) from OSV data."""
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        sev = db_specific.get("severity")
        if isinstance(sev, str) and sev.strip():
            norm = sev.strip().upper()
            if norm == "MODERATE":
                return "MEDIUM"
            return norm

    severity_list = vuln.get("severity")
    if isinstance(severity_list, list):
        for item in severity_list:
            if not isinstance(item, dict):
                continue
            score_str = str(item.get("score", ""))
            # Plain numeric CVSS score if provided
            try:
                score = float(score_str)
            except ValueError:
                continue
            if score >= 9.0:
                return "CRITICAL"
            if score >= 7.0:
                return "HIGH"
            if score >= 4.0:
                return "MEDIUM"
            return "LOW"
    return "UNKNOWN"


def _build_scoped_headers(url: str, config: VeriShiftConfig | None) -> dict[str, str]:
    """Attach domain-scoped Bearer token ONLY if `url` matches a `host_rules` entry."""
    headers = {"Accept": "application/json"}
    if config is not None:
        token: SecretStr | None = config.resolve_token_for_url(url)
        if token is not None:
            headers["Authorization"] = f"Bearer {token.get_secret_value()}"
    return headers


def _fetch_osv_vuln_detail(
    vuln_id: str,
    *,
    base_url: str,
    headers: dict[str, str],
    client: httpx.Client,
) -> dict[str, object]:
    """Hydrate full OSV vulnerability payload when `/v1/querybatch` returns minimal `{id}` stubs."""
    url = f"{base_url.rstrip('/')}/v1/vulns/{vuln_id}"
    try:
        resp = client.get(url, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {"id": vuln_id}
    except (httpx.HTTPError, ValueError):
        return {"id": vuln_id}


def query_osv_vulnerabilities(
    dependencies: Sequence[Dependency],
    *,
    client: httpx.Client | None = None,
    config: VeriShiftConfig | None = None,
    base_url: str = DEFAULT_OSV_BASE_URL,
    timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    batch_size: int = 500,
) -> list[VulnerabilityFinding]:
    """Query OSV.dev `/v1/querybatch` in chunks and extract minimum fixed versions."""
    if not dependencies:
        return []

    batch_url = f"{base_url.rstrip('/')}/v1/querybatch"
    headers = {
        "Content-Type": "application/json",
        **_build_scoped_headers(batch_url, config),
    }

    def _run_with_client(http_client: httpx.Client) -> list[VulnerabilityFinding]:
        findings: list[VulnerabilityFinding] = []
        detail_cache: dict[str, dict[str, object]] = {}

        for start in range(0, len(dependencies), batch_size):
            dep_chunk = dependencies[start : start + batch_size]
            queries = [
                {
                    "version": dep.version,
                    "package": {"name": dep.name, "ecosystem": dep.ecosystem.value},
                }
                for dep in dep_chunk
            ]
            try:
                resp = http_client.post(batch_url, headers=headers, json={"queries": queries})
                resp.raise_for_status()
                payload = resp.json()
            except httpx.HTTPStatusError as exc:
                msg = f"OSV.dev API returned HTTP {exc.response.status_code}."
                raise SecurityFeedError(msg) from None
            except (httpx.HTTPError, ValueError) as exc:
                msg = f"OSV.dev API request failed: {type(exc).__name__}"
                raise SecurityFeedError(msg) from None

            results = payload.get("results") if isinstance(payload, dict) else None
            if not isinstance(results, list):
                msg = "OSV.dev API returned an unexpected payload shape."
                raise SecurityFeedError(msg)

            for dep, entry in zip(dep_chunk, results, strict=False):
                if not isinstance(entry, dict):
                    continue
                vulns = entry.get("vulns")
                if not isinstance(vulns, list):
                    continue
                for raw_vuln in vulns:
                    if not isinstance(raw_vuln, dict):
                        continue
                    vuln_id = str(raw_vuln.get("id", "")).strip()
                    if not vuln_id:
                        continue
                    if "affected" not in raw_vuln and "summary" not in raw_vuln:
                        if vuln_id not in detail_cache:
                            detail_cache[vuln_id] = _fetch_osv_vuln_detail(
                                vuln_id,
                                base_url=base_url,
                                headers=_build_scoped_headers(batch_url, config),
                                client=http_client,
                            )
                        vuln = detail_cache[vuln_id]
                    else:
                        vuln = raw_vuln

                    severity = _extract_severity(vuln)
                    priority = (
                        ExploitPriority.HIGH
                        if severity in {"CRITICAL", "HIGH"}
                        else (ExploitPriority.LOW if severity == "LOW" else ExploitPriority.MEDIUM)
                    )
                    findings.append(
                        VulnerabilityFinding(
                            vuln_id=vuln_id,
                            cve_ids=_extract_cve_ids(vuln),
                            package_name=dep.name,
                            ecosystem=dep.ecosystem,
                            installed_version=dep.version,
                            min_fixed_version=_extract_min_fixed_version(
                                vuln,
                                dep.name,
                                dep.version,
                            ),
                            source_file=dep.source_file,
                            summary=str(vuln.get("summary") or vuln.get("details") or "").strip()[
                                :300
                            ],
                            severity=severity,
                            priority=priority,
                        )
                    )
        return findings

    if client is not None:
        return _run_with_client(client)
    with httpx.Client(timeout=timeout_seconds) as owned_client:
        return _run_with_client(owned_client)


def _default_kev_cache_path() -> Path:
    return Path(tempfile.gettempdir()) / "verishift-cisa-kev-cache.json"


def _parse_kev_payload(data: object) -> tuple[dict[str, KEVEntry], bool]:
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        return {}, False

    catalog: dict[str, KEVEntry] = {}
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID", "")).strip().upper()
        if not cve_id:
            continue
        catalog[cve_id] = KEVEntry(
            cve_id=cve_id,
            date_added=str(item.get("dateAdded")) if item.get("dateAdded") else None,
            due_date=str(item.get("dueDate")) if item.get("dueDate") else None,
            known_ransomware_use=(
                str(item.get("knownRansomwareCampaignUse"))
                if item.get("knownRansomwareCampaignUse")
                else None
            ),
        )
    return catalog, True


def fetch_cisa_kev_catalog(
    *,
    client: httpx.Client | None = None,
    kev_url: str = DEFAULT_CISA_KEV_URL,
    timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    cache_path: Path | None = None,
    cache_ttl_seconds: int = DEFAULT_KEV_CACHE_TTL_SECONDS,
) -> tuple[dict[str, KEVEntry], bool]:
    """Fetch CISA KEV catalog with an ephemeral `/tmp` TTL cache (non-fatal on error)."""
    # Default to disabled cache when a custom test client is injected unless cache_path is explicit
    resolved_cache: Path | None
    if cache_path is not None:
        resolved_cache = cache_path
    elif client is None and cache_ttl_seconds > 0:
        resolved_cache = _default_kev_cache_path()
    else:
        resolved_cache = None

    if resolved_cache is not None and cache_ttl_seconds > 0 and resolved_cache.is_file():
        try:
            age_seconds = time.time() - resolved_cache.stat().st_mtime
            if 0 <= age_seconds < cache_ttl_seconds:
                cached_data = json.loads(resolved_cache.read_text(encoding="utf-8"))
                parsed, ok = _parse_kev_payload(cached_data)
                if ok:
                    return parsed, True
        except (OSError, ValueError):
            pass

    headers = {"Accept": "application/json"}
    try:
        if client is not None:
            resp = client.get(kev_url, headers=headers)
        else:
            with httpx.Client(timeout=timeout_seconds) as owned_client:
                resp = owned_client.get(kev_url, headers=headers)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("CISA KEV enrichment unavailable: %s", type(exc).__name__)
        return {}, False

    catalog, ok = _parse_kev_payload(data)
    if ok and resolved_cache is not None and cache_ttl_seconds > 0:
        try:
            resolved_cache.parent.mkdir(parents=True, exist_ok=True)
            tmp_file = resolved_cache.with_suffix(f".{os.getpid()}.tmp")
            tmp_file.write_text(json.dumps(data), encoding="utf-8")
            tmp_file.replace(resolved_cache)
        except OSError:
            pass
    return catalog, ok


def fetch_epss_scores(
    cve_ids: Sequence[str],
    *,
    client: httpx.Client | None = None,
    epss_url: str = DEFAULT_EPSS_API_URL,
    timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
) -> tuple[dict[str, EPSSScore], bool]:
    """Query FIRST.org EPSS API for exploitability probability scores (non-fatal on error)."""
    unique_cves = sorted({cve.strip().upper() for cve in cve_ids if cve.strip()})
    if not unique_cves:
        return {}, True

    scores: dict[str, EPSSScore] = {}
    headers = {"Accept": "application/json"}

    def _run_batches(http_client: httpx.Client) -> tuple[dict[str, EPSSScore], bool]:
        chunk_size = 50
        for idx in range(0, len(unique_cves), chunk_size):
            batch = ",".join(unique_cves[idx : idx + chunk_size])
            try:
                resp = http_client.get(epss_url, params={"cve": batch}, headers=headers)
                resp.raise_for_status()
                payload = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning("EPSS enrichment unavailable: %s", type(exc).__name__)
                return scores, False

            entries = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(entries, list):
                continue
            for item in entries:
                if not isinstance(item, dict):
                    continue
                cve = str(item.get("cve", "")).strip().upper()
                try:
                    epss_val = float(item["epss"])
                    pct_val = float(item.get("percentile", 0.0))
                except (KeyError, TypeError, ValueError):
                    continue
                if cve:
                    scores[cve] = EPSSScore(
                        cve_id=cve,
                        epss=min(max(epss_val, 0.0), 1.0),
                        percentile=min(max(pct_val, 0.0), 1.0),
                    )
        return scores, True

    if client is not None:
        return _run_batches(client)
    with httpx.Client(timeout=timeout_seconds) as owned_client:
        return _run_batches(owned_client)


def enrich_with_exploit_intelligence(
    findings: list[VulnerabilityFinding],
    *,
    kev_catalog: dict[str, KEVEntry],
    epss_scores: dict[str, EPSSScore],
) -> list[VulnerabilityFinding]:
    """Attach CISA KEV and EPSS signals and elevate actively exploited CVEs to top priority."""
    enriched: list[VulnerabilityFinding] = []
    for finding in findings:
        matched_kev: KEVEntry | None = None
        best_epss: EPSSScore | None = None

        for cve in finding.cve_ids:
            if matched_kev is None and cve in kev_catalog:
                matched_kev = kev_catalog[cve]
            score = epss_scores.get(cve)
            if score is not None and (best_epss is None or score.epss > best_epss.epss):
                best_epss = score

        in_kev = matched_kev is not None
        epss_val = best_epss.epss if best_epss is not None else None
        epss_pct = best_epss.percentile if best_epss is not None else None
        actively_exploited = in_kev or (
            epss_val is not None and epss_val >= ACTIVE_EXPLOIT_EPSS_THRESHOLD
        )

        priority = finding.priority
        if actively_exploited:
            priority = ExploitPriority.CRITICAL_EXPLOITED
        elif epss_val is not None and epss_val >= 0.30 and priority is not ExploitPriority.HIGH:
            priority = ExploitPriority.HIGH

        enriched.append(
            finding.model_copy(
                update={
                    "in_cisa_kev": in_kev,
                    "kev_date_added": matched_kev.date_added if matched_kev else None,
                    "kev_due_date": matched_kev.due_date if matched_kev else None,
                    "epss_score": epss_val,
                    "epss_percentile": epss_pct,
                    "is_actively_exploited": actively_exploited,
                    "priority": priority,
                }
            )
        )
    return enriched


__all__ = [
    "ACTIVE_EXPLOIT_EPSS_THRESHOLD",
    "DEFAULT_CISA_KEV_URL",
    "DEFAULT_EPSS_API_URL",
    "DEFAULT_KEV_CACHE_TTL_SECONDS",
    "DEFAULT_OSV_BASE_URL",
    "SecurityFeedError",
    "enrich_with_exploit_intelligence",
    "fetch_cisa_kev_catalog",
    "fetch_epss_scores",
    "query_osv_vulnerabilities",
]
