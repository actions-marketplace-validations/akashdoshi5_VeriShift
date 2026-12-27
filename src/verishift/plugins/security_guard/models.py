"""Pydantic v2 schemas for the isolated `security_guard` plugin."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Ecosystem(StrEnum):
    """Supported package ecosystems for OSV.dev vulnerability lookups."""

    PYPI = "PyPI"
    NPM = "npm"
    MAVEN = "Maven"
    GO = "Go"
    CRATES_IO = "crates.io"


class SecurityScanStatus(StrEnum):
    """High-level execution outcome of a `security_guard` scan."""

    COMPLETED = "completed"
    SKIPPED = "skipped"


class ExploitPriority(StrEnum):
    """Risk priority tier highlighting actively exploited market vulnerabilities first."""

    CRITICAL_EXPLOITED = "critical_exploited"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Dependency(BaseModel):
    """A single resolved package dependency discovered from a project manifest/lockfile."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    ecosystem: Ecosystem
    source_file: str = Field(min_length=1)
    is_direct: bool = True


class CodeUsageMatch(BaseModel):
    """A concrete reference to a vulnerable package found in repository source code."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(min_length=1)
    line_number: int = Field(ge=1)
    symbol: str = Field(min_length=1)
    snippet: str = ""


class SignatureDiffFinding(BaseModel):
    """Breaking or incompatible API signature change between installed and fixed versions."""

    model_config = ConfigDict(extra="forbid")

    symbol: str = Field(min_length=1)
    change_type: str = Field(min_length=1)
    detail: str = ""


class KEVEntry(BaseModel):
    """CISA Known Exploited Vulnerabilities (KEV) catalog metadata for a CVE."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(min_length=1)
    date_added: str | None = None
    due_date: str | None = None
    known_ransomware_use: str | None = None


class EPSSScore(BaseModel):
    """FIRST.org Exploit Prediction Scoring System (EPSS) probability metadata."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(min_length=1)
    epss: float = Field(ge=0.0, le=1.0)
    percentile: float = Field(ge=0.0, le=1.0)


class VulnerabilityFinding(BaseModel):
    """Enriched vulnerability finding combining OSV.dev, CISA KEV, EPSS, and code reachability."""

    model_config = ConfigDict(extra="forbid")

    vuln_id: str = Field(min_length=1)
    cve_ids: list[str] = Field(default_factory=list)
    package_name: str = Field(min_length=1)
    ecosystem: Ecosystem
    installed_version: str = Field(min_length=1)
    min_fixed_version: str | None = None
    source_file: str = Field(min_length=1)
    summary: str = ""
    severity: str = "UNKNOWN"
    in_cisa_kev: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    is_actively_exploited: bool = False
    priority: ExploitPriority = ExploitPriority.MEDIUM
    is_used_in_code: bool = False
    usage_locations: list[CodeUsageMatch] = Field(default_factory=list)
    breaking_changes: list[SignatureDiffFinding] = Field(default_factory=list)
    upgrade_confidence_pct: int = Field(default=50, ge=0, le=100)
    confidence_factors: list[str] = Field(default_factory=list)
    recommended_action: str = ""


class SecurityScanReport(BaseModel):
    """Structured report returned by `run_security_scan` (CLI & MCP Server)."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    status: SecurityScanStatus
    scanned_manifests: list[str] = Field(default_factory=list)
    total_dependencies: int = Field(default=0, ge=0)
    findings: list[VulnerabilityFinding] = Field(default_factory=list)
    actively_exploited_count: int = Field(default=0, ge=0)
    kev_checked: bool = False
    epss_checked: bool = False
    summary: str = ""
    warnings: list[str] = Field(default_factory=list)


__all__ = [
    "CodeUsageMatch",
    "Dependency",
    "EPSSScore",
    "Ecosystem",
    "ExploitPriority",
    "KEVEntry",
    "SecurityScanReport",
    "SecurityScanStatus",
    "SignatureDiffFinding",
    "VulnerabilityFinding",
]
