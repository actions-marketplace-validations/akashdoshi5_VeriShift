"""Repository scanner and starter documentation/config generator for `verishift init`."""

from __future__ import annotations

import fnmatch
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from verishift.core.config import DEFAULT_CONFIG_FILENAME

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "venv_new",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".cache",
        "cache",
        "caches",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        "target",
        ".gradle",
        ".next",
        ".nuxt",
        ".idea",
        ".vscode",
        "logs",
        "archived_logs",
        "tmp",
        "temp",
    }
)

IGNORED_DIR_GLOBS: tuple[str, ...] = (
    "cache_*",
    "*_cache",
    "*_logs",
    "venv_*",
    "*.egg-info",
)

DEFAULT_MAX_TREE_ENTRIES_PER_DIR = 20
DEFAULT_MAX_TREE_LINES = 120


def _is_ignored_dir(name: str) -> bool:
    """Return True if a directory name is a cache, log, build, or VCS noise directory."""
    lowered = name.lower()
    if lowered in IGNORED_DIRS:
        return True
    return any(fnmatch.fnmatch(lowered, pattern) for pattern in IGNORED_DIR_GLOBS)


_MANIFEST_TO_STACK: dict[str, str] = {
    "pyproject.toml": "Python",
    "requirements.txt": "Python",
    "setup.py": "Python",
    "uv.lock": "Python (uv)",
    "package.json": "Node.js / JavaScript",
    "tsconfig.json": "TypeScript",
    "pom.xml": "Java (Maven)",
    "build.gradle": "Java / Kotlin (Gradle)",
    "build.gradle.kts": "Java / Kotlin (Gradle)",
    "go.mod": "Go",
    "cargo.toml": "Rust",
    "dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "compose.yml": "Docker Compose",
    "compose.yaml": "Docker Compose",
    "schema.sql": "SQL Database",
    "schema.prisma": "Prisma ORM",
}

_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_MAX_DEPS_PER_SOURCE = 25


class FileAction(StrEnum):
    """Action taken for each generated target file during `verishift init`."""

    CREATED = "created"
    OVERWRITTEN = "overwritten"
    SKIPPED = "skipped"


class FileResult(BaseModel):
    """Outcome for a single file managed by `verishift init`."""

    model_config = ConfigDict(extra="forbid")

    path: str
    action: FileAction


class RepoScanSummary(BaseModel):
    """Structured metadata discovered by scanning a target repository."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    root_path: str
    detected_stacks: list[str] = Field(default_factory=list)
    manifest_files: list[str] = Field(default_factory=list)
    schema_files: list[str] = Field(default_factory=list)
    workflow_files: list[str] = Field(default_factory=list)
    directory_tree: list[str] = Field(default_factory=list)
    dependencies_by_source: dict[str, list[str]] = Field(default_factory=dict)
    has_agents_md: bool = False


class InitResult(BaseModel):
    """Complete result returned by `initialize_repository`."""

    model_config = ConfigDict(extra="forbid")

    scan: RepoScanSummary
    files: list[FileResult] = Field(default_factory=list)


def _parse_pyproject_toml(path: Path) -> tuple[str | None, list[str]]:
    """Extract optional project name and top-level dependency names from `pyproject.toml`."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None, []

    project = data.get("project")
    if not isinstance(project, dict):
        return None, []

    raw_name = project.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None

    deps: list[str] = []
    raw_deps = project.get("dependencies")
    if isinstance(raw_deps, list):
        for item in raw_deps:
            if isinstance(item, str):
                match = _DEP_NAME_RE.match(item)
                if match:
                    deps.append(match.group(1))
    return name, sorted(set(deps))[:_MAX_DEPS_PER_SOURCE]


def _parse_requirements_txt(path: Path) -> list[str]:
    """Extract package names from `requirements.txt`."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    deps: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        match = _DEP_NAME_RE.match(stripped)
        if match:
            deps.append(match.group(1))
    return sorted(set(deps))[:_MAX_DEPS_PER_SOURCE]


def _parse_package_json(path: Path) -> tuple[str | None, list[str]]:
    """Extract optional package name and dependency names from `package.json`."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, []

    if not isinstance(data, dict):
        return None, []

    raw_name = data.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None

    deps: set[str] = set()
    for section in ("dependencies", "devDependencies"):
        mapping = data.get(section)
        if isinstance(mapping, dict):
            deps.update(str(key) for key in mapping)
    return name, sorted(deps)[:_MAX_DEPS_PER_SOURCE]


def _parse_pom_xml(path: Path) -> tuple[str | None, list[str]]:
    """Extract Maven artifactId and dependency coordinates from `pom.xml`."""
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8"))
    except (OSError, ET.ParseError):
        return None, []

    def _local_tag(elem: ET.Element) -> str:
        return elem.tag.rsplit("}", 1)[-1]

    project_name: str | None = None
    for child in root:
        if _local_tag(child) == "artifactId" and child.text and child.text.strip():
            project_name = child.text.strip()
            break

    deps: set[str] = set()
    for elem in root.iter():
        if _local_tag(elem) != "dependency":
            continue
        group_id = ""
        artifact_id = ""
        for child in elem:
            tag = _local_tag(child)
            if tag == "groupId" and child.text:
                group_id = child.text.strip()
            elif tag == "artifactId" and child.text:
                artifact_id = child.text.strip()
        if artifact_id:
            deps.add(f"{group_id}:{artifact_id}" if group_id else artifact_id)

    return project_name, sorted(deps)[:_MAX_DEPS_PER_SOURCE]


def _build_directory_tree(
    root: Path,
    *,
    max_depth: int = 2,
    max_entries_per_dir: int = DEFAULT_MAX_TREE_ENTRIES_PER_DIR,
    max_lines: int = DEFAULT_MAX_TREE_LINES,
) -> list[str]:
    """Render a compact, bounded directory tree excluding caches and hidden noise."""
    lines: list[str] = [f"{root.resolve().name}/"]
    truncated_globally = False

    def _walk(current: Path, depth: int, prefix: str) -> None:
        nonlocal truncated_globally
        if depth > max_depth or truncated_globally:
            return
        try:
            entries = sorted(
                current.iterdir(),
                key=lambda p: (not p.is_dir(), p.name.lower()),
            )
        except OSError:
            return

        filtered: list[Path] = []
        for entry in entries:
            name = entry.name
            if entry.is_dir() and _is_ignored_dir(name):
                continue
            if not entry.is_dir() and name in IGNORED_DIRS:
                continue
            if name.startswith(".") and name not in {".github", ".verishift.yml", ".gitignore"}:
                continue
            if name.startswith(".env") or name.lower().endswith(
                (".pem", ".key", ".tmp", ".log", ".bak", ".backup", ".swp")
            ):
                continue
            filtered.append(entry)

        omitted = max(0, len(filtered) - max_entries_per_dir)
        visible = filtered[:max_entries_per_dir]

        for idx, entry in enumerate(visible):
            if len(lines) >= max_lines - 1:
                truncated_globally = True
                return
            is_last = idx == len(visible) - 1 and omitted == 0
            connector = "└── " if is_last else "├── "
            suffix = "/" if entry.is_dir() else ""
            lines.append(f"{prefix}{connector}{entry.name}{suffix}")
            if entry.is_dir() and depth < max_depth:
                child_prefix = f"{prefix}{'    ' if is_last else '│   '}"
                _walk(entry, depth + 1, child_prefix)

        if omitted > 0 and not truncated_globally:
            if len(lines) >= max_lines - 1:
                truncated_globally = True
                return
            lines.append(f"{prefix}└── ... ({omitted} more entries)")

    _walk(root, 1, "")
    if truncated_globally:
        lines.append("... (directory tree truncated for readability)")
    return lines


def scan_repository(target_dir: Path, *, project_name: str | None = None) -> RepoScanSummary:
    """Scan `target_dir` for layout, build manifests, schemas, workflows, and dependencies."""
    resolved_root = target_dir.resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        msg = f"Target directory does not exist or is not a directory: {target_dir}"
        raise FileNotFoundError(msg)

    stacks: set[str] = set()
    manifest_files: list[str] = []
    schema_files: list[str] = []
    workflow_files: list[str] = []
    dependencies_by_source: dict[str, list[str]] = {}
    inferred_names: list[str] = []

    def _collect(current: Path, depth: int) -> None:
        if depth > 3:
            return
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return

        for entry in entries:
            name = entry.name
            lowered = name.lower()
            if entry.is_dir():
                if _is_ignored_dir(name):
                    continue
                if name.startswith(".") and name != ".github":
                    continue
                _collect(entry, depth + 1)
                continue

            if name.startswith(".env") or lowered.endswith((".pem", ".key")):
                continue

            rel_path = entry.relative_to(resolved_root).as_posix()

            if rel_path.startswith(".github/workflows/") and lowered.endswith((".yml", ".yaml")):
                workflow_files.append(rel_path)

            if lowered in _MANIFEST_TO_STACK or lowered.startswith("dockerfile."):
                manifest_files.append(rel_path)
                stack = _MANIFEST_TO_STACK.get(lowered, "Docker")
                stacks.add(stack)

            if lowered in {"schema.sql", "schema.prisma"} or (
                lowered.endswith(".sql")
                and any(part in {"db", "schema", "migrations"} for part in entry.parts)
            ):
                schema_files.append(rel_path)
                stacks.add("SQL Database" if lowered.endswith(".sql") else "Prisma ORM")

            if lowered == "pyproject.toml":
                parsed_name, deps = _parse_pyproject_toml(entry)
                if parsed_name and depth == 0:
                    inferred_names.append(parsed_name)
                if deps:
                    dependencies_by_source[rel_path] = deps
            elif lowered == "requirements.txt":
                deps = _parse_requirements_txt(entry)
                if deps:
                    dependencies_by_source[rel_path] = deps
            elif lowered == "package.json":
                parsed_name, deps = _parse_package_json(entry)
                if parsed_name and depth == 0:
                    inferred_names.append(parsed_name)
                if deps:
                    dependencies_by_source[rel_path] = deps
            elif lowered == "pom.xml":
                parsed_name, deps = _parse_pom_xml(entry)
                if parsed_name and depth == 0:
                    inferred_names.append(parsed_name)
                if deps:
                    dependencies_by_source[rel_path] = deps

    _collect(resolved_root, 0)

    resolved_name = (
        project_name.strip()
        if project_name and project_name.strip()
        else (inferred_names[0] if inferred_names else resolved_root.name)
    )

    return RepoScanSummary(
        project_name=resolved_name,
        root_path=str(resolved_root),
        detected_stacks=sorted(stacks),
        manifest_files=sorted(set(manifest_files)),
        schema_files=sorted(set(schema_files)),
        workflow_files=sorted(set(workflow_files)),
        directory_tree=_build_directory_tree(resolved_root),
        dependencies_by_source=dependencies_by_source,
        has_agents_md=(resolved_root / "AGENTS.md").is_file(),
    )


def render_domain_md(scan: RepoScanSummary) -> str:
    """Render starter `docs/DOMAIN.md` with clear `[HUMAN INPUT NEEDED]` placeholders."""
    return (
        f"# Domain Specification — {scan.project_name}\n\n"
        "> Auto-drafted by `verishift init`. Replace every `[HUMAN INPUT NEEDED]` section with\n"
        "> authoritative domain facts so VeriShift audits stay aligned with your constraints.\n\n"
        "## 1. Business Purpose & Target Users\n"
        f"- **Core Problem Solved:** [HUMAN INPUT NEEDED] Describe why `{scan.project_name}`\n"
        "  exists and what business outcome it delivers.\n"
        "- **Primary Users / Consumers:** [HUMAN INPUT NEEDED] List end users, internal teams,\n"
        "  or downstream APIs.\n"
        "- **Success Metrics:** [HUMAN INPUT NEEDED] Define KPIs, SLOs, or adoption metrics\n"
        "  that matter most.\n\n"
        "## 2. Non-Negotiable Business Rules\n"
        "- [HUMAN INPUT NEEDED] Document domain invariants that automated refactors or\n"
        "  dependency upgrades must never break.\n"
        "- [HUMAN INPUT NEEDED] List compliance, audit, regulatory, or backward-compatibility\n"
        "  commitments.\n\n"
        "## 3. Data Constraints & Ownership\n"
        "- **Sensitive Data Classification:** [HUMAN INPUT NEEDED] Identify PII, financial,\n"
        "  healthcare, or confidential datasets.\n"
        "- **Schema & Migration Policy:** [HUMAN INPUT NEEDED] Specify whether breaking schema\n"
        "  changes or downtime migrations are permitted.\n"
        "- **Data Retention & Residency:** [HUMAN INPUT NEEDED] Document retention periods and\n"
        "  geographic residency rules.\n\n"
        "## 4. RUNTIME_CONSTRAINTS\n"
        "- **Deployment Target:** [HUMAN INPUT NEEDED] Specify cloud, on-prem, or air-gapped\n"
        "  runtime, container platform, or OS constraints.\n"
        "- **Latency & Throughput Budgets:** [HUMAN INPUT NEEDED] Define p95/p99 latency\n"
        "  targets, batch windows, or concurrency limits.\n"
        "- **Resource & Cost Ceilings:** [HUMAN INPUT NEEDED] Document CPU/memory bounds,\n"
        "  licensing limits, or free-tier requirements.\n"
        "- **External Network Access:** [HUMAN INPUT NEEDED] Note proxy rules, private\n"
        "  registries, or offline execution constraints.\n\n"
        "## 5. Out of Scope / Guardrails\n"
        "- [HUMAN INPUT NEEDED] Explicitly list areas VeriShift should not propose redesigning\n"
        "  (e.g., legacy UI, frozen contracts).\n"
    )


def render_architecture_md(scan: RepoScanSummary) -> str:
    """Render auto-drafted `docs/ARCHITECTURE_AND_DATA.md` from repository scan findings."""
    stacks_block = (
        "\n".join(f"- {stack}" for stack in scan.detected_stacks)
        if scan.detected_stacks
        else "- [HUMAN INPUT NEEDED] No standard build manifests detected automatically."
    )
    manifests_block = (
        "\n".join(f"- `{path}`" for path in scan.manifest_files)
        if scan.manifest_files
        else "- None detected."
    )
    tree_block = "\n".join(scan.directory_tree)

    if scan.dependencies_by_source:
        dep_sections: list[str] = []
        for source, deps in sorted(scan.dependencies_by_source.items()):
            dep_list = ", ".join(f"`{dep}`" for dep in deps)
            dep_sections.append(f"- **`{source}`:** {dep_list}")
        deps_block = "\n".join(dep_sections)
    else:
        deps_block = "- No dependency manifests parsed automatically."

    if scan.schema_files:
        schema_block = "\n".join(f"- `{path}`" for path in scan.schema_files)
    else:
        schema_block = (
            "- [HUMAN INPUT NEEDED] No SQL/Prisma schema files detected; "
            "describe primary datastores and data flows."
        )

    workflows_block = (
        "\n".join(f"- `{path}`" for path in scan.workflow_files)
        if scan.workflow_files
        else "- None detected."
    )

    return f"""# Architecture & Data — {scan.project_name}

> Auto-drafted by `verishift init` from repository structure and build manifests.

## 1. Detected Tech Stack
{stacks_block}

## 2. Repository Layout
```text
{tree_block}
```

## 3. Build & Manifest Files
{manifests_block}

## 4. Key Dependencies
{deps_block}

## 5. Data Stores & Schema Files
{schema_block}

## 6. CI/CD Workflows
{workflows_block}

## 7. System Boundaries & Notes
- [HUMAN INPUT NEEDED] Summarize key services, external integrations, and authentication boundaries.
"""


def render_verishift_yml(scan: RepoScanSummary) -> str:
    """Render a valid starter `.verishift.yml` matching `VeriShiftConfig`."""
    docs = ["docs/DOMAIN.md", "docs/ARCHITECTURE_AND_DATA.md"]
    if scan.has_agents_md:
        docs.append("AGENTS.md")
    docs_yaml = "\n".join(f'  - "{path}"' for path in docs)
    escaped_name = scan.project_name.replace("\\", "\\\\").replace('"', '\\"')

    return f"""project_name: "{escaped_name}"
audience_level: "all" # beginner | intermediate | senior | all
docs_paths:
{docs_yaml}
constraints:
  allow_ui_redesign: false
  allow_schema_changes: false
  budget: "free-only" # free-only | low-cost | enterprise
checks:
  trend_audit: true # Set false to skip Markdown health & trend audits
  drift_gate: true # Set false to skip Git-diff documentation drift warnings
  security_scan: true # Set false to skip security scans & recommendations (e.g. if using Snyk)
  auto_pr: false # Keep false for read-only advisory mode
  disabled_categories: [] # Optional: e.g. ["security", "dx"]
llm:
  provider: "gemini" # gemini | vertex_ai | azure_openai | bedrock | openai | anthropic | ollama
  model: "auto-latest"
  search_grounding: true
host_rules: []
  # Domain-scoped credentials (Renovate pattern) so internal tokens never leak externally:
  # - match_host: "artifactory.internal.company.com"
  #   env_token: "INTERNAL_ARTIFACTORY_TOKEN"
limits:
  max_suggestions_per_run: 3
  snooze_dismissed_days: 90
  max_cost_per_run_usd: 0.50
schedule:
  trend_audit: "0 9 * * 1" # Weekly (Monday 9 AM)
  security_scan: "0 6 * * *" # Daily (6 AM)
output:
  format: "github-issue" # markdown | json | github-issue
  min_score_to_report: 11 # Out of 15
"""


def _write_managed_file(path: Path, content: str, *, force: bool) -> FileAction:
    """Write `content` to `path`, skipping existing files unless `force=True`."""
    existed = path.exists()
    if existed and not force:
        return FileAction.SKIPPED
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return FileAction.OVERWRITTEN if existed else FileAction.CREATED


def initialize_repository(
    target_dir: Path,
    *,
    force: bool = False,
    project_name: str | None = None,
) -> InitResult:
    """Scan `target_dir` and generate starter docs and `.verishift.yml`."""
    scan = scan_repository(target_dir, project_name=project_name)
    resolved_root = target_dir.resolve()

    targets: list[tuple[str, str]] = [
        ("docs/DOMAIN.md", render_domain_md(scan)),
        ("docs/ARCHITECTURE_AND_DATA.md", render_architecture_md(scan)),
        (DEFAULT_CONFIG_FILENAME, render_verishift_yml(scan)),
    ]

    results: list[FileResult] = []
    for rel_path, content in targets:
        action = _write_managed_file(resolved_root / rel_path, content, force=force)
        results.append(FileResult(path=rel_path, action=action))

    return InitResult(scan=scan, files=results)


__all__ = [
    "FileAction",
    "FileResult",
    "IGNORED_DIRS",
    "InitResult",
    "RepoScanSummary",
    "initialize_repository",
    "render_architecture_md",
    "render_domain_md",
    "render_verishift_yml",
    "scan_repository",
]
