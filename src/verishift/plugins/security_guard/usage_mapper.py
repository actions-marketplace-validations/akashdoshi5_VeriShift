"""Code usage reachability mapping, signature diff hooks, and 0–100% Upgrade Confidence Score."""

from __future__ import annotations

import ast
import fnmatch
import re
from collections.abc import Sequence
from pathlib import Path

from verishift.plugins.security_guard.models import (
    CodeUsageMatch,
    Dependency,
    Ecosystem,
    SignatureDiffFinding,
    VulnerabilityFinding,
)
from verishift.plugins.security_guard.parsers import CommandRunner

_IGNORED_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "venv_new",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "target",
        "cache",
        "caches",
        "logs",
        "archived_logs",
    }
)
_IGNORED_SCAN_GLOBS: tuple[str, ...] = ("cache_*", "*_cache", "*_logs", "venv_*", "*.egg-info")

_PYPI_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "python-dateutil": ("dateutil",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "upstox-python-sdk": ("upstox_client",),
    "websocket-client": ("websocket",),
    "python-dotenv": ("dotenv",),
    "pyjwt": ("jwt",),
    "protobuf": ("google.protobuf",),
}

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+[^\n'"]{1,200}?\s+from\s+|import\s*\(\s*|require\s*\(\s*)['"]([^'"]+)['"]"""
)
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;")
_GO_IMPORT_RE = re.compile(r'^\s*(?:import\s+)?(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"')
_RUST_USE_RE = re.compile(r"^\s*(?:pub\s+)?(?:use|extern\s+crate)\s+([A-Za-z0-9_]+)")
_SEMVER_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_JAPICMP_LINE_RE = re.compile(
    r"^\s*(REMOVED|MODIFIED|INCOMPATIBLE|DEPRECATED)\s*[:|]\s*([^\s:]+)(.*)$",
    re.IGNORECASE,
)

_MAX_MATCHES_PER_PACKAGE = 20


def _is_ignored_dir(name: str) -> bool:
    lowered = name.lower()
    if lowered in _IGNORED_SCAN_DIRS:
        return True
    return any(fnmatch.fnmatch(lowered, pat) for pat in _IGNORED_SCAN_GLOBS)


def _iter_source_files(repo_path: Path, extensions: frozenset[str]) -> list[Path]:
    """Walk `repo_path` collecting source files matching `extensions` while skipping noise dirs."""
    resolved = repo_path.resolve()
    files: list[Path] = []

    def _walk(current: Path) -> None:
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            if entry.is_dir():
                if _is_ignored_dir(entry.name) or entry.name.startswith("."):
                    continue
                _walk(entry)
            elif entry.suffix.lower() in extensions and not entry.name.lower().endswith(
                (".min.js", ".min.mjs", ".min.cjs")
            ):
                files.append(entry)

    _walk(resolved)
    return files


def _python_module_names_for_package(package_name: str) -> set[str]:
    lowered = package_name.strip().lower()
    names = {lowered.replace("-", "_")}
    if lowered in _PYPI_IMPORT_ALIASES:
        names.update(_PYPI_IMPORT_ALIASES[lowered])
    return names


def _java_prefixes_for_maven_coord(coord: str) -> set[str]:
    """Derive Java import package prefixes from a Maven `groupId:artifactId` coordinate."""
    parts = coord.split(":", 1)
    group_id = parts[0].strip()
    prefixes: set[str] = set()
    if group_id:
        prefixes.add(group_id)
        if len(parts) > 1:
            artifact = parts[1].strip().replace("-", ".")
            prefixes.add(f"{group_id}.{artifact}")
    return prefixes


def _scan_python_usage(
    repo_path: Path,
    py_deps: Sequence[Dependency],
) -> dict[str, list[CodeUsageMatch]]:
    """Use Python's `ast` module to map real imports of vulnerable PyPI packages."""
    if not py_deps:
        return {}

    module_to_pkgs: dict[str, list[str]] = {}
    for dep in py_deps:
        for mod in _python_module_names_for_package(dep.name):
            module_to_pkgs.setdefault(mod.lower(), []).append(dep.name)

    resolved_root = repo_path.resolve()
    matches_by_pkg: dict[str, list[CodeUsageMatch]] = {dep.name: [] for dep in py_deps}

    for py_file in _iter_source_files(resolved_root, frozenset({".py"})):
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            continue

        lines = source.splitlines()
        rel_path = py_file.relative_to(resolved_root).as_posix()

        for node in ast.walk(tree):
            candidates: list[tuple[str, int]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    candidates.append((alias.name, node.lineno))
            elif isinstance(node, ast.ImportFrom) and node.module:
                candidates.append((node.module, node.lineno))

            for mod_name, lineno in candidates:
                top_mod = mod_name.split(".", 1)[0].lower()
                matched_pkgs = module_to_pkgs.get(mod_name.lower()) or module_to_pkgs.get(top_mod)
                if not matched_pkgs:
                    continue
                snippet = lines[lineno - 1].strip()[:120] if 0 < lineno <= len(lines) else ""
                for pkg_name in matched_pkgs:
                    bucket = matches_by_pkg[pkg_name]
                    if len(bucket) < _MAX_MATCHES_PER_PACKAGE:
                        bucket.append(
                            CodeUsageMatch(
                                file_path=rel_path,
                                line_number=lineno,
                                symbol=mod_name,
                                snippet=snippet,
                            )
                        )
    return matches_by_pkg


def _scan_js_ts_usage(
    repo_path: Path,
    npm_deps: Sequence[Dependency],
) -> dict[str, list[CodeUsageMatch]]:
    """Scan JS/TS files for ES `import` and CommonJS `require` references to npm packages."""
    if not npm_deps:
        return {}

    dep_names = {dep.name.lower(): dep.name for dep in npm_deps}
    resolved_root = repo_path.resolve()
    matches_by_pkg: dict[str, list[CodeUsageMatch]] = {dep.name: [] for dep in npm_deps}
    js_exts = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})

    for js_file in _iter_source_files(resolved_root, js_exts):
        try:
            lines = js_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel_path = js_file.relative_to(resolved_root).as_posix()
        for lineno, line in enumerate(lines, start=1):
            for match in _JS_IMPORT_RE.finditer(line):
                specifier = match.group(1).strip()
                if specifier.startswith("."):
                    continue
                if specifier.startswith("@"):
                    parts = specifier.split("/")
                    pkg_root = "/".join(parts[:2]).lower() if len(parts) >= 2 else specifier.lower()
                else:
                    pkg_root = specifier.split("/", 1)[0].lower()
                canonical = dep_names.get(pkg_root)
                if canonical is None:
                    continue
                bucket = matches_by_pkg[canonical]
                if len(bucket) < _MAX_MATCHES_PER_PACKAGE:
                    bucket.append(
                        CodeUsageMatch(
                            file_path=rel_path,
                            line_number=lineno,
                            symbol=specifier,
                            snippet=line.strip()[:120],
                        )
                    )
    return matches_by_pkg


def _scan_java_usage(
    repo_path: Path,
    maven_deps: Sequence[Dependency],
    *,
    jdeps_runner: CommandRunner | None = None,
) -> dict[str, list[CodeUsageMatch]]:
    """Scan Java source imports (plus optional `jdeps` bytecode hook) for Maven dependencies."""
    if not maven_deps:
        return {}

    prefix_map = {dep.name: _java_prefixes_for_maven_coord(dep.name) for dep in maven_deps}
    resolved_root = repo_path.resolve()
    matches_by_pkg: dict[str, list[CodeUsageMatch]] = {dep.name: [] for dep in maven_deps}

    for java_file in _iter_source_files(resolved_root, frozenset({".java"})):
        try:
            lines = java_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel_path = java_file.relative_to(resolved_root).as_posix()
        for lineno, line in enumerate(lines, start=1):
            match = _JAVA_IMPORT_RE.match(line)
            if not match:
                continue
            imported = match.group(1)
            for coord, prefixes in prefix_map.items():
                if any(imported == p or imported.startswith(f"{p}.") for p in prefixes):
                    bucket = matches_by_pkg[coord]
                    if len(bucket) < _MAX_MATCHES_PER_PACKAGE:
                        bucket.append(
                            CodeUsageMatch(
                                file_path=rel_path,
                                line_number=lineno,
                                symbol=imported,
                                snippet=line.strip()[:120],
                            )
                        )

    if jdeps_runner is not None:
        rc, stdout, _ = jdeps_runner(["jdeps", "-summary", "target/classes"], resolved_root)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                if "->" not in line:
                    continue
                target_pkg = line.split("->", 1)[1].strip().split()[0]
                for coord, prefixes in prefix_map.items():
                    if any(target_pkg == p or target_pkg.startswith(f"{p}.") for p in prefixes):
                        bucket = matches_by_pkg[coord]
                        if len(bucket) < _MAX_MATCHES_PER_PACKAGE:
                            bucket.append(
                                CodeUsageMatch(
                                    file_path="target/classes (jdeps)",
                                    line_number=1,
                                    symbol=target_pkg,
                                    snippet=line.strip()[:120],
                                )
                            )
    return matches_by_pkg


def _scan_go_usage(
    repo_path: Path,
    go_deps: Sequence[Dependency],
) -> dict[str, list[CodeUsageMatch]]:
    """Scan Go source files for imports matching Go module dependencies."""
    if not go_deps:
        return {}
    resolved_root = repo_path.resolve()
    matches_by_pkg: dict[str, list[CodeUsageMatch]] = {dep.name: [] for dep in go_deps}

    for go_file in _iter_source_files(resolved_root, frozenset({".go"})):
        try:
            lines = go_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel_path = go_file.relative_to(resolved_root).as_posix()
        for lineno, line in enumerate(lines, start=1):
            match = _GO_IMPORT_RE.match(line)
            if not match:
                continue
            imported = match.group(1).strip()
            for dep in go_deps:
                if imported == dep.name or imported.startswith(f"{dep.name}/"):
                    bucket = matches_by_pkg[dep.name]
                    if len(bucket) < _MAX_MATCHES_PER_PACKAGE:
                        bucket.append(
                            CodeUsageMatch(
                                file_path=rel_path,
                                line_number=lineno,
                                symbol=imported,
                                snippet=line.strip()[:120],
                            )
                        )
    return matches_by_pkg


def _scan_rust_usage(
    repo_path: Path,
    rust_deps: Sequence[Dependency],
) -> dict[str, list[CodeUsageMatch]]:
    """Scan Rust source files for `use` / `extern crate` references to Cargo crates."""
    if not rust_deps:
        return {}
    crate_to_pkg = {dep.name.replace("-", "_").lower(): dep.name for dep in rust_deps}
    resolved_root = repo_path.resolve()
    matches_by_pkg: dict[str, list[CodeUsageMatch]] = {dep.name: [] for dep in rust_deps}

    for rs_file in _iter_source_files(resolved_root, frozenset({".rs"})):
        try:
            lines = rs_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel_path = rs_file.relative_to(resolved_root).as_posix()
        for lineno, line in enumerate(lines, start=1):
            match = _RUST_USE_RE.match(line)
            if not match:
                continue
            crate_ident = match.group(1).lower()
            pkg_name = crate_to_pkg.get(crate_ident)
            if pkg_name is None:
                continue
            bucket = matches_by_pkg[pkg_name]
            if len(bucket) < _MAX_MATCHES_PER_PACKAGE:
                bucket.append(
                    CodeUsageMatch(
                        file_path=rel_path,
                        line_number=lineno,
                        symbol=match.group(1),
                        snippet=line.strip()[:120],
                    )
                )
    return matches_by_pkg


def scan_code_usage(
    repo_path: Path,
    dependencies: Sequence[Dependency],
    *,
    jdeps_runner: CommandRunner | None = None,
) -> dict[str, list[CodeUsageMatch]]:
    """Map actual source-code usage across Python, JS/TS, Java, Go, and Rust."""
    py_deps = [d for d in dependencies if d.ecosystem is Ecosystem.PYPI]
    npm_deps = [d for d in dependencies if d.ecosystem is Ecosystem.NPM]
    maven_deps = [d for d in dependencies if d.ecosystem is Ecosystem.MAVEN]
    go_deps = [d for d in dependencies if d.ecosystem is Ecosystem.GO]
    rust_deps = [d for d in dependencies if d.ecosystem is Ecosystem.CRATES_IO]

    combined: dict[str, list[CodeUsageMatch]] = {}
    combined.update(_scan_python_usage(repo_path, py_deps))
    combined.update(_scan_js_ts_usage(repo_path, npm_deps))
    combined.update(_scan_java_usage(repo_path, maven_deps, jdeps_runner=jdeps_runner))
    combined.update(_scan_go_usage(repo_path, go_deps))
    combined.update(_scan_rust_usage(repo_path, rust_deps))
    return combined


def parse_japicmp_output(output: str) -> list[SignatureDiffFinding]:
    """Parse breaking signature diff findings from `japicmp` CLI output."""
    findings: list[SignatureDiffFinding] = []
    for line in output.splitlines():
        match = _JAPICMP_LINE_RE.match(line)
        if not match:
            continue
        change_type = match.group(1).lower()
        symbol = match.group(2).strip()
        detail = match.group(3).strip(" :-|")
        findings.append(
            SignatureDiffFinding(
                symbol=symbol,
                change_type=change_type,
                detail=detail,
            )
        )
    return findings


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.search(version)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def classify_semver_jump(installed: str, fixed: str | None) -> str:
    """Classify upgrade jump between `installed` and `fixed` (`patch`/`minor`/`major`/`unknown`)."""
    if not fixed:
        return "no_fix"
    cur = _parse_semver(installed)
    nxt = _parse_semver(fixed)
    if cur is None or nxt is None:
        return "unknown"
    if nxt[0] != cur[0]:
        return "major"
    if nxt[1] != cur[1]:
        return "minor"
    return "patch"


def compute_upgrade_confidence(
    finding: VulnerabilityFinding,
    *,
    usage_matches: Sequence[CodeUsageMatch],
    breaking_changes: Sequence[SignatureDiffFinding] = (),
) -> tuple[int, list[str], str]:
    """Compute a transparent 0–100% Upgrade Confidence Score and concrete recommendation."""
    factors: list[str] = []

    if not finding.min_fixed_version:
        factors.append("No fixed version published yet in OSV.dev (-85%)")
        score = 15
        if usage_matches:
            factors.append(
                f"Package is directly referenced in {len(usage_matches)} code location(s)"
            )
        action = (
            f"Mitigate or replace `{finding.package_name}` ({finding.installed_version}): "
            "no fixed version is published yet."
        )
        return score, factors, action

    score = 100
    jump = classify_semver_jump(finding.installed_version, finding.min_fixed_version)
    if jump == "patch":
        factors.append("Patch version upgrade (backward-compatible, -0%)")
    elif jump == "minor":
        score -= 10
        factors.append("Minor version upgrade (-10%)")
    elif jump == "major":
        score -= 35
        factors.append("Major version bump carries breaking-change risk (-35%)")
    else:
        score -= 20
        factors.append("Non-standard version jump (-20%)")

    unique_files = {m.file_path for m in usage_matches}
    used_symbols = {m.symbol.lower() for m in usage_matches}
    if not unique_files:
        factors.append("No direct source imports found (transitive/isolated blast radius)")
    elif len(unique_files) <= 3:
        score -= 5
        factors.append(f"Directly imported in {len(unique_files)} file(s) (-5%)")
    else:
        score -= 15
        factors.append(f"Widely imported across {len(unique_files)} files (-15%)")

    for diff in breaking_changes:
        change = diff.change_type.lower()
        symbol_used = any(
            diff.symbol.lower() in sym or sym in diff.symbol.lower() for sym in used_symbols
        )
        if change in {"removed", "incompatible", "modified"}:
            penalty = 25 if symbol_used else 15
            score -= penalty
            impact_label = "directly used symbol" if symbol_used else "API signature"
            factors.append(f"Breaking {change} {impact_label} `{diff.symbol}` (-{penalty}%)")
        elif change == "deprecated":
            score -= 5
            factors.append(f"Deprecated symbol `{diff.symbol}` (-5%)")

    clamped = max(0, min(100, score))

    urgency_prefix = ""
    if finding.in_cisa_kev:
        urgency_prefix = "URGENT [CISA KEV — Actively Exploited]: "
    elif finding.is_actively_exploited and finding.epss_score is not None:
        urgency_prefix = f"URGENT [EPSS {finding.epss_score:.0%} — High Exploit Probability]: "

    action = (
        f"{urgency_prefix}Upgrade `{finding.package_name}` from `{finding.installed_version}` "
        f"to `{finding.min_fixed_version}` ({clamped}% upgrade confidence)."
    )
    return clamped, factors, action


__all__ = [
    "classify_semver_jump",
    "compute_upgrade_confidence",
    "parse_japicmp_output",
    "scan_code_usage",
]
