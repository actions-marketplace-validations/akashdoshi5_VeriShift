"""Dependency parsers for Maven, Gradle, npm, Yarn, pnpm, Python, Go, and Rust."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from pathlib import Path

import yaml

from verishift.plugins.security_guard.models import Dependency, Ecosystem

_REQ_PINNED_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:===|==)\s*([^\s;#]+)"
)
_REQ_UNPINNED_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_MVN_TREE_LINE_RE = re.compile(
    r"(?:\+-|\\-)\s*([^:\s]+):([^:\s]+):[^:\s]+:(?:[^:\s]+:)?([^:\s]+):([^:\s]+)"
)
_GRADLE_LOCK_RE = re.compile(r"^([^:\s#]+):([^:\s#]+):([^=\s#]+)=(.+)$")
_GO_SUM_RE = re.compile(r"^([^\s]+)\s+v?([^\s/]+?)(?:/go\.mod)?\s+h1:")
_YARN_HEADER_RE = re.compile(r'^"?(@?[^@\s",:]+)@[^:]+:\s*$')
_YARN_VERSION_RE = re.compile(r'^\s+version(?::\s*|\s+)"?([^"\s]+)"?\s*$')

CommandRunner = Callable[[Sequence[str], Path], tuple[int, str, str]]


def _default_command_runner(cmd: Sequence[str], cwd: Path) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} executable not found"
    return proc.returncode, proc.stdout, proc.stderr


def parse_requirements_txt(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse pinned `==` package versions from a Python `requirements.txt` file."""
    source = rel_source or path.name
    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return deps

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        match = _REQ_PINNED_RE.match(stripped)
        if not match:
            continue
        name = match.group(1)
        version = match.group(2).rstrip(",")
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=name,
                version=version,
                ecosystem=Ecosystem.PYPI,
                source_file=source,
                is_direct=True,
            )
        )
    return deps


def count_unpinned_requirements(path: Path) -> list[str]:
    """Return unpinned package names in `requirements.txt` that cannot be CVE-checked exactly."""
    unpinned: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return unpinned
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")) or _REQ_PINNED_RE.match(stripped):
            continue
        match = _REQ_UNPINNED_RE.match(stripped)
        if match:
            unpinned.append(match.group(1))
    return unpinned


def parse_uv_lock(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse locked PyPI packages from `uv.lock`."""
    source = rel_source or path.name
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []

    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        pkg_source = pkg.get("source")
        if isinstance(pkg_source, dict) and ("editable" in pkg_source or "virtual" in pkg_source):
            continue
        if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
            continue
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=name,
                version=version,
                ecosystem=Ecosystem.PYPI,
                source_file=source,
                is_direct=False,
            )
        )
    return deps


def _extract_npm_name_from_package_key(pkg_key: str) -> str:
    """Extract package name from lockfile v2/v3 `node_modules/...` key."""
    marker = "node_modules/"
    idx = pkg_key.rfind(marker)
    if idx == -1:
        return pkg_key.strip()
    return pkg_key[idx + len(marker) :].strip()


def parse_package_lock_json(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse npm dependencies from `package-lock.json` (lockfileVersion 1, 2, or 3)."""
    source = rel_source or path.name
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []

    if not isinstance(data, dict):
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()

    packages = data.get("packages")
    if isinstance(packages, dict):
        root_entry = packages.get("", {})
        direct_names: set[str] = set()
        if isinstance(root_entry, dict):
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                mapping = root_entry.get(section)
                if isinstance(mapping, dict):
                    direct_names.update(mapping.keys())

        for pkg_key, meta in packages.items():
            if not pkg_key or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if not isinstance(version, str) or not version.strip():
                continue
            name = _extract_npm_name_from_package_key(pkg_key)
            if not name:
                continue
            key = (name.lower(), version)
            if key in seen:
                continue
            seen.add(key)
            deps.append(
                Dependency(
                    name=name,
                    version=version.strip(),
                    ecosystem=Ecosystem.NPM,
                    source_file=source,
                    is_direct=(name in direct_names and pkg_key == f"node_modules/{name}"),
                )
            )
        return deps

    def _walk_v1(mapping: object, *, is_direct: bool) -> None:
        if not isinstance(mapping, dict):
            return
        for name, meta in mapping.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and version.strip():
                key = (name.lower(), version.strip())
                if key not in seen:
                    seen.add(key)
                    deps.append(
                        Dependency(
                            name=name,
                            version=version.strip(),
                            ecosystem=Ecosystem.NPM,
                            source_file=source,
                            is_direct=is_direct,
                        )
                    )
            _walk_v1(meta.get("dependencies"), is_direct=False)

    _walk_v1(data.get("dependencies"), is_direct=True)
    return deps


def parse_yarn_lock(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse npm dependencies from Yarn v1 (classic) and Yarn Berry (`yarn.lock`)."""
    source = rel_source or path.name
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    current_pkg: str | None = None

    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            if not line.strip():
                current_pkg = None
            continue
        if not line[0].isspace():
            header_match = _YARN_HEADER_RE.match(line.strip())
            if header_match:
                candidate = header_match.group(1)
                current_pkg = None if candidate == "__metadata" else candidate
            else:
                current_pkg = None
            continue
        if current_pkg is not None:
            ver_match = _YARN_VERSION_RE.match(line)
            if ver_match:
                version = ver_match.group(1).strip()
                key = (current_pkg.lower(), version)
                if key not in seen:
                    seen.add(key)
                    deps.append(
                        Dependency(
                            name=current_pkg,
                            version=version,
                            ecosystem=Ecosystem.NPM,
                            source_file=source,
                            is_direct=False,
                        )
                    )
                current_pkg = None
    return deps


def _parse_pnpm_package_key(raw_key: str) -> tuple[str, str] | None:
    """Parse pnpm lockfile v6 (`/pkg@1.2.3`, `/@scope/pkg@1.2.3`) or v9 (`pkg@1.2.3`) key."""
    cleaned = raw_key.strip().lstrip("/")
    # Strip peer dependency suffixes like `(react@18.2.0)` or `_peer`
    cleaned = cleaned.split("(", 1)[0]
    if not cleaned:
        return None
    if cleaned.startswith("@"):
        at_idx = cleaned.find("@", 1)
    else:
        at_idx = cleaned.find("@")
    if at_idx <= 0:
        return None
    name = cleaned[:at_idx].strip()
    version = cleaned[at_idx + 1 :].split("_", 1)[0].strip()
    if not name or not version:
        return None
    return name, version


def parse_pnpm_lock(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse npm dependencies from `pnpm-lock.yaml` (v6 and v9 formats)."""
    source = rel_source or path.name
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return []

    if not isinstance(data, dict):
        return []

    packages = data.get("packages")
    if not isinstance(packages, dict):
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for raw_key in packages:
        if not isinstance(raw_key, str):
            continue
        parsed = _parse_pnpm_package_key(raw_key)
        if parsed is None:
            continue
        name, version = parsed
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=name,
                version=version,
                ecosystem=Ecosystem.NPM,
                source_file=source,
                is_direct=False,
            )
        )
    return deps


def parse_go_sum(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse Go module dependencies from `go.sum`."""
    source = rel_source or path.name
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for line in lines:
        match = _GO_SUM_RE.match(line.strip())
        if not match:
            continue
        module_path, version = match.groups()
        key = (module_path.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=module_path,
                version=version,
                ecosystem=Ecosystem.GO,
                source_file=source,
                is_direct=False,
            )
        )
    return deps


def parse_cargo_lock(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse Rust crate dependencies from `Cargo.lock`."""
    source = rel_source or path.name
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []

    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        # Local workspace crates omit `source`
        if not pkg.get("source"):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
            continue
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=name,
                version=version,
                ecosystem=Ecosystem.CRATES_IO,
                source_file=source,
                is_direct=False,
            )
        )
    return deps


def parse_gradle_lockfile(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Parse Maven-ecosystem dependencies from Gradle's `gradle.lockfile`."""
    source = rel_source or path.name
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("empty="):
            continue
        match = _GRADLE_LOCK_RE.match(stripped)
        if not match:
            continue
        group_id, artifact_id, version, configs = match.groups()
        # Skip test-only configurations when no runtime/compile classpath is present
        config_tokens = [c.strip().lower() for c in configs.split(",") if c.strip()]
        if config_tokens and all("test" in c for c in config_tokens):
            continue
        coord = f"{group_id}:{artifact_id}"
        key = (coord.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=coord,
                version=version,
                ecosystem=Ecosystem.MAVEN,
                source_file=source,
                is_direct=False,
            )
        )
    return deps


def parse_mvn_dependency_tree(
    output: str,
    *,
    source_file: str = "pom.xml",
) -> list[Dependency]:
    """Parse Maven `groupId:artifactId` coordinates from `mvn dependency:tree` stdout."""
    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()

    for line in output.splitlines():
        match = _MVN_TREE_LINE_RE.search(line)
        if not match:
            continue
        group_id, artifact_id, version, scope = match.groups()
        if scope == "test":
            continue
        coord = f"{group_id}:{artifact_id}"
        key = (coord.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        prefix = line[: match.start()]
        is_direct = "|  " not in prefix and "   " not in prefix.replace("[INFO] ", "")
        deps.append(
            Dependency(
                name=coord,
                version=version,
                ecosystem=Ecosystem.MAVEN,
                source_file=source_file,
                is_direct=is_direct,
            )
        )
    return deps


def parse_pom_xml_dependencies(path: Path, *, rel_source: str | None = None) -> list[Dependency]:
    """Fallback static `pom.xml` dependency parser resolving `${property}` versions."""
    source = rel_source or path.name
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8"))
    except (OSError, ET.ParseError):
        return []

    def _tag(elem: ET.Element) -> str:
        return elem.tag.rsplit("}", 1)[-1]

    properties: dict[str, str] = {}
    for elem in root.iter():
        if _tag(elem) == "properties":
            for prop in elem:
                if prop.text and prop.text.strip():
                    properties[_tag(prop)] = prop.text.strip()

    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for elem in root.iter():
        if _tag(elem) != "dependency":
            continue
        group_id = ""
        artifact_id = ""
        version = ""
        scope = ""
        for child in elem:
            t = _tag(child)
            text = (child.text or "").strip()
            if t == "groupId":
                group_id = text
            elif t == "artifactId":
                artifact_id = text
            elif t == "version":
                version = text
            elif t == "scope":
                scope = text
        if scope == "test" or not group_id or not artifact_id or not version:
            continue
        if version.startswith("${") and version.endswith("}"):
            prop_name = version[2:-1].strip()
            version = properties.get(prop_name, "")
        if not version or "${" in version:
            continue
        coord = f"{group_id}:{artifact_id}"
        key = (coord.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(
            Dependency(
                name=coord,
                version=version,
                ecosystem=Ecosystem.MAVEN,
                source_file=source,
                is_direct=True,
            )
        )
    return deps


def discover_dependencies(
    repo_path: Path,
    *,
    mvn_runner: CommandRunner | None = None,
) -> tuple[list[Dependency], list[str]]:
    """Discover dependencies across Python, JS/TS, Java/Gradle, Go, and Rust lockfiles."""
    resolved = repo_path.resolve()
    deps: list[Dependency] = []
    manifests: list[str] = []

    simple_parsers: list[tuple[str, Callable[..., list[Dependency]]]] = [
        ("uv.lock", parse_uv_lock),
        ("requirements.txt", parse_requirements_txt),
        ("package-lock.json", parse_package_lock_json),
        ("yarn.lock", parse_yarn_lock),
        ("pnpm-lock.yaml", parse_pnpm_lock),
        ("gradle.lockfile", parse_gradle_lockfile),
        ("go.sum", parse_go_sum),
        ("Cargo.lock", parse_cargo_lock),
    ]

    for filename, parser_fn in simple_parsers:
        candidate = resolved / filename
        if candidate.is_file():
            manifests.append(filename)
            deps.extend(parser_fn(candidate, rel_source=filename))

    pom_xml = resolved / "pom.xml"
    if pom_xml.is_file():
        manifests.append("pom.xml")
        runner = _default_command_runner if mvn_runner is None else mvn_runner
        rc, stdout, _ = runner(["mvn", "dependency:tree", "-B", "-DoutputType=text"], resolved)
        mvn_deps = parse_mvn_dependency_tree(stdout, source_file="pom.xml") if rc == 0 else []
        if mvn_deps:
            deps.extend(mvn_deps)
        else:
            deps.extend(parse_pom_xml_dependencies(pom_xml, rel_source="pom.xml"))

    deduped: list[Dependency] = []
    seen: set[tuple[Ecosystem, str, str]] = set()
    for dep in deps:
        key = (dep.ecosystem, dep.name.lower(), dep.version)
        if key not in seen:
            seen.add(key)
            deduped.append(dep)

    return deduped, manifests


__all__ = [
    "CommandRunner",
    "count_unpinned_requirements",
    "discover_dependencies",
    "parse_cargo_lock",
    "parse_go_sum",
    "parse_gradle_lockfile",
    "parse_mvn_dependency_tree",
    "parse_package_lock_json",
    "parse_pnpm_lock",
    "parse_pom_xml_dependencies",
    "parse_requirements_txt",
    "parse_uv_lock",
    "parse_yarn_lock",
]
