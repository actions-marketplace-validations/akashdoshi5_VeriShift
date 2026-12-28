"""Deterministic dependency version-bump patcher for isolated Git worktrees."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from verishift.plugins.verifier_pr.models import LayerResult
from verishift.plugins.verifier_pr.verifier import PatchGenerator

_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_PACKAGE_RE = re.compile(r"^[A-Za-z0-9@._:/-]{1,160}$")


def _normalize_python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


class DependencyBumpSpec(BaseModel):
    """Typed specification for bumping a single dependency inside an isolated worktree."""

    model_config = ConfigDict(extra="forbid")

    package: str = Field(min_length=1, max_length=160)
    target_version: str = Field(min_length=1, max_length=64)
    ecosystem: str | None = None

    @field_validator("package")
    @classmethod
    def _validate_package(cls, value: str) -> str:
        stripped = value.strip()
        if not _SAFE_PACKAGE_RE.match(stripped):
            msg = f"Invalid package name for automated bump: {value!r}"
            raise ValueError(msg)
        return stripped

    @field_validator("target_version")
    @classmethod
    def _validate_target_version(cls, value: str) -> str:
        stripped = value.strip()
        if not _SAFE_VERSION_RE.match(stripped):
            msg = f"Invalid target version for automated bump: {value!r}"
            raise ValueError(msg)
        return stripped


def _patch_pyproject_toml(path: Path, package: str, target_version: str) -> bool:
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8")
    norm_target = _normalize_python_name(package)

    # Match quoted PEP 508 dependency strings inside pyproject.toml arrays, e.g.:
    #   "urllib3>=2.0.2"  or  'httpx[http2]==0.27.0'
    dep_pattern = re.compile(
        r"""(?P<quote>["'])(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]+\])?(?P<spec>\s*(?:==|>=|~=|!=|<=|<|>)\s*[^"';,\s]+)?(?P<rest>[^"']*)(?P=quote)"""
    )
    changed = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal changed
        if _normalize_python_name(match.group("name")) != norm_target:
            return match.group(0)
        quote = match.group("quote")
        name = match.group("name")
        extras = match.group("extras") or ""
        rest = match.group("rest") or ""
        old_spec = (match.group("spec") or "").strip()
        op = "==" if old_spec.startswith("==") else ">="
        new_entry = f"{quote}{name}{extras}{op}{target_version}{rest}{quote}"
        if new_entry != match.group(0):
            changed = True
        return new_entry

    updated = dep_pattern.sub(_replace, original)
    if changed:
        path.write_text(updated, encoding="utf-8")
    return changed


def _patch_requirements_txt(path: Path, package: str, target_version: str) -> bool:
    if not path.is_file():
        return False
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    norm_target = _normalize_python_name(package)
    req_re = re.compile(
        r"^(?P<indent>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]+\])?(?P<op>\s*(?:==|>=|~=|<=|>|<))?(?P<ver>[^;#\r\n]*)(?P<tail>.*)$"
    )
    changed = False
    new_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-r", "--", "-e")):
            new_lines.append(line)
            continue
        match = req_re.match(line.rstrip("\r\n"))
        if not match or _normalize_python_name(match.group("name")) != norm_target:
            new_lines.append(line)
            continue

        newline = "\n" if line.endswith("\n") else ""
        op_raw = (match.group("op") or "").strip()
        op = "==" if op_raw == "==" else ">="
        extras = match.group("extras") or ""
        tail = match.group("tail") or ""
        indent = match.group("indent")
        pkg_name = match.group("name")
        rebuilt = f"{indent}{pkg_name}{extras}{op}{target_version}{tail}{newline}"
        if rebuilt != line:
            changed = True
        new_lines.append(rebuilt)

    if changed:
        path.write_text("".join(new_lines), encoding="utf-8")
    return changed


def _patch_package_json(path: Path, package: str, target_version: str) -> bool:
    if not path.is_file():
        return False
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return False
    if not isinstance(data, dict):
        return False

    changed = False
    for section in (
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ):
        deps = data.get(section)
        if not isinstance(deps, dict) or package not in deps:
            continue
        current = str(deps[package]).strip()
        prefix = ""
        if current.startswith("^"):
            prefix = "^"
        elif current.startswith("~"):
            prefix = "~"
        desired = f"{prefix}{target_version}"
        if deps[package] != desired:
            deps[package] = desired
            changed = True

    if changed:
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return changed


def _patch_pom_xml(path: Path, package: str, target_version: str) -> bool:
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8")
    if ":" in package:
        group_id, artifact_id = package.split(":", 1)
    else:
        group_id, artifact_id = None, package

    dep_block_re = re.compile(r"<dependency\b[^>]*>.*?</dependency>", re.DOTALL)
    changed = False
    prop_to_update: str | None = None

    def _replace_dep(match: re.Match[str]) -> str:
        nonlocal changed, prop_to_update
        block = match.group(0)
        art_m = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
        if not art_m or art_m.group(1) != artifact_id:
            return block
        if group_id is not None:
            grp_m = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", block)
            if not grp_m or grp_m.group(1) != group_id:
                return block
        ver_m = re.search(r"(<version>\s*)([^<\s]+)(\s*</version>)", block)
        if not ver_m:
            return block
        cur_ver = ver_m.group(2)
        prop_m = re.fullmatch(r"\$\{([A-Za-z0-9._-]+)\}", cur_ver)
        if prop_m:
            prop_to_update = prop_m.group(1)
            return block
        if cur_ver != target_version:
            changed = True
            return block[: ver_m.start(2)] + target_version + block[ver_m.end(2) :]
        return block

    updated = dep_block_re.sub(_replace_dep, original)

    if prop_to_update is not None:
        prop_re = re.compile(
            rf"(<{re.escape(prop_to_update)}>\s*)([^<\s]+)(\s*</{re.escape(prop_to_update)}>)"
        )
        prop_match = prop_re.search(updated)
        if prop_match and prop_match.group(2) != target_version:
            updated = updated[: prop_match.start(2)] + target_version + updated[prop_match.end(2) :]
            changed = True

    if changed:
        path.write_text(updated, encoding="utf-8")
    return changed


def apply_dependency_bump(worktree_path: Path, spec: DependencyBumpSpec) -> list[str]:
    """Apply a dependency version bump across supported manifest files in `worktree_path`."""
    eco = (spec.ecosystem or "").strip().lower()
    modified: list[str] = []

    if eco in ("", "pypi", "python"):
        if _patch_pyproject_toml(
            worktree_path / "pyproject.toml", spec.package, spec.target_version
        ):
            modified.append("pyproject.toml")
        if _patch_requirements_txt(
            worktree_path / "requirements.txt", spec.package, spec.target_version
        ):
            modified.append("requirements.txt")

    if eco in ("", "npm", "node", "javascript", "typescript"):
        if _patch_package_json(worktree_path / "package.json", spec.package, spec.target_version):
            modified.append("package.json")

    if eco in ("", "maven", "java"):
        if _patch_pom_xml(worktree_path / "pom.xml", spec.package, spec.target_version):
            modified.append("pom.xml")

    return modified


def build_dependency_bump_patch_generator(spec: DependencyBumpSpec) -> PatchGenerator:
    """Build a `PatchGenerator` callback that bumps `spec.package` to `spec.target_version`."""

    def _generator(
        suggestion_id: str,
        worktree_path: Path,
        attempt_number: int,
        prior_failures: Sequence[LayerResult],
    ) -> str:
        _ = (suggestion_id, prior_failures)
        modified = apply_dependency_bump(worktree_path, spec)
        if not modified:
            return (
                f"Attempt {attempt_number}: no manifest entry matched "
                f"{spec.package} -> {spec.target_version}"
            )
        joined = ", ".join(modified)
        return f"Bumped {spec.package} to {spec.target_version} in {joined}"

    return _generator


__all__ = [
    "DependencyBumpSpec",
    "apply_dependency_bump",
    "build_dependency_bump_patch_generator",
]
