"""Unit tests for deterministic dependency bump patching and CLI `implement --package`."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from verishift.cli import app
from verishift.plugins.verifier_pr import (
    DependencyBumpSpec,
    ImplementationResult,
    ImplementationStatus,
    apply_dependency_bump,
)

runner = CliRunner()


def test_dependency_bump_spec_rejects_unsafe_inputs() -> None:
    with pytest.raises(ValidationError):
        DependencyBumpSpec(package="urllib3; rm -rf /", target_version="2.2.2")
    with pytest.raises(ValidationError):
        DependencyBumpSpec(package="urllib3", target_version="2.2.2\nmalicious")


def test_apply_dependency_bump_python_pyproject_and_requirements(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "demo"\ndependencies = [\n'
        '  "urllib3>=2.0.2",\n'
        "  'my_pkg[extra]==1.0.0',\n"
        "]\n",
        encoding="utf-8",
    )
    req = tmp_path / "requirements.txt"
    req.write_text("# comment\nurllib3==2.0.2\nmy-pkg\n", encoding="utf-8")

    mod1 = apply_dependency_bump(
        tmp_path, DependencyBumpSpec(package="urllib3", target_version="2.2.2", ecosystem="PyPI")
    )
    assert mod1 == ["pyproject.toml", "requirements.txt"]
    assert '"urllib3>=2.2.2"' in pyproject.read_text(encoding="utf-8")
    assert "urllib3==2.2.2\n" in req.read_text(encoding="utf-8")

    mod2 = apply_dependency_bump(
        tmp_path, DependencyBumpSpec(package="my-pkg", target_version="1.2.3", ecosystem="PyPI")
    )
    assert mod2 == ["pyproject.toml", "requirements.txt"]
    assert "'my_pkg[extra]==1.2.3'" in pyproject.read_text(encoding="utf-8")
    assert "my-pkg>=1.2.3\n" in req.read_text(encoding="utf-8")


def test_apply_dependency_bump_package_json_preserves_range_prefix(tmp_path: Path) -> None:
    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(
        json.dumps(
            {
                "name": "web-app",
                "dependencies": {"express": "^4.18.2"},
                "devDependencies": {"lodash": "~4.17.20"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    mod = apply_dependency_bump(
        tmp_path, DependencyBumpSpec(package="express", target_version="4.21.1", ecosystem="npm")
    )
    assert mod == ["package.json"]
    data = json.loads(pkg_json.read_text(encoding="utf-8"))
    assert data["dependencies"]["express"] == "^4.21.1"
    assert data["devDependencies"]["lodash"] == "~4.17.20"


def test_apply_dependency_bump_pom_xml_direct_and_property_version(tmp_path: Path) -> None:
    pom = tmp_path / "pom.xml"
    pom.write_text(
        """<project>
  <properties>
    <jackson.version>2.15.0</jackson.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    mod1 = apply_dependency_bump(
        tmp_path,
        DependencyBumpSpec(
            package="org.apache.commons:commons-text",
            target_version="1.12.0",
            ecosystem="Maven",
        ),
    )
    assert mod1 == ["pom.xml"]
    assert "<version>1.12.0</version>" in pom.read_text(encoding="utf-8")

    mod2 = apply_dependency_bump(
        tmp_path,
        DependencyBumpSpec(
            package="com.fasterxml.jackson.core:jackson-databind",
            target_version="2.18.2",
            ecosystem="Maven",
        ),
    )
    assert mod2 == ["pom.xml"]
    assert "<jackson.version>2.18.2</jackson.version>" in pom.read_text(encoding="utf-8")


def test_cli_implement_with_package_bump_runs_verified_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".verishift.yml").write_text(
        'project_name: "Patch Demo"\ndocs_paths:\n  - "README.md"\n',
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# Patch Demo\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("urllib3==2.0.2\n", encoding="utf-8")

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@verishift.dev"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "VeriShift Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo, check=True)

    result = runner.invoke(
        app,
        [
            "implement",
            "CVE-2023-45803",
            "--target-dir",
            str(repo),
            "--package",
            "urllib3",
            "--target-version",
            "2.0.7",
            "--test-cmd",
            (
                "python3 -c 'import pathlib; "
                'assert "2.0.7" in pathlib.Path("requirements.txt").read_text()\''
            ),
            "--lint-cmd",
            "python3 -c 'print(\"lint ok\")'",
            "--output",
            "json",
        ],
    )

    assert result.exit_code == 0, result.output
    report = ImplementationResult.model_validate_json(result.stdout)
    assert report.status is ImplementationStatus.VERIFIED_READY
    assert report.provenance is not None
    assert "requirements.txt" in report.provenance.changed_files
    # Main working tree remains completely untouched because bump ran in an isolated worktree
    assert (repo / "requirements.txt").read_text(encoding="utf-8") == "urllib3==2.0.2\n"


def test_cli_implement_requires_both_package_and_target_version(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["implement", "CVE-2023-45803", "--target-dir", str(tmp_path), "--package", "urllib3"],
    )
    assert result.exit_code == 1
    assert "Both --package and --target-version" in result.output
