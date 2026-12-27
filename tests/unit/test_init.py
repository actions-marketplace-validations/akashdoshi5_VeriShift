"""Unit tests for `verishift init` and `verishift.core.initializer`."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from verishift.cli import app
from verishift.core.config import DEFAULT_CONFIG_FILENAME, load_config
from verishift.core.initializer import FileAction, initialize_repository, scan_repository

runner = CliRunner()


class TestVeriShiftInitCLI:
    """End-to-end CLI tests for `verishift init`."""

    def test_init_scans_python_repo_and_drafts_valid_files(self, tmp_path: Path) -> None:
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "acme-service"\n'
            'dependencies = ["fastapi>=0.115", "pydantic>=2.0"]\n',
            encoding="utf-8",
        )
        (tmp_path / "requirements.txt").write_text(
            "# comment\nhttpx==0.28.0\n-r base.txt\n",
            encoding="utf-8",
        )
        (tmp_path / "Dockerfile").write_text("FROM python:3.11-slim\n", encoding="utf-8")
        (tmp_path / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        (tmp_path / "db").mkdir()
        (tmp_path / "db" / "schema.sql").write_text(
            "CREATE TABLE users (id INT);\n",
            encoding="utf-8",
        )
        workflows = tmp_path / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text("name: CI\n", encoding="utf-8")

        result = runner.invoke(app, ["init", str(tmp_path)])

        assert result.exit_code == 0
        assert "Initialized VeriShift for 'acme-service'" in result.stdout
        assert "[created] docs/DOMAIN.md" in result.stdout
        assert "[created] docs/ARCHITECTURE_AND_DATA.md" in result.stdout
        assert f"[created] {DEFAULT_CONFIG_FILENAME}" in result.stdout

        domain_md = (tmp_path / "docs" / "DOMAIN.md").read_text(encoding="utf-8")
        assert "[HUMAN INPUT NEEDED]" in domain_md
        assert "Business Purpose" in domain_md
        assert "Non-Negotiable Business Rules" in domain_md
        assert "Data Constraints" in domain_md
        assert "RUNTIME_CONSTRAINTS" in domain_md

        arch_md = (tmp_path / "docs" / "ARCHITECTURE_AND_DATA.md").read_text(encoding="utf-8")
        assert "acme-service" in arch_md
        assert "Python" in arch_md
        assert "Docker" in arch_md
        assert "SQL Database" in arch_md
        assert "`fastapi`" in arch_md
        assert "`pydantic`" in arch_md
        assert "`httpx`" in arch_md
        assert "`db/schema.sql`" in arch_md
        assert "`.github/workflows/ci.yml`" in arch_md

        cfg = load_config(tmp_path / DEFAULT_CONFIG_FILENAME)
        assert cfg.project_name == "acme-service"
        assert cfg.docs_paths == [
            "docs/DOMAIN.md",
            "docs/ARCHITECTURE_AND_DATA.md",
            "AGENTS.md",
        ]

    def test_init_scans_node_maven_and_gradle_repo(self, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text(
            '{"name": "web-portal", "dependencies": {"react": "^19.0.0"}, '
            '"devDependencies": {"typescript": "^5.7.0"}}',
            encoding="utf-8",
        )
        (tmp_path / "pom.xml").write_text(
            "<project xmlns='http://maven.apache.org/POM/4.0.0'>"
            "<artifactId>legacy-api</artifactId>"
            "<dependencies><dependency>"
            "<groupId>org.springframework.boot</groupId>"
            "<artifactId>spring-boot-starter-web</artifactId>"
            "</dependency></dependencies></project>",
            encoding="utf-8",
        )
        (tmp_path / "build.gradle").write_text("plugins { id 'java' }\n", encoding="utf-8")

        result = runner.invoke(app, ["init", str(tmp_path)])
        assert result.exit_code == 0

        arch_md = (tmp_path / "docs" / "ARCHITECTURE_AND_DATA.md").read_text(encoding="utf-8")
        assert "Node.js / JavaScript" in arch_md
        assert "Java (Maven)" in arch_md
        assert "Java / Kotlin (Gradle)" in arch_md
        assert "`react`" in arch_md
        assert "`typescript`" in arch_md
        assert "`org.springframework.boot:spring-boot-starter-web`" in arch_md

        cfg = load_config(tmp_path / DEFAULT_CONFIG_FILENAME)
        # AGENTS.md does not exist in this repo so it is omitted from docs_paths
        assert cfg.docs_paths == ["docs/DOMAIN.md", "docs/ARCHITECTURE_AND_DATA.md"]

    def test_init_defaults_to_current_working_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(tmp_path)

        result = runner.invoke(app, ["init"])

        assert result.exit_code == 0
        assert (tmp_path / "docs" / "DOMAIN.md").is_file()
        assert (tmp_path / "docs" / "ARCHITECTURE_AND_DATA.md").is_file()
        assert (tmp_path / DEFAULT_CONFIG_FILENAME).is_file()

    def test_init_never_overwrites_existing_files_without_force(self, tmp_path: Path) -> None:
        docs_dir = tmp_path / "docs"
        docs_dir.mkdir()
        existing_domain = docs_dir / "DOMAIN.md"
        existing_domain.write_text("# Custom Hand-Written Domain\n", encoding="utf-8")

        first = initialize_repository(tmp_path, force=False)
        actions_first = {item.path: item.action for item in first.files}
        assert actions_first == {
            "docs/DOMAIN.md": FileAction.SKIPPED,
            "docs/ARCHITECTURE_AND_DATA.md": FileAction.CREATED,
            DEFAULT_CONFIG_FILENAME: FileAction.CREATED,
        }
        assert existing_domain.read_text(encoding="utf-8") == "# Custom Hand-Written Domain\n"

        # Modify .verishift.yml and re-run via CLI without --force -> all 3 skipped
        cfg_file = tmp_path / DEFAULT_CONFIG_FILENAME
        cfg_file.write_text('project_name: "Custom Config"\n', encoding="utf-8")

        second = runner.invoke(app, ["init", str(tmp_path)])
        assert second.exit_code == 0
        assert "[skipped] docs/DOMAIN.md" in second.stdout
        assert "[skipped] docs/ARCHITECTURE_AND_DATA.md" in second.stdout
        assert f"[skipped] {DEFAULT_CONFIG_FILENAME}" in second.stdout
        assert cfg_file.read_text(encoding="utf-8") == 'project_name: "Custom Config"\n'

        # Re-run with --force -> all 3 overwritten
        forced = runner.invoke(app, ["init", str(tmp_path), "--force"])
        assert forced.exit_code == 0
        assert "[overwritten] docs/DOMAIN.md" in forced.stdout
        assert "[overwritten] docs/ARCHITECTURE_AND_DATA.md" in forced.stdout
        assert f"[overwritten] {DEFAULT_CONFIG_FILENAME}" in forced.stdout
        assert "[HUMAN INPUT NEEDED]" in existing_domain.read_text(encoding="utf-8")
        assert load_config(cfg_file).project_name == tmp_path.name

    def test_init_excludes_secrets_and_ignored_directories(self, tmp_path: Path) -> None:
        (tmp_path / ".env").write_text("GEMINI_API_KEY=AIzaSecretValue\n", encoding="utf-8")
        (tmp_path / "server.key").write_text("PRIVATE KEY\n", encoding="utf-8")
        (tmp_path / ".venv" / "lib").mkdir(parents=True)
        (tmp_path / ".venv" / "lib" / "ignored.py").write_text("", encoding="utf-8")
        (tmp_path / "node_modules" / "leftpad").mkdir(parents=True)
        (tmp_path / "node_modules" / "leftpad" / "package.json").write_text(
            '{"name": "leftpad"}',
            encoding="utf-8",
        )

        result = runner.invoke(app, ["init", str(tmp_path)])
        assert result.exit_code == 0

        arch_md = (tmp_path / "docs" / "ARCHITECTURE_AND_DATA.md").read_text(encoding="utf-8")
        assert ".env" not in arch_md
        assert "server.key" not in arch_md
        assert ".venv" not in arch_md
        assert "node_modules" not in arch_md
        assert "leftpad" not in arch_md

    def test_init_project_name_override_and_malformed_manifests(self, tmp_path: Path) -> None:
        (tmp_path / "pyproject.toml").write_text("invalid [ toml", encoding="utf-8")
        (tmp_path / "package.json").write_text("{not json", encoding="utf-8")
        (tmp_path / "pom.xml").write_text("<unclosed>", encoding="utf-8")

        result = runner.invoke(app, ["init", str(tmp_path), "--project-name", "Override App"])
        assert result.exit_code == 0

        cfg = load_config(tmp_path / DEFAULT_CONFIG_FILENAME)
        assert cfg.project_name == "Override App"
        assert "Override App" in (tmp_path / "docs" / "DOMAIN.md").read_text(encoding="utf-8")

    def test_init_missing_target_directory_exits_nonzero(self, tmp_path: Path) -> None:
        missing = tmp_path / "does-not-exist"
        result = runner.invoke(app, ["init", str(missing)])

        assert result.exit_code == 1
        assert "does not exist" in result.output

    def test_scan_repository_empty_directory(self, tmp_path: Path) -> None:
        summary = scan_repository(tmp_path)
        assert summary.project_name == tmp_path.name
        assert summary.detected_stacks == []
        assert summary.manifest_files == []
        assert summary.has_agents_md is False

    def test_scan_ignores_cache_and_log_directories_and_caps_large_dirs(
        self,
        tmp_path: Path,
    ) -> None:
        # Cache and log directories with thousands of noise files must be skipped entirely
        for noisy_dir in ("cache", "cache_alpha", "market_cache", "logs", "archived_logs"):
            d = tmp_path / noisy_dir
            d.mkdir()
            (d / "noise.json").write_text("{}", encoding="utf-8")

        # Large non-cache directory must be bounded with a clean truncation marker
        strategies = tmp_path / "live_strategies"
        strategies.mkdir()
        for idx in range(35):
            (strategies / f"strategy_{idx:02d}.py").write_text("", encoding="utf-8")

        summary = scan_repository(tmp_path)
        tree_text = "\n".join(summary.directory_tree)

        for noisy_dir in ("cache/", "cache_alpha/", "market_cache/", "logs/", "archived_logs/"):
            assert noisy_dir not in tree_text
        assert "live_strategies/" in tree_text
        assert "... (15 more entries)" in tree_text
        assert len(summary.directory_tree) <= 120
