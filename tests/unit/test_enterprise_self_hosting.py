"""Unit tests validating Step 11 enterprise self-hosting artifacts (`Dockerfile`, `SECURITY.md`)."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE_PATH = REPO_ROOT / "Dockerfile"
DOCKERIGNORE_PATH = REPO_ROOT / ".dockerignore"
SECURITY_MD_PATH = REPO_ROOT / "SECURITY.md"


def test_dockerfile_follows_hardened_non_root_multistage_practices() -> None:
    assert DOCKERFILE_PATH.is_file()
    content = DOCKERFILE_PATH.read_text(encoding="utf-8")

    # Multi-stage build with isolated non-root runtime user
    assert "AS builder" in content
    assert "AS runtime" in content
    assert "ghcr.io/astral-sh/uv:0.14.0" in content
    assert "USER 10001:10001" in content
    assert "--no-install-recommends" in content
    assert "git" in content
    assert 'ENTRYPOINT ["verishift"]' in content
    assert "PYTHONDONTWRITEBYTECODE=1" in content
    # Must never copy secrets or .env files
    assert ".env" not in content


def test_dockerignore_excludes_secrets_and_build_noise() -> None:
    assert DOCKERIGNORE_PATH.is_file()
    lines = {
        line.strip()
        for line in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    for required in (".git/", ".venv/", ".env", ".env.*", "*.pem", "*.key"):
        assert required in lines


def test_security_md_documents_core_security_controls_and_reporting() -> None:
    assert SECURITY_MD_PATH.is_file()
    content = SECURITY_MD_PATH.read_text(encoding="utf-8")

    assert "Stateless" in content
    assert "core/redactor.py" in content
    assert "host_rules" in content
    assert "SecretStr" in content
    assert "--read-only" in content
    assert "--cap-drop=ALL" in content
    assert "Reporting a Vulnerability" in content
    assert "github.com/akashdoshi5/VeriShift/security/advisories" in content
