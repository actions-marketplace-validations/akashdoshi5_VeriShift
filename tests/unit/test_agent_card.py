"""Unit tests validating the A2A v1.0 Agent Card manifest (`agent-card.json`)."""

from __future__ import annotations

import json
from pathlib import Path

from verishift import __version__

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_CARD_PATH = REPO_ROOT / "agent-card.json"


def test_agent_card_is_valid_a2a_v1_manifest() -> None:
    assert AGENT_CARD_PATH.is_file()
    data = json.loads(AGENT_CARD_PATH.read_text(encoding="utf-8"))

    assert data["protocolVersion"] == "1.0"
    assert data["name"] == "VeriShift"
    assert data["version"] == __version__
    assert data["license"] == "Apache-2.0"
    assert data["url"] == "https://github.com/akashdoshi5/VeriShift"
    assert "application/json" in data["defaultInputModes"]
    assert "text/markdown" in data["defaultOutputModes"]

    capabilities = data["capabilities"]
    assert isinstance(capabilities["streaming"], bool)
    assert isinstance(capabilities["pushNotifications"], bool)

    skills = data["skills"]
    assert isinstance(skills, list) and len(skills) >= 3
    skill_ids = {skill["id"] for skill in skills}
    assert {"drift_check", "prepare_audit", "trend_audit", "init_docs"}.issubset(skill_ids)

    for skill in skills:
        assert skill["name"]
        assert skill["description"]
        assert skill["tags"]
        assert skill["inputModes"]
        assert skill["outputModes"]
        assert skill["artifacts"]
        assert skill["examples"]

    mcp_interfaces = [i for i in data["interfaces"] if i["type"] == "mcp"]
    assert len(mcp_interfaces) == 1
    assert "sse" not in mcp_interfaces[0]["transports"]
    assert "stdio" in mcp_interfaces[0]["transports"]
