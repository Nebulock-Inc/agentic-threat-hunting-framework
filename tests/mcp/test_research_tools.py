"""Tests for MCP research result fidelity."""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

pytest.importorskip("mcp", reason="MCP optional dependency not installed")

from athf.mcp.server import create_server


def _call_tool(server, tool_name, arguments=None):
    async def run():
        result = await server.call_tool(tool_name, arguments or {})
        content = result[0] if isinstance(result, tuple) else result
        return json.loads(content[0].text)

    return asyncio.run(run())


def _skill():
    return SimpleNamespace(summary="summary", key_findings=["finding"], sources=[])


def test_partial_research_failure_is_not_persisted_as_complete(tmp_path):
    (tmp_path / ".athfconfig.yaml").write_text("workspace_name: test\n")
    for directory in ("hunts", "research", "investigations"):
        (tmp_path / directory).mkdir()
    server = create_server(str(tmp_path))
    output = SimpleNamespace(
        research_id="R-0001",
        topic="Credential dumping",
        mitre_techniques=["T1003"],
        system_research=_skill(),
        adversary_tradecraft=_skill(),
        telemetry_mapping=_skill(),
        related_work=_skill(),
        synthesis=_skill(),
        recommended_hypothesis="hypothesis",
        data_source_availability={"process_activity": True},
        estimated_hunt_complexity="medium",
        gaps_identified=["gap"],
        total_duration_ms=1000,
        web_searches_performed=0,
        llm_calls=4,
        total_cost_usd=0.0,
    )
    agent_result = SimpleNamespace(
        success=True,
        data=output,
        error=None,
        warnings=["All LLM research skills failed"],
        metadata={"llm_failures": 4},
    )

    with patch(
        "athf.agents.llm.hunt_researcher.HuntResearcherAgent.execute",
        return_value=agent_result,
    ):
        result = _call_tool(server, "athf_research_new", {"topic": output.topic})

    frontmatter = yaml.safe_load((tmp_path / "research" / "R-0001.md").read_text().split("---", 2)[1])
    assert frontmatter["status"] == "completed_with_errors"
    assert frontmatter["llm_failures"] == 4
    assert frontmatter["data_source_availability"] == {"process_activity": True}
    assert result["warnings"] == agent_result.warnings
