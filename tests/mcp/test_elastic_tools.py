"""Tests for Elastic MCP tools registered on the ATHF MCP server."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock, patch

import pytest

mcp_mod = pytest.importorskip("mcp")

from athf.mcp.server import create_server, reset_server  # noqa: E402


@pytest.fixture(autouse=True)
def _reset():
    reset_server()
    yield
    reset_server()


def _mock_elastic_client():
    client = MagicMock()
    client.kibana_url = "https://proj.kb.us-east-1.aws.elastic.cloud"
    client.test_connection.return_value = {"deployment_type": "Elastic Cloud Serverless", "is_serverless": True}
    client.test_kibana_connection.return_value = {"connected": True, "rules_total": 42}
    client.list_indices.return_value = {"data_streams": [{"name": "logs-endpoint.events.process-default"}], "indices": [], "aliases": []}
    client.get_fields.return_value = {"process.name": {"types": ["keyword"], "searchable": True, "aggregatable": True}}
    client.esql.return_value = {"columns": [], "rows": [{"c": 5}], "row_count": 1, "took_ms": 8, "is_partial": False}
    client.eql.return_value = {"took_ms": 12, "total": 1, "events": [], "sequences": [{"join_keys": ["h1"], "events": []}]}
    client.search_alerts.return_value = {"total": 2, "count": 2, "alerts": []}
    client.list_rules.return_value = {"total": 10, "page": 1, "per_page": 20, "rules": []}
    client.list_cases.return_value = {"total": 1, "page": 1, "per_page": 20, "cases": []}
    client.list_exception_lists.return_value = {"total": 3, "page": 1, "per_page": 20, "exception_lists": []}
    return client


def _call_tool(server, name, args=None):
    async def _run():
        contents, _ = await server.call_tool(name, args or {})
        return json.loads(contents[0].text)

    return asyncio.run(_run())


class TestElasticMCPTools:
    def test_elastic_tools_registered_on_server(self, tmp_path):
        (tmp_path / "hunts").mkdir()
        (tmp_path / ".athfconfig.yaml").write_text("workspace_name: test\nsiem: Elastic Security\n")
        server = create_server(str(tmp_path))
        tool_names = {t.name for t in asyncio.run(server.list_tools())}
        expected = {
            "athf_elastic_test",
            "athf_elastic_indices",
            "athf_elastic_fields",
            "athf_elastic_esql",
            "athf_elastic_eql",
            "athf_elastic_alerts",
            "athf_elastic_rules",
            "athf_elastic_cases",
            "athf_elastic_exceptions",
        }
        assert expected.issubset(tool_names)

    def test_elastic_mcp_tools_invoke_client(self, tmp_path):
        (tmp_path / "hunts").mkdir()
        (tmp_path / ".athfconfig.yaml").write_text("workspace_name: test\nsiem: Elastic Security\n")
        server = create_server(str(tmp_path))
        mock_client = _mock_elastic_client()

        with patch("athf.core.elastic_client.create_client_from_env", return_value=mock_client):
            assert _call_tool(server, "athf_elastic_test")["elasticsearch"]["is_serverless"] is True
            assert _call_tool(server, "athf_elastic_indices", {"pattern": "logs-*"})["data_streams"][0]["name"].startswith("logs-")
            assert _call_tool(server, "athf_elastic_fields", {"target": "logs-*"})["field_count"] == 1
            assert _call_tool(server, "athf_elastic_esql", {"query": "FROM logs-*"})["row_count"] == 1
            assert _call_tool(
                server,
                "athf_elastic_eql",
                {"index": "logs-endpoint.events.*", "query": 'process where process.name == "osascript"'},
            )["total"] == 1
            assert _call_tool(server, "athf_elastic_alerts", {"status": "open"})["total"] == 2
            assert _call_tool(server, "athf_elastic_rules")["total"] == 10
            assert _call_tool(server, "athf_elastic_cases")["total"] == 1
            assert _call_tool(server, "athf_elastic_exceptions")["total"] == 3
