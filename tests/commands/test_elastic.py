"""CLI tests for `athf elastic` commands."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from athf.commands.elastic import elastic


def _make_mock_client():
    client = MagicMock()
    client.es_url = "https://proj.es.us-east-1.aws.elastic.cloud"
    client.kibana_url = "https://proj.kb.us-east-1.aws.elastic.cloud"
    client.test_connection.return_value = {
        "cluster_name": "sec-serverless",
        "version": "serverless",
        "build_flavor": "serverless",
        "deployment_type": "Elastic Cloud Serverless",
        "is_serverless": True,
    }
    client.test_kibana_connection.return_value = {
        "connected": True,
        "kibana_url": client.kibana_url,
        "space": "default",
        "rules_total": 124,
    }
    client.list_indices.return_value = {
        "data_streams": [{"name": "logs-endpoint.events.process-default", "timestamp_field": "@timestamp"}],
        "indices": [],
        "aliases": [],
    }
    client.get_fields.return_value = {
        "process.name": {"types": ["keyword"], "searchable": True, "aggregatable": True},
    }
    client.esql.return_value = {
        "columns": [{"name": "process.name", "type": "keyword"}, {"name": "c", "type": "long"}],
        "rows": [{"process.name": "osascript", "c": 3}],
        "row_count": 1,
        "took_ms": 11,
        "is_partial": False,
    }
    client.eql.return_value = {
        "took_ms": 19,
        "timed_out": False,
        "is_partial": False,
        "total": 1,
        "total_relation": "eq",
        "events": [],
        "sequences": [{"join_keys": ["host-1"], "events": [{"@timestamp": "2026-01-01T00:00:00Z"}]}],
    }
    client.search_alerts.return_value = {"total": 1, "count": 1, "alerts": [{"@timestamp": "2026-01-01T00:00:00Z"}]}
    client.list_rules.return_value = {"total": 1, "page": 1, "per_page": 20, "rules": [{"rule_id": "r1", "name": "Rule 1"}]}
    client.list_cases.return_value = {"total": 1, "page": 1, "per_page": 20, "cases": [{"id": "c1", "title": "Case 1"}]}
    client.create_case.return_value = {"id": "c2", "title": "Hunt Finding"}
    client.list_exception_lists.return_value = {
        "total": 1,
        "page": 1,
        "per_page": 20,
        "exception_lists": [{"list_id": "ex1", "name": "Allowlist"}],
    }
    return client


class TestElasticCLI:
    def test_missing_api_key_shows_usage_error(self, monkeypatch):
        monkeypatch.delenv("ELASTIC_API_KEY", raising=False)
        monkeypatch.delenv("ELASTIC_URL", raising=False)
        monkeypatch.delenv("ELASTIC_CLOUD_ID", raising=False)
        runner = CliRunner()
        result = runner.invoke(elastic, ["test"])
        assert result.exit_code != 0
        assert "API key" in result.output

    def test_elastic_test_command(self):
        runner = CliRunner()
        mock_client = _make_mock_client()
        with patch("athf.commands.elastic.get_client", return_value=mock_client):
            result = runner.invoke(elastic, ["test"])
        assert result.exit_code == 0
        assert "Elastic Cloud Serverless" in result.output
        assert "124" in result.output

    def test_elastic_indices_json(self):
        runner = CliRunner()
        mock_client = _make_mock_client()
        with patch("athf.commands.elastic.get_client", return_value=mock_client):
            result = runner.invoke(elastic, ["indices", "logs-*", "--format", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["data_streams"][0]["name"] == "logs-endpoint.events.process-default"

    def test_elastic_fields_json(self):
        runner = CliRunner()
        mock_client = _make_mock_client()
        with patch("athf.commands.elastic.get_client", return_value=mock_client):
            result = runner.invoke(elastic, ["fields", "logs-endpoint.events.process-*", "--format", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert "process.name" in data

    def test_elastic_esql_injects_limit_only_when_missing(self):
        runner = CliRunner()
        mock_client = _make_mock_client()
        with patch("athf.commands.elastic.get_client", return_value=mock_client):
            res1 = runner.invoke(elastic, ["esql", "FROM logs-*", "--limit", "50", "--from", "now-7d"])
            assert res1.exit_code == 0
            sent_q1 = mock_client.esql.call_args.args[0]
            assert "| LIMIT 50" in sent_q1

            res2 = runner.invoke(elastic, ["search", "FROM logs-* | LIMIT 10", "--limit", "50"])
            assert res2.exit_code == 0
            sent_q2 = mock_client.esql.call_args.args[0]
            assert sent_q2.endswith("| LIMIT 10")

    def test_elastic_eql_command(self):
        runner = CliRunner()
        mock_client = _make_mock_client()
        with patch("athf.commands.elastic.get_client", return_value=mock_client):
            result = runner.invoke(
                elastic,
                ["eql", "logs-endpoint.events.*", 'process where process.name == "osascript"', "--format", "json"],
            )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["total"] == 1

    def test_elastic_siem_subcommands(self):
        runner = CliRunner()
        mock_client = _make_mock_client()
        with patch("athf.commands.elastic.get_client", return_value=mock_client):
            assert runner.invoke(elastic, ["alerts", "--status", "open", "--format", "json"]).exit_code == 0
            assert runner.invoke(elastic, ["rules", "--format", "json"]).exit_code == 0
            assert runner.invoke(elastic, ["cases", "--format", "json"]).exit_code == 0
            assert runner.invoke(
                elastic,
                ["case-create", "--title", "Hunt Finding", "--description", "Evidence"],
            ).exit_code == 0
            assert runner.invoke(elastic, ["exceptions", "--format", "json"]).exit_code == 0
