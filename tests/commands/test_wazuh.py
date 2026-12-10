"""Tests for the Wazuh integration (athf.commands.wazuh / athf.core.wazuh_client)."""

from unittest.mock import MagicMock, patch

import pytest

# The Wazuh integration depends on the optional 'requests' extra. The default CI
# `test` job installs only [dev], so skip cleanly there; the [dev,all] job runs these.
pytest.importorskip("requests")

from click.testing import CliRunner  # noqa: E402

from athf.commands.wazuh import wazuh  # noqa: E402
from athf.core.wazuh_client import WazuhClient, create_client_from_env  # noqa: E402


@pytest.mark.unit
class TestWazuhClient:
    """Unit tests for WazuhClient (no network)."""

    def test_host_normalization_adds_scheme_and_port(self):
        client = WazuhClient(host="wazuh.example.com", user="u", password="p")
        assert client.base_url == "https://wazuh.example.com:9200"

    def test_host_normalization_preserves_explicit_host(self):
        client = WazuhClient(host="https://host.internal:9200", user="u", password="p")
        assert client.base_url == "https://host.internal:9200"

    def test_search_builds_bounded_query_string_body(self):
        client = WazuhClient(host="h", user="u", password="p")
        captured = {}

        def fake_request(method, endpoint, params=None, json_body=None, json_response=True):
            captured["method"] = method
            captured["endpoint"] = endpoint
            captured["body"] = json_body
            return {"hits": {"hits": [{"_id": "1", "_index": "wazuh-alerts-x", "_source": {"rule": {"level": 12}}}]}}

        client._request = fake_request  # type: ignore[assignment]
        results = client.search("rule.level:>=12", index="wazuh-alerts-*", earliest_time="now-1h", max_count=5)

        assert captured["method"] == "POST"
        assert captured["endpoint"] == "/wazuh-alerts-*/_search"
        must = captured["body"]["query"]["bool"]["must"]
        assert {"query_string": {"query": "rule.level:>=12"}} in must
        assert {"range": {"@timestamp": {"gte": "now-1h", "lte": "now"}}} in must
        assert captured["body"]["size"] == 5
        assert results[0]["_id"] == "1"
        assert results[0]["rule"]["level"] == 12

    def test_search_empty_query_uses_match_all(self):
        client = WazuhClient(host="h", user="u", password="p")
        captured = {}

        def fake_request(method, endpoint, params=None, json_body=None, json_response=True):
            captured["body"] = json_body
            return {"hits": {"hits": []}}

        client._request = fake_request  # type: ignore[assignment]
        client.search("", index="wazuh-archives-*")
        must = captured["body"]["query"]["bool"]["must"]
        assert {"match_all": {}} in must

    def test_create_client_from_env_requires_vars(self, monkeypatch):
        monkeypatch.delenv("WAZUH_HOST", raising=False)
        monkeypatch.delenv("WAZUH_USER", raising=False)
        monkeypatch.delenv("WAZUH_PASSWORD", raising=False)
        with pytest.raises(ValueError):
            create_client_from_env()

    def test_create_client_from_env_builds_client(self, monkeypatch):
        monkeypatch.setenv("WAZUH_HOST", "wazuh.example.com")
        monkeypatch.setenv("WAZUH_USER", "hunt-ro")
        monkeypatch.setenv("WAZUH_PASSWORD", "secret")
        client = create_client_from_env()
        assert client.base_url == "https://wazuh.example.com:9200"
        assert client.user == "hunt-ro"


@pytest.mark.unit
class TestWazuhCLI:
    """Tests for the 'athf wazuh' CLI group."""

    def test_group_lists_subcommands(self):
        runner = CliRunner()
        result = runner.invoke(wazuh, ["--help"])
        assert result.exit_code == 0
        for sub in ("test", "indexes", "search", "config"):
            assert sub in result.output

    def test_test_command_reports_success(self):
        runner = CliRunner()
        mock_client = MagicMock()
        mock_client.test_connection.return_value = {
            "cluster_name": "wazuh-cluster",
            "name": "node-1",
            "version": {"number": "2.13.0", "distribution": "opensearch"},
        }
        with patch("athf.commands.wazuh.get_client", return_value=mock_client):
            result = runner.invoke(wazuh, ["test", "--host", "h", "--user", "u", "--password", "p"])
        assert result.exit_code == 0
        assert "Connection successful" in result.output
        assert "wazuh-cluster" in result.output
        assert "2.13.0" in result.output

    def test_search_outputs_json(self):
        runner = CliRunner()
        mock_client = MagicMock()
        mock_client.search.return_value = [{"rule": {"level": 12}, "_id": "abc"}]
        with patch("athf.commands.wazuh.get_client", return_value=mock_client):
            result = runner.invoke(wazuh, ["search", "rule.level:>=12", "--host", "h", "--user", "u", "--password", "p"])
        assert result.exit_code == 0
        assert "Found 1 results" in result.output
        assert '"level": 12' in result.output

    def test_search_without_credentials_errors(self, monkeypatch):
        monkeypatch.delenv("WAZUH_HOST", raising=False)
        monkeypatch.delenv("WAZUH_USER", raising=False)
        monkeypatch.delenv("WAZUH_PASSWORD", raising=False)
        runner = CliRunner()
        result = runner.invoke(wazuh, ["search", "rule.level:>=12"])
        assert result.exit_code != 0
        assert "credentials required" in result.output.lower()
