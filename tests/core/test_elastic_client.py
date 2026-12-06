"""Unit tests for ElasticClient (Elastic Stack 8.x/9.x & Elastic Cloud Serverless)."""

from __future__ import annotations

import base64
from unittest.mock import MagicMock

import pytest

from athf.core.elastic_client import (
    ElasticAPIError,
    ElasticClient,
    build_time_filter,
    create_client_from_env,
    parse_cloud_id,
)


def _mock_response(status_code: int = 200, json_data=None, text: str = ""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.ok = 200 <= status_code < 300
    resp.text = text
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("not json")
    return resp


class TestCloudIdAndHelpers:
    def test_parse_cloud_id_with_es_and_kibana(self):
        payload = base64.b64encode(b"us-east-1.aws.found.io$es1234$kb5678").decode("utf-8")
        es_url, kb_url = parse_cloud_id(f"my-deployment:{payload}")
        assert es_url == "https://es1234.us-east-1.aws.found.io"
        assert kb_url == "https://kb5678.us-east-1.aws.found.io"

    def test_parse_cloud_id_with_port(self):
        payload = base64.b64encode(b"es.example.com:9243$es1234$kb5678").decode("utf-8")
        es_url, kb_url = parse_cloud_id(f"prod:{payload}")
        assert es_url == "https://es1234.es.example.com:9243"
        assert kb_url == "https://kb5678.es.example.com:9243"

    def test_parse_cloud_id_rejects_invalid(self):
        with pytest.raises(ValueError, match="Invalid ELASTIC_CLOUD_ID"):
            parse_cloud_id("not-a-valid-cloud-id")

    def test_build_time_filter(self):
        assert build_time_filter() is None
        assert build_time_filter(start="now-7d", end="now") == {
            "range": {"@timestamp": {"gte": "now-7d", "lte": "now"}}
        }


class TestElasticClientAuthAndInit:
    def test_requires_api_key_no_basic_auth(self):
        with pytest.raises(ValueError, match="API key"):
            ElasticClient(es_url="https://es.example.com", api_key="")

    def test_requires_es_url_or_cloud_id(self):
        with pytest.raises(ValueError, match="Elasticsearch endpoint"):
            ElasticClient(api_key="encoded-key")

    def test_sets_apikey_authorization_header(self):
        client = ElasticClient(
            es_url="https://es.example.com/",
            kibana_url="https://kb.example.com/",
            api_key="my-secret-key",
            kibana_space="secops",
            ca_certs="/etc/ssl/elastic-ca.crt",
        )
        assert client.es_url == "https://es.example.com"
        assert client.kibana_url == "https://kb.example.com"
        assert client.kibana_space == "secops"
        assert client.session.headers["Authorization"] == "ApiKey my-secret-key"
        assert client._verify == "/etc/ssl/elastic-ca.crt"

    def test_default_space_normalized_to_none(self):
        client = ElasticClient(es_url="https://es.example.com", api_key="k", kibana_space="default")
        assert client.kibana_space is None
        assert client._kibana_path("/api/cases/_find") == "/api/cases/_find"

    def test_custom_space_prefixes_kibana_path(self):
        client = ElasticClient(es_url="https://es.example.com", api_key="k", kibana_space="threat-hunting")
        assert client._kibana_path("/api/cases/_find") == "/s/threat-hunting/api/cases/_find"

    def test_create_client_from_env(self, monkeypatch):
        monkeypatch.setenv("ELASTIC_URL", "https://proj.es.us-east-1.aws.elastic.cloud")
        monkeypatch.setenv("KIBANA_URL", "https://proj.kb.us-east-1.aws.elastic.cloud")
        monkeypatch.setenv("ELASTIC_API_KEY", "encoded-key-123")
        monkeypatch.setenv("KIBANA_SPACE", "soc")
        monkeypatch.setenv("ELASTIC_VERIFY_SSL", "true")

        client = create_client_from_env()
        assert client.es_url == "https://proj.es.us-east-1.aws.elastic.cloud"
        assert client.kibana_url == "https://proj.kb.us-east-1.aws.elastic.cloud"
        assert client.kibana_space == "soc"
        assert client.session.headers["Authorization"] == "ApiKey encoded-key-123"


class TestElasticClientOperations:
    def _client(self, space=None):
        client = ElasticClient(
            es_url="https://es.example.com",
            kibana_url="https://kb.example.com",
            api_key="test-key",
            kibana_space=space,
        )
        client.session.request = MagicMock()
        return client

    def test_test_connection_detects_serverless(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {
                "cluster_name": "serverless-proj",
                "cluster_uuid": "uuid-1",
                "version": {"number": "8.11.0", "build_flavor": "serverless"},
                "tagline": "You Know, for Search",
            },
        )
        info = client.test_connection()
        assert info["is_serverless"] is True
        assert info["deployment_type"] == "Elastic Cloud Serverless"
        assert info["version"] == "serverless"

    def test_test_connection_detects_elastic_stack_9x(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {
                "cluster_name": "prod-cluster",
                "cluster_uuid": "uuid-2",
                "version": {"number": "9.1.0", "build_flavor": "default"},
            },
        )
        info = client.test_connection()
        assert info["is_serverless"] is False
        assert info["deployment_type"] == "Elastic Stack"
        assert info["version"] == "9.1.0"

    def test_list_indices_uses_resolve_index(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {
                "data_streams": [{"name": "logs-endpoint.events.process-default", "timestamp_field": "@timestamp"}],
                "indices": [],
                "aliases": [],
            },
        )
        res = client.list_indices("logs-*")
        assert len(res["data_streams"]) == 1
        call = client.session.request.call_args
        assert call.kwargs["url"] == "https://es.example.com/_resolve/index/logs-*"
        assert call.kwargs["params"] == {"expand_wildcards": "open"}

    def test_get_fields_summarizes_field_caps(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {
                "fields": {
                    "process.name": {"keyword": {"searchable": True, "aggregatable": True}},
                    "host.name": {"keyword": {"searchable": True, "aggregatable": True}},
                }
            },
        )
        fields = client.get_fields("logs-endpoint.events.process-*", fields="process.*")
        assert fields["process.name"]["types"] == ["keyword"]
        assert fields["process.name"]["aggregatable"] is True

    def test_esql_parses_columns_and_values(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {
                "took": 14,
                "is_partial": False,
                "columns": [
                    {"name": "process.name", "type": "keyword"},
                    {"name": "count", "type": "long"},
                ],
                "values": [["powershell.exe", 42], ["cmd.exe", 10]],
            },
        )
        res = client.esql(
            "FROM logs-endpoint.events.process-* | STATS count = COUNT(*) BY process.name | LIMIT 10",
            filter_dsl=build_time_filter(start="now-24h", end="now"),
        )
        assert res["row_count"] == 2
        assert res["took_ms"] == 14
        assert res["rows"][0] == {"process.name": "powershell.exe", "count": 42}
        call = client.session.request.call_args
        assert call.kwargs["url"] == "https://es.example.com/_query"
        assert "filter" in call.kwargs["json"]

    def test_esql_async_polls_until_complete(self):
        client = self._client()
        client.session.request.side_effect = [
            _mock_response(200, {"id": "async-1", "is_running": True}),
            _mock_response(
                200,
                {
                    "id": "async-1",
                    "is_running": False,
                    "took": 250,
                    "columns": [{"name": "total", "type": "long"}],
                    "values": [[99]],
                },
            ),
        ]
        res = client.esql_async("FROM logs-* | STATS total = COUNT(*)", poll_interval=0.0)
        assert res["rows"] == [{"total": 99}]
        assert client.session.request.call_count == 2

    def test_eql_returns_sequences(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {
                "took": 31,
                "timed_out": False,
                "is_partial": False,
                "hits": {
                    "total": {"value": 1, "relation": "eq"},
                    "sequences": [
                        {
                            "join_keys": ["host-01"],
                            "events": [
                                {"_source": {"@timestamp": "2026-01-01T00:00:00Z", "process": {"name": "powershell.exe"}}},
                                {"_source": {"@timestamp": "2026-01-01T00:01:00Z", "destination": {"port": 443}}},
                            ],
                        }
                    ],
                },
            },
        )
        res = client.eql(
            "logs-endpoint.events.*",
            'sequence by host.id with maxspan=5m [process where process.name == "powershell.exe"] [network where destination.port == 443]',
        )
        assert res["total"] == 1
        assert len(res["sequences"]) == 1
        assert res["sequences"][0]["join_keys"] == ["host-01"]
        assert len(res["sequences"][0]["events"]) == 2

    def test_kibana_apis_send_xsrf_and_space_prefix(self):
        client = self._client(space="secops")
        client.session.request.return_value = _mock_response(
            200,
            {"total": 2, "page": 1, "per_page": 20, "data": [{"rule_id": "r1", "name": "LSASS Dump"}]},
        )
        rules = client.list_rules(filter_query="alert.attributes.enabled:true")
        assert rules["total"] == 2
        call = client.session.request.call_args
        assert call.kwargs["url"] == "https://kb.example.com/s/secops/api/detection_engine/rules/_find"
        assert call.kwargs["headers"]["kbn-xsrf"] == "true"

    def test_search_alerts_builds_filter_query(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            200,
            {"hits": {"total": {"value": 1}, "hits": [{"_source": {"@timestamp": "2026-01-01T00:00:00Z"}}]}},
        )
        res = client.search_alerts(status="open", severity="high", since="now-7d", size=10)
        assert res["total"] == 1
        assert res["count"] == 1
        sent = client.session.request.call_args.kwargs["json"]
        assert len(sent["query"]["bool"]["filter"]) == 3

    def test_cases_and_exceptions(self):
        client = self._client()
        client.session.request.side_effect = [
            _mock_response(200, {"total": 1, "cases": [{"id": "c1", "title": "Hunt H-0001"}]}),
            _mock_response(200, {"id": "c2", "title": "New Case"}),
            _mock_response(200, {"total": 1, "data": [{"list_id": "ex-1", "name": "Backup Tools"}]}),
            _mock_response(200, {"total": 1, "data": [{"item_id": "i-1", "name": "Veeam"}]}),
        ]
        assert client.list_cases(status="open")["total"] == 1
        assert client.create_case(title="New Case", description="Desc")["id"] == "c2"
        assert client.list_exception_lists()["total"] == 1
        assert client.list_exception_items("ex-1")["total"] == 1

    def test_http_403_raises_elastic_api_error_with_hint(self):
        client = self._client()
        client.session.request.return_value = _mock_response(
            403,
            {"error": {"type": "security_exception", "reason": "action [indices:data/read/esql] is unauthorized"}},
        )
        with pytest.raises(ElasticAPIError) as exc_info:
            client.esql("FROM logs-* | LIMIT 1")
        assert exc_info.value.status_code == 403
        assert "ELASTIC_API_KEY" in str(exc_info.value)

    def test_kibana_call_without_kibana_url_raises(self):
        client = ElasticClient(es_url="https://es.example.com", api_key="k")
        with pytest.raises(ValueError, match="KIBANA_URL"):
            client.list_rules()
