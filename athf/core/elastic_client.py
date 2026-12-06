"""Elastic Stack & Elastic Security (SIEM) REST API client for ATHF.

Supports Elastic Stack 8.x / 9.x (Elastic Cloud Hosted or self-managed) and
Elastic Cloud Serverless using API key authentication exclusively.

Primary query languages:
- ES|QL (Elasticsearch Query Language) via POST /_query and POST /_query/async
- EQL (Event Query Language) via POST /{target}/_eql/search

Elastic Security (Kibana) SIEM endpoints:
- Detection alerts (POST /api/detection_engine/signals/search)
- Detection rules (GET /api/detection_engine/rules/_find, POST .../preview)
- Cases (GET /api/cases/_find, POST /api/cases)
- Exception lists (GET /api/exception_lists/_find, GET .../items/_find)
"""

from __future__ import annotations

import base64
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import quote, urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)


class ElasticAPIError(RuntimeError):
    """Raised when an Elasticsearch or Kibana API request fails."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        error_type: Optional[str] = None,
        response_body: Optional[Any] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_type = error_type
        self.response_body = response_body


def parse_cloud_id(cloud_id: str) -> Tuple[str, Optional[str]]:
    """Decode an Elastic Cloud ID into (es_url, kibana_url).

    Elastic Cloud IDs follow the format ``<name>:<base64(domain$es_id[$kibana_id])>``.

    Args:
        cloud_id: Elastic Cloud ID string.

    Returns:
        Tuple of ``(elasticsearch_url, kibana_url_or_none)``.

    Raises:
        ValueError: If ``cloud_id`` is malformed.
    """
    if ":" not in cloud_id:
        raise ValueError("Invalid ELASTIC_CLOUD_ID format: expected '<name>:<encoded>'")

    _, encoded = cloud_id.split(":", 1)
    # Restore base64 padding if omitted
    padding = "=" * (-len(encoded.strip()) % 4)
    try:
        decoded = base64.b64decode(encoded.strip() + padding).decode("utf-8")
    except Exception as exc:
        raise ValueError(f"Invalid ELASTIC_CLOUD_ID encoding: {exc}") from exc

    parts = decoded.split("$")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise ValueError("Invalid ELASTIC_CLOUD_ID payload: expected 'domain$es_id[$kibana_id]'")

    domain = parts[0].strip()
    es_id = parts[1].strip()
    kibana_id = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else None

    if ":" in domain:
        host_domain, port = domain.rsplit(":", 1)
        es_url = f"https://{es_id}.{host_domain}:{port}"
        kibana_url = f"https://{kibana_id}.{host_domain}:{port}" if kibana_id else None
    else:
        es_url = f"https://{es_id}.{domain}"
        kibana_url = f"https://{kibana_id}.{domain}" if kibana_id else None

    return es_url, kibana_url


def build_time_filter(
    start: Optional[str] = None,
    end: Optional[str] = None,
    timestamp_field: str = "@timestamp",
) -> Optional[Dict[str, Any]]:
    """Build a Query DSL range filter for ES|QL or EQL ``filter`` parameters.

    Args:
        start: Lower bound (e.g., ``"now-7d"``, ``"2026-01-01T00:00:00Z"``).
        end: Upper bound (e.g., ``"now"``, ``"2026-01-08T00:00:00Z"``).
        timestamp_field: Timestamp field name (default: ``"@timestamp"``).

    Returns:
        Query DSL range dict, or ``None`` if neither bound is supplied.
    """
    if not start and not end:
        return None

    bounds: Dict[str, str] = {}
    if start:
        bounds["gte"] = start
    if end:
        bounds["lte"] = end
    return {"range": {timestamp_field: bounds}}


def _esql_to_rows(response: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convert an ES|QL JSON response (columns + values) into a list of row dicts."""
    columns = response.get("columns") or []
    values = response.get("values") or []
    col_names = [col.get("name", f"col_{idx}") for idx, col in enumerate(columns)]

    rows: List[Dict[str, Any]] = []
    for row_vals in values:
        if isinstance(row_vals, list):
            rows.append(dict(zip(col_names, row_vals)))
    return rows


def _format_elastic_error_dict(err: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Extract (reason, error_type) from an Elasticsearch structured error object."""
    error_type = err.get("type")
    reason = err.get("reason")
    root_causes = err.get("root_cause")
    if isinstance(root_causes, list) and root_causes and isinstance(root_causes[0], dict):
        reason = root_causes[0].get("reason") or reason
        error_type = error_type or root_causes[0].get("type")
    return (str(reason) if reason else None), (str(error_type) if error_type else None)


def _extract_error_details(response: requests.Response) -> Tuple[str, Optional[str], Any]:
    """Extract a human-readable error message from an Elastic/Kibana HTTP error."""
    try:
        body: Any = response.json()
    except ValueError:
        text = response.text.strip()
        return text or f"HTTP {response.status_code}", None, text

    if not isinstance(body, dict):
        return f"HTTP {response.status_code}: {response.text[:300]}", None, body

    err = body.get("error")
    if isinstance(err, dict):
        reason, error_type = _format_elastic_error_dict(err)
        if reason:
            msg = f"{error_type}: {reason}" if error_type else reason
            return msg, error_type, body
    elif isinstance(err, str):
        detail = body.get("message")
        return (f"{err}: {detail}" if detail else err), err, body

    if body.get("message"):
        return str(body["message"]), None, body

    return f"HTTP {response.status_code}: {response.text[:300]}", None, body


class ElasticClient:
    """REST client for Elastic Stack (8.x/9.x) and Elastic Cloud Serverless.

    Uses API key authentication exclusively (``Authorization: ApiKey <key>``).
    Basic authentication is intentionally unsupported.

    Args:
        es_url: Elasticsearch endpoint URL (e.g., ``https://my-project.es.us-east-1.aws.elastic.cloud``).
        api_key: Encoded Elasticsearch / Elastic Cloud API key.
        kibana_url: Optional Kibana endpoint URL for Elastic Security SIEM APIs.
        cloud_id: Optional Elastic Cloud ID (resolved if ``es_url`` is omitted).
        kibana_space: Optional Kibana space ID (default space when omitted or ``"default"``).
        verify_ssl: Verify TLS certificates (default: ``True``).
        ca_certs: Optional path to a custom CA certificate bundle for self-managed clusters.
        timeout: HTTP request timeout in seconds (default: ``30``).
    """

    def __init__(
        self,
        es_url: Optional[str] = None,
        api_key: str = "",
        *,
        kibana_url: Optional[str] = None,
        cloud_id: Optional[str] = None,
        kibana_space: Optional[str] = None,
        verify_ssl: bool = True,
        ca_certs: Optional[str] = None,
        timeout: int = 30,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError(
                "Elastic API key is required. Only API key authentication is supported "
                "(set ELASTIC_API_KEY or pass --api-key)."
            )

        resolved_es = es_url
        resolved_kibana = kibana_url
        if cloud_id:
            cid_es, cid_kb = parse_cloud_id(cloud_id)
            resolved_es = resolved_es or cid_es
            resolved_kibana = resolved_kibana or cid_kb

        if not resolved_es or not resolved_es.strip():
            raise ValueError(
                "Elasticsearch endpoint URL is required. Set ELASTIC_URL (or ELASTIC_CLOUD_ID) "
                "or pass --es-url / --cloud-id."
            )

        self.es_url = self._normalize_url(resolved_es)
        self.kibana_url = self._normalize_url(resolved_kibana) if resolved_kibana else None
        self.api_key = api_key.strip()
        self.kibana_space = kibana_space.strip() if kibana_space and kibana_space.strip() != "default" else None
        self.verify_ssl = verify_ssl
        self.ca_certs = ca_certs
        self.timeout = timeout

        self._verify: Union[bool, str] = ca_certs if ca_certs else verify_ssl

        self.session = requests.Session()
        retry_strategy = Retry(
            total=3,
            backoff_factor=1.0,
            status_forcelist=[429, 502, 503, 504],
            allowed_methods=["GET", "HEAD", "OPTIONS"],
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers.update(
            {
                "Authorization": f"ApiKey {self.api_key}",
                "Accept": "application/json",
            }
        )

    @staticmethod
    def _normalize_url(url: str) -> str:
        normalized = url.strip().rstrip("/")
        if not normalized.startswith(("http://", "https://")):
            normalized = f"https://{normalized}"
        return normalized

    def _kibana_path(self, endpoint: str) -> str:
        """Build a space-aware Kibana API path."""
        clean = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        if self.kibana_space:
            return f"/s/{quote(self.kibana_space, safe='')}{clean}"
        return clean

    def _request(
        self,
        base_url: str,
        method: str,
        endpoint: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        parse_json: bool = True,
    ) -> Any:
        """Execute an authenticated HTTP request against Elasticsearch or Kibana."""
        url = urljoin(f"{base_url}/", endpoint.lstrip("/"))
        req_headers = dict(headers) if headers else {}
        if json_body is not None:
            req_headers.setdefault("Content-Type", "application/json")

        response = self.session.request(
            method=method,
            url=url,
            params=params,
            json=json_body,
            headers=req_headers or None,
            verify=self._verify,
            timeout=self.timeout,
        )

        if not response.ok:
            message, error_type, body = _extract_error_details(response)
            hint = ""
            if response.status_code in (401, 403):
                hint = " (verify ELASTIC_API_KEY validity and index/Kibana privileges)"
            raise ElasticAPIError(
                f"Elastic API request failed ({response.status_code}): {message}{hint}",
                status_code=response.status_code,
                error_type=error_type,
                response_body=body,
            )

        if parse_json:
            return response.json()
        return response.text

    def _es_request(
        self,
        method: str,
        endpoint: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        parse_json: bool = True,
    ) -> Any:
        return self._request(
            self.es_url,
            method,
            endpoint,
            params=params,
            json_body=json_body,
            parse_json=parse_json,
        )

    def _kibana_request(
        self,
        method: str,
        endpoint: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Any:
        if not self.kibana_url:
            raise ValueError(
                "Kibana URL is required for Elastic Security SIEM operations. "
                "Set KIBANA_URL (or ELASTIC_CLOUD_ID) or pass --kibana-url."
            )
        return self._request(
            self.kibana_url,
            method,
            self._kibana_path(endpoint),
            params=params,
            json_body=json_body,
            headers={"kbn-xsrf": "true"},
            parse_json=True,
        )

    # ------------------------------------------------------------------
    # Connectivity & Deployment Info
    # ------------------------------------------------------------------

    def test_connection(self) -> Dict[str, Any]:
        """Verify Elasticsearch connectivity and detect Serverless vs 8.x/9.x."""
        info: Dict[str, Any] = self._es_request("GET", "/")
        version = info.get("version") or {}
        build_flavor = version.get("build_flavor", "default")
        is_serverless = build_flavor == "serverless"
        return {
            "cluster_name": info.get("cluster_name", "unknown"),
            "cluster_uuid": info.get("cluster_uuid", ""),
            "version": "serverless" if is_serverless else version.get("number", "unknown"),
            "build_flavor": build_flavor,
            "deployment_type": "Elastic Cloud Serverless" if is_serverless else "Elastic Stack",
            "is_serverless": is_serverless,
            "tagline": info.get("tagline", ""),
        }

    def test_kibana_connection(self) -> Dict[str, Any]:
        """Verify Kibana Elastic Security API connectivity and API key access."""
        resp: Dict[str, Any] = self._kibana_request(
            "GET",
            "/api/detection_engine/rules/_find",
            params={"per_page": 1},
        )
        return {
            "connected": True,
            "kibana_url": self.kibana_url,
            "space": self.kibana_space or "default",
            "rules_total": resp.get("total", 0),
        }

    # ------------------------------------------------------------------
    # Index, Data Stream & Field Discovery (Serverless + 8.x/9.x)
    # ------------------------------------------------------------------

    def list_indices(
        self,
        pattern: str = "*",
        *,
        include_hidden: bool = False,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Resolve data streams, indices, and aliases matching ``pattern``.

        Uses ``GET /_resolve/index/{pattern}``, which works consistently across
        Elastic Stack 8.x, 9.x, and Elastic Cloud Serverless.
        """
        expand = "open,hidden" if include_hidden else "open"
        encoded_pattern = quote(pattern, safe="*,.-_:@")
        resp: Dict[str, Any] = self._es_request(
            "GET",
            f"/_resolve/index/{encoded_pattern}",
            params={"expand_wildcards": expand},
        )
        return {
            "data_streams": resp.get("data_streams", []),
            "indices": resp.get("indices", []),
            "aliases": resp.get("aliases", []),
        }

    def get_fields(
        self,
        target: str = "logs-*",
        *,
        fields: str = "*",
    ) -> Dict[str, Dict[str, Any]]:
        """Retrieve field capabilities (types, searchable, aggregatable) for a target."""
        encoded_target = quote(target, safe="*,.-_:@")
        resp: Dict[str, Any] = self._es_request(
            "GET",
            f"/{encoded_target}/_field_caps",
            params={"fields": fields},
        )
        raw_fields = resp.get("fields") or {}
        summarized: Dict[str, Dict[str, Any]] = {}
        for field_name, type_map in sorted(raw_fields.items()):
            if not isinstance(type_map, dict):
                continue
            types = sorted(type_map.keys())
            first_spec: Dict[str, Any] = next(iter(type_map.values()), {})
            summarized[field_name] = {
                "types": types,
                "searchable": bool(first_spec.get("searchable", False)),
                "aggregatable": bool(first_spec.get("aggregatable", False)),
            }
        return summarized

    # ------------------------------------------------------------------
    # ES|QL Query Execution (Primary Query Language)
    # ------------------------------------------------------------------

    def esql(
        self,
        query: str,
        *,
        filter_dsl: Optional[Dict[str, Any]] = None,
        params: Optional[List[Any]] = None,
        time_zone: Optional[str] = None,
        drop_null_columns: bool = False,
        allow_partial_results: bool = True,
        output_format: str = "json",
    ) -> Dict[str, Any]:
        """Execute a synchronous ES|QL query via ``POST /_query``.

        Args:
            query: ES|QL query string (e.g., ``FROM logs-* | STATS count() BY host.name | LIMIT 10``).
            filter_dsl: Optional Query DSL filter (e.g., time range from :func:`build_time_filter`).
            params: Optional positional/named parameters for ``?`` placeholders.
            time_zone: Optional IANA time zone string.
            drop_null_columns: Remove all-null columns from results.
            allow_partial_results: Allow partial results if shards fail.
            output_format: Elasticsearch ES|QL format (``json``, ``csv``, ``tsv``, ``txt``).

        Returns:
            Normalized dict with ``columns``, ``rows``, ``row_count``, ``took_ms``, ``is_partial``
            for JSON format, or ``{raw, format}`` for tabular text formats.
        """
        body: Dict[str, Any] = {"query": query}
        if filter_dsl is not None:
            body["filter"] = filter_dsl
        if params is not None:
            body["params"] = params
        if time_zone:
            body["time_zone"] = time_zone

        query_params: Dict[str, Any] = {
            "format": output_format,
            "allow_partial_results": str(allow_partial_results).lower(),
        }
        if drop_null_columns:
            query_params["drop_null_columns"] = "true"

        is_json = output_format == "json"
        resp = self._es_request("POST", "/_query", params=query_params, json_body=body, parse_json=is_json)

        if not is_json:
            return {"format": output_format, "raw": resp}

        rows = _esql_to_rows(resp)
        return {
            "columns": resp.get("columns", []),
            "rows": rows,
            "row_count": len(rows),
            "took_ms": resp.get("took", 0),
            "is_partial": bool(resp.get("is_partial", False)),
        }

    def esql_async(
        self,
        query: str,
        *,
        filter_dsl: Optional[Dict[str, Any]] = None,
        params: Optional[List[Any]] = None,
        time_zone: Optional[str] = None,
        drop_null_columns: bool = False,
        allow_partial_results: bool = True,
        wait_for_completion_timeout: str = "5s",
        keep_alive: str = "5m",
        poll_interval: float = 2.0,
        max_wait: int = 300,
    ) -> Dict[str, Any]:
        """Execute an asynchronous ES|QL query via ``POST /_query/async`` and poll until done."""
        body: Dict[str, Any] = {
            "query": query,
            "wait_for_completion_timeout": wait_for_completion_timeout,
            "keep_alive": keep_alive,
            "keep_on_completion": False,
        }
        if filter_dsl is not None:
            body["filter"] = filter_dsl
        if params is not None:
            body["params"] = params
        if time_zone:
            body["time_zone"] = time_zone

        query_params: Dict[str, Any] = {
            "format": "json",
            "allow_partial_results": str(allow_partial_results).lower(),
        }
        if drop_null_columns:
            query_params["drop_null_columns"] = "true"

        resp: Dict[str, Any] = self._es_request("POST", "/_query/async", params=query_params, json_body=body)
        query_id = resp.get("id")

        try:
            deadline = time.monotonic() + max_wait
            while resp.get("is_running"):
                if not query_id:
                    raise ElasticAPIError("Async ES|QL query still running but no query ID returned")
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Async ES|QL query {query_id} did not complete within {max_wait}s")
                time.sleep(poll_interval)
                resp = self._es_request(
                    "GET",
                    f"/_query/async/{quote(query_id, safe='')}",
                    params={"wait_for_completion_timeout": wait_for_completion_timeout},
                )
        finally:
            if query_id and resp.get("is_running"):
                try:
                    self._es_request("DELETE", f"/_query/async/{quote(query_id, safe='')}")
                except Exception as cleanup_exc:
                    logger.debug("Best-effort async ES|QL cleanup failed: %s", cleanup_exc)

        rows = _esql_to_rows(resp)
        return {
            "columns": resp.get("columns", []),
            "rows": rows,
            "row_count": len(rows),
            "took_ms": resp.get("took", 0),
            "is_partial": bool(resp.get("is_partial", False)),
            "query_id": query_id,
        }

    # ------------------------------------------------------------------
    # EQL Query Execution (Sequence & Event Correlation Hunting)
    # ------------------------------------------------------------------

    def eql(
        self,
        index: str,
        query: str,
        *,
        size: int = 100,
        fetch_size: int = 1000,
        filter_dsl: Optional[Dict[str, Any]] = None,
        timestamp_field: str = "@timestamp",
        event_category_field: str = "event.category",
        result_position: str = "tail",
        case_sensitive: Optional[bool] = None,
        use_async: bool = False,
        poll_interval: float = 2.0,
        max_wait: int = 300,
    ) -> Dict[str, Any]:
        """Execute an Event Query Language (EQL) query via ``POST /{index}/_eql/search``.

        Supports both single-event queries and multi-step ``sequence`` correlation queries.
        """
        body: Dict[str, Any] = {
            "query": query,
            "size": size,
            "fetch_size": fetch_size,
            "timestamp_field": timestamp_field,
            "event_category_field": event_category_field,
            "result_position": result_position,
        }
        if filter_dsl is not None:
            body["filter"] = filter_dsl
        if case_sensitive is not None:
            body["case_sensitive"] = case_sensitive
        if use_async:
            body["wait_for_completion_timeout"] = "5s"
            body["keep_alive"] = "5m"
            body["keep_on_completion"] = False

        encoded_index = quote(index, safe="*,.-_:@")
        resp: Dict[str, Any] = self._es_request("POST", f"/{encoded_index}/_eql/search", json_body=body)
        search_id = resp.get("id")

        try:
            deadline = time.monotonic() + max_wait
            while resp.get("is_running"):
                if not search_id:
                    raise ElasticAPIError("Async EQL search still running but no search ID returned")
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Async EQL search {search_id} did not complete within {max_wait}s")
                time.sleep(poll_interval)
                resp = self._es_request(
                    "GET",
                    f"/_eql/search/{quote(search_id, safe='')}",
                    params={"wait_for_completion_timeout": "5s"},
                )
        finally:
            if search_id and resp.get("is_running"):
                try:
                    self._es_request("DELETE", f"/_eql/search/{quote(search_id, safe='')}")
                except Exception as cleanup_exc:
                    logger.debug("Best-effort async ES|QL cleanup failed: %s", cleanup_exc)

        hits = resp.get("hits") or {}
        total_obj = hits.get("total") or {}
        events = [ev.get("_source", ev) for ev in hits.get("events", [])]
        sequences = [
            {
                "join_keys": seq.get("join_keys", []),
                "events": [ev.get("_source", ev) for ev in seq.get("events", [])],
            }
            for seq in hits.get("sequences", [])
        ]

        return {
            "took_ms": resp.get("took", 0),
            "timed_out": bool(resp.get("timed_out", False)),
            "is_partial": bool(resp.get("is_partial", False)),
            "total": total_obj.get("value", len(events) + len(sequences)),
            "total_relation": total_obj.get("relation", "eq"),
            "events": events,
            "sequences": sequences,
        }

    # ------------------------------------------------------------------
    # Elastic Security (Kibana SIEM) APIs
    # ------------------------------------------------------------------

    def search_alerts(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        rule_name: Optional[str] = None,
        since: Optional[str] = None,
        size: int = 50,
        query_dsl: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Search Elastic Security detection alerts via ``POST /api/detection_engine/signals/search``."""
        if query_dsl is not None:
            query = query_dsl
        else:
            filters: List[Dict[str, Any]] = []
            if status:
                filters.append({"term": {"kibana.alert.workflow_status": status}})
            if severity:
                filters.append({"term": {"kibana.alert.severity": severity}})
            if rule_name:
                filters.append({"match": {"kibana.alert.rule.name": rule_name}})
            if since:
                filters.append({"range": {"@timestamp": {"gte": since}}})
            query = {"bool": {"filter": filters}} if filters else {"match_all": {}}

        body: Dict[str, Any] = {
            "query": query,
            "size": size,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "track_total_hits": True,
        }
        resp: Dict[str, Any] = self._kibana_request("POST", "/api/detection_engine/signals/search", json_body=body)
        hits = resp.get("hits") or {}
        total_raw = hits.get("total", 0)
        total = total_raw.get("value", 0) if isinstance(total_raw, dict) else int(total_raw or 0)
        alerts = [hit.get("_source", hit) for hit in hits.get("hits", [])]
        return {
            "total": total,
            "count": len(alerts),
            "alerts": alerts,
        }

    def list_rules(
        self,
        *,
        filter_query: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
        sort_field: str = "updated_at",
        sort_order: str = "desc",
    ) -> Dict[str, Any]:
        """List Elastic Security detection rules via ``GET /api/detection_engine/rules/_find``."""
        params: Dict[str, Any] = {
            "page": page,
            "per_page": per_page,
            "sort_field": sort_field,
            "sort_order": sort_order,
        }
        if filter_query:
            params["filter"] = filter_query
        resp: Dict[str, Any] = self._kibana_request("GET", "/api/detection_engine/rules/_find", params=params)
        return {
            "total": resp.get("total", 0),
            "page": resp.get("page", page),
            "per_page": resp.get("per_page", per_page),
            "rules": resp.get("data", []),
        }

    def preview_rule(
        self,
        rule: Dict[str, Any],
        *,
        timeframe_start: Optional[str] = None,
        timeframe_end: Optional[str] = None,
        invocation_count: int = 1,
        max_signals: int = 100,
    ) -> Dict[str, Any]:
        """Simulate a detection rule without persisting it via ``POST /api/detection_engine/rules/preview``."""
        body: Dict[str, Any] = {
            "rule": rule,
            "invocationCount": invocation_count,
            "max_signals": max_signals,
        }
        if timeframe_start:
            body["timeframeStart"] = timeframe_start
        if timeframe_end:
            body["timeframeEnd"] = timeframe_end
        return self._kibana_request("POST", "/api/detection_engine/rules/preview", json_body=body)  # type: ignore[no-any-return]

    def list_cases(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        tags: Optional[List[str]] = None,
        search: Optional[str] = None,
        owner: str = "securitySolution",
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """List Elastic Security cases via ``GET /api/cases/_find``."""
        params: Dict[str, Any] = {
            "owner": owner,
            "page": page,
            "perPage": per_page,
        }
        if status:
            params["status"] = status
        if severity:
            params["severity"] = severity
        if tags:
            params["tags"] = tags
        if search:
            params["search"] = search
        resp: Dict[str, Any] = self._kibana_request("GET", "/api/cases/_find", params=params)
        return {
            "total": resp.get("total", 0),
            "page": resp.get("page", page),
            "per_page": resp.get("per_page", per_page),
            "cases": resp.get("cases", []),
        }

    def create_case(
        self,
        *,
        title: str,
        description: str,
        severity: str = "medium",
        tags: Optional[List[str]] = None,
        owner: str = "securitySolution",
    ) -> Dict[str, Any]:
        """Create an Elastic Security case via ``POST /api/cases``."""
        body: Dict[str, Any] = {
            "title": title,
            "description": description,
            "severity": severity,
            "tags": tags or ["athf", "threat-hunt"],
            "owner": owner,
            "connector": {
                "id": "none",
                "name": "none",
                "type": ".none",
                "fields": None,
            },
            "settings": {"syncAlerts": True},
        }
        return self._kibana_request("POST", "/api/cases", json_body=body)  # type: ignore[no-any-return]

    def list_exception_lists(
        self,
        *,
        filter_query: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """List Elastic Security exception list containers via ``GET /api/exception_lists/_find``."""
        params: Dict[str, Any] = {"page": page, "per_page": per_page}
        if filter_query:
            params["filter"] = filter_query
        resp: Dict[str, Any] = self._kibana_request("GET", "/api/exception_lists/_find", params=params)
        return {
            "total": resp.get("total", 0),
            "page": resp.get("page", page),
            "per_page": resp.get("per_page", per_page),
            "exception_lists": resp.get("data", []),
        }

    def list_exception_items(
        self,
        list_id: str,
        *,
        namespace_type: str = "single",
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """List items in a specific Elastic Security exception list via ``GET /api/exception_lists/items/_find``."""
        params: Dict[str, Any] = {
            "list_id": list_id,
            "namespace_type": namespace_type,
            "page": page,
            "per_page": per_page,
        }
        resp: Dict[str, Any] = self._kibana_request("GET", "/api/exception_lists/items/_find", params=params)
        return {
            "total": resp.get("total", 0),
            "page": resp.get("page", page),
            "per_page": resp.get("per_page", per_page),
            "items": resp.get("data", []),
        }


def create_client_from_env() -> ElasticClient:
    """Create an :class:`ElasticClient` from environment variables.

    Environment variables:
        ELASTIC_URL: Elasticsearch endpoint URL (required unless ELASTIC_CLOUD_ID is set).
        KIBANA_URL: Kibana endpoint URL (optional; required for SIEM alerts/rules/cases/exceptions).
        ELASTIC_CLOUD_ID: Elastic Cloud ID (optional alternative to ELASTIC_URL/KIBANA_URL).
        ELASTIC_API_KEY: Encoded Elastic API key (required — API key auth only).
        KIBANA_SPACE: Optional Kibana space ID (default space if unset).
        ELASTIC_VERIFY_SSL: Verify TLS certificates (default: ``true``).
        ELASTIC_CA_CERTS: Optional path to custom CA certificate bundle.
        ELASTIC_TIMEOUT: Request timeout in seconds (default: ``30``).

    Returns:
        Configured :class:`ElasticClient`.
    """
    es_url = os.getenv("ELASTIC_URL")
    kibana_url = os.getenv("KIBANA_URL")
    cloud_id = os.getenv("ELASTIC_CLOUD_ID")
    api_key = os.getenv("ELASTIC_API_KEY", "")
    kibana_space = os.getenv("KIBANA_SPACE")
    ca_certs = os.getenv("ELASTIC_CA_CERTS")
    verify_ssl = os.getenv("ELASTIC_VERIFY_SSL", "true").lower() in ("true", "1", "yes")
    timeout_raw = os.getenv("ELASTIC_TIMEOUT", "30")
    try:
        timeout = int(timeout_raw)
    except ValueError:
        timeout = 30

    return ElasticClient(
        es_url=es_url,
        api_key=api_key,
        kibana_url=kibana_url,
        cloud_id=cloud_id,
        kibana_space=kibana_space,
        verify_ssl=verify_ssl,
        ca_certs=ca_certs,
        timeout=timeout,
    )
