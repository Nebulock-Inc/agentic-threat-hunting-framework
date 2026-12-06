"""Elastic Stack & Elastic Security (SIEM) MCP tools for ATHF."""

from __future__ import annotations

import re
from typing import List, Optional

from athf.mcp.server import _json_result

_LIMIT_PATTERN = re.compile(r"\|\s*LIMIT\b", re.IGNORECASE)


def _elastic_client():  # type: ignore[no-untyped-def]
    from athf.core.elastic_client import create_client_from_env

    return create_client_from_env()


def _register_elastic_query_tools(mcp: "FastMCP") -> None:  # type: ignore[name-defined]  # noqa: F821, C901
    """Register Elasticsearch connectivity, discovery, ES|QL, and EQL MCP tools."""

    @mcp.tool(
        name="athf_elastic_test",
        description=(
            "Test connectivity to Elasticsearch (and Kibana Elastic Security if KIBANA_URL is set) "
            "using API key authentication. Detects Elastic Cloud Serverless vs Elastic Stack 8.x/9.x."
        ),
    )
    def elastic_test() -> str:
        try:
            client = _elastic_client()
            result = {"elasticsearch": client.test_connection()}
            if client.kibana_url:
                result["kibana"] = client.test_kibana_connection()
            return _json_result(result)
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_indices",
        description=(
            "List Elasticsearch data streams, indices, and aliases matching a pattern "
            "(default: '*'). Works across Elastic Stack 8.x/9.x and Elastic Cloud Serverless."
        ),
    )
    def elastic_indices(pattern: str = "*", include_hidden: bool = False) -> str:
        try:
            client = _elastic_client()
            return _json_result(client.list_indices(pattern=pattern, include_hidden=include_hidden))
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_fields",
        description=(
            "Inspect ECS field mappings and capabilities (type, searchable, aggregatable) "
            "for a target data stream or index pattern (e.g., 'logs-endpoint.events.*')."
        ),
    )
    def elastic_fields(target: str = "logs-*", fields: str = "*") -> str:
        try:
            client = _elastic_client()
            caps = client.get_fields(target=target, fields=fields)
            return _json_result({"target": target, "field_count": len(caps), "fields": caps})
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_esql",
        description=(
            "Execute an ES|QL (Elasticsearch Query Language) query against Elastic SIEM (primary query store). "
            "Supports optional @timestamp range filtering via time_from/time_to (e.g., 'now-7d' to 'now'), "
            "safety LIMIT injection, and async execution for heavy queries."
        ),
    )
    def elastic_esql(
        query: str,
        time_from: Optional[str] = "now-7d",
        time_to: Optional[str] = "now",
        limit: Optional[int] = 100,
        use_async: bool = False,
        drop_null_columns: bool = False,
    ) -> str:
        try:
            from athf.core.elastic_client import build_time_filter

            client = _elastic_client()
            effective_query = query.strip()
            if limit is not None and not _LIMIT_PATTERN.search(effective_query):
                effective_query = f"{effective_query}\n| LIMIT {limit}"
            filter_dsl = build_time_filter(start=time_from, end=time_to)
            if use_async:
                result = client.esql_async(
                    effective_query,
                    filter_dsl=filter_dsl,
                    drop_null_columns=drop_null_columns,
                )
            else:
                result = client.esql(
                    effective_query,
                    filter_dsl=filter_dsl,
                    drop_null_columns=drop_null_columns,
                )
            return _json_result(result)
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_eql",
        description=(
            "Execute an EQL (Event Query Language) single-event or sequence correlation query "
            "against an Elasticsearch data stream or index pattern (e.g., 'logs-endpoint.events.*')."
        ),
    )
    def elastic_eql(
        index: str,
        query: str,
        time_from: Optional[str] = "now-24h",
        time_to: Optional[str] = "now",
        size: int = 100,
        use_async: bool = False,
    ) -> str:
        try:
            from athf.core.elastic_client import build_time_filter

            client = _elastic_client()
            filter_dsl = build_time_filter(start=time_from, end=time_to)
            result = client.eql(
                index=index,
                query=query,
                size=size,
                filter_dsl=filter_dsl,
                use_async=use_async,
            )
            return _json_result(result)
        except Exception as exc:
            return _json_result({"error": str(exc)})


def _register_elastic_siem_tools(mcp: "FastMCP") -> None:  # type: ignore[name-defined]  # noqa: F821, C901
    """Register Kibana Elastic Security SIEM tools (alerts, rules, cases, exceptions)."""

    @mcp.tool(
        name="athf_elastic_alerts",
        description=(
            "Search Elastic Security detection alerts via Kibana SIEM API. "
            "Filter by status (open/acknowledged/closed), severity (low/medium/high/critical), "
            "rule_name, and lookback since (e.g., 'now-7d')."
        ),
    )
    def elastic_alerts(
        status: Optional[str] = None,
        severity: Optional[str] = None,
        rule_name: Optional[str] = None,
        since: Optional[str] = "now-7d",
        size: int = 50,
    ) -> str:
        try:
            client = _elastic_client()
            return _json_result(
                client.search_alerts(
                    status=status,
                    severity=severity,
                    rule_name=rule_name,
                    since=since,
                    size=size,
                )
            )
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_rules",
        description=(
            "List Elastic Security detection rules via Kibana SIEM API. "
            "Useful for checking existing detection coverage during hunt planning and GATES Additive validation."
        ),
    )
    def elastic_rules(
        filter_query: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> str:
        try:
            client = _elastic_client()
            return _json_result(client.list_rules(filter_query=filter_query, page=page, per_page=per_page))
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_cases",
        description="List Elastic Security cases via Kibana SIEM API (filter by status, severity, tags, or search text).",
    )
    def elastic_cases(
        status: Optional[str] = None,
        severity: Optional[str] = None,
        tags: Optional[List[str]] = None,
        search: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> str:
        try:
            client = _elastic_client()
            return _json_result(
                client.list_cases(
                    status=status,
                    severity=severity,
                    tags=tags,
                    search=search,
                    page=page,
                    per_page=per_page,
                )
            )
        except Exception as exc:
            return _json_result({"error": str(exc)})

    @mcp.tool(
        name="athf_elastic_exceptions",
        description=(
            "List Elastic Security exception lists or items inside a specific list_id "
            "(useful for reviewing existing allowlists and GATES Tunable checks)."
        ),
    )
    def elastic_exceptions(
        list_id: Optional[str] = None,
        namespace_type: str = "single",
        filter_query: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> str:
        try:
            client = _elastic_client()
            if list_id:
                return _json_result(
                    client.list_exception_items(
                        list_id=list_id,
                        namespace_type=namespace_type,
                        page=page,
                        per_page=per_page,
                    )
                )
            return _json_result(client.list_exception_lists(filter_query=filter_query, page=page, per_page=per_page))
        except Exception as exc:
            return _json_result({"error": str(exc)})


def register_elastic_tools(mcp: "FastMCP") -> None:  # type: ignore[name-defined]  # noqa: F821
    """Register Elastic Stack & Elastic Security SIEM tools on the ATHF MCP server."""
    _register_elastic_query_tools(mcp)
    _register_elastic_siem_tools(mcp)
