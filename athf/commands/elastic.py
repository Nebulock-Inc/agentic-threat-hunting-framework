"""Elastic Stack & Elastic Security (SIEM) CLI commands for ATHF.

Provides direct CLI access to Elasticsearch (ES|QL, EQL, index/field discovery)
and Kibana Elastic Security (alerts, detection rules, cases, exception lists)
using API key authentication across Elastic Stack 8.x/9.x and Elastic Cloud Serverless.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, List, Optional, Tuple

import click
from rich.console import Console
from rich.table import Table

from athf.core.elastic_client import ElasticClient, build_time_filter

console = Console()

_LIMIT_PATTERN = re.compile(r"\|\s*LIMIT\b", re.IGNORECASE)


def _common_auth_options(fn: Any) -> Any:
    """Attach shared Elastic API-key connection options to a Click command."""
    options = [
        click.option("--es-url", envvar="ELASTIC_URL", help="Elasticsearch endpoint URL"),
        click.option("--kibana-url", envvar="KIBANA_URL", help="Kibana endpoint URL (for Elastic Security APIs)"),
        click.option("--cloud-id", envvar="ELASTIC_CLOUD_ID", help="Elastic Cloud ID (alternative to --es-url/--kibana-url)"),
        click.option("--api-key", envvar="ELASTIC_API_KEY", help="Elastic API key (API key auth only)"),
        click.option("--space", "kibana_space", envvar="KIBANA_SPACE", help="Kibana space ID (default space if omitted)"),
        click.option("--ca-certs", envvar="ELASTIC_CA_CERTS", help="Path to custom CA certificate bundle"),
        click.option("--verify-ssl/--no-verify-ssl", default=None, help="Verify TLS certificates"),
    ]
    for opt in reversed(options):
        fn = opt(fn)
    return fn


def get_client(
    es_url: Optional[str] = None,
    kibana_url: Optional[str] = None,
    cloud_id: Optional[str] = None,
    api_key: Optional[str] = None,
    kibana_space: Optional[str] = None,
    ca_certs: Optional[str] = None,
    verify_ssl: Optional[bool] = None,
) -> ElasticClient:
    """Build an :class:`ElasticClient` from CLI flags or environment variables."""
    resolved_es = es_url or os.getenv("ELASTIC_URL")
    resolved_kb = kibana_url or os.getenv("KIBANA_URL")
    resolved_cid = cloud_id or os.getenv("ELASTIC_CLOUD_ID")
    resolved_key = api_key or os.getenv("ELASTIC_API_KEY")
    resolved_space = kibana_space or os.getenv("KIBANA_SPACE")
    resolved_ca = ca_certs or os.getenv("ELASTIC_CA_CERTS")

    if verify_ssl is None:
        env_verify = os.getenv("ELASTIC_VERIFY_SSL", "true")
        verify_ssl = env_verify.lower() in ("true", "1", "yes")

    if not resolved_key:
        raise click.UsageError(
            "Elastic API key required (API key authentication only). Provide via:\n"
            "  • CLI: --api-key\n"
            "  • Environment: ELASTIC_API_KEY\n"
            "  • Config file: .env with ELASTIC_API_KEY"
        )
    if not resolved_es and not resolved_cid:
        raise click.UsageError(
            "Elasticsearch endpoint required. Provide via:\n"
            "  • CLI: --es-url or --cloud-id\n"
            "  • Environment: ELASTIC_URL or ELASTIC_CLOUD_ID"
        )

    return ElasticClient(
        es_url=resolved_es,
        api_key=resolved_key,
        kibana_url=resolved_kb,
        cloud_id=resolved_cid,
        kibana_space=resolved_space,
        verify_ssl=verify_ssl,
        ca_certs=resolved_ca,
    )


def _render_rows_table(title: str, rows: List[dict[str, Any]], max_rows: int = 100) -> None:
    """Render a list of row dictionaries as a Rich table."""
    if not rows:
        console.print("[yellow]No results found[/yellow]")
        return

    fields: List[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row.keys():
            if key not in seen:
                seen.add(key)
                fields.append(key)

    table = Table(title=title)
    for field in fields:
        table.add_column(field, overflow="fold")
    for row in rows[:max_rows]:
        table.add_row(*["" if row.get(f) is None else str(row.get(f)) for f in fields])
    console.print(table)


@click.group()
def elastic() -> None:
    """Elastic Stack & Elastic Security (SIEM) integration.

    \b
    Execute ES|QL (primary) and EQL (sequence) queries against Elasticsearch and
    inspect Elastic Security alerts, detection rules, cases, and exception lists.
    Supports Elastic Stack 8.x/9.x (Cloud or self-managed) and Elastic Cloud Serverless
    using API key authentication exclusively.

    \b
    Setup:
      export ELASTIC_URL="https://my-project.es.us-east-1.aws.elastic.cloud"
      export KIBANA_URL="https://my-project.kb.us-east-1.aws.elastic.cloud"
      export ELASTIC_API_KEY="your-encoded-api-key"

    \b
    Examples:
      # Test Elasticsearch & Kibana connectivity
      athf elastic test

      # List security data streams and indices
      athf elastic indices "logs-*"

      # Discover ECS fields on a data stream
      athf elastic fields "logs-endpoint.events.process-*" --fields "process.*"

      # Run an ES|QL hunt query (primary query language)
      athf elastic esql 'FROM logs-* | WHERE event.category == "process" | STATS count = COUNT(*) BY process.name | SORT count DESC | LIMIT 20' --from now-7d

      # Run an EQL sequence correlation query
      athf elastic eql "logs-endpoint.events.*" 'sequence by host.id with maxspan=5m [process where process.name == "powershell.exe"] [network where destination.port == 443]' --from now-24h

      # Query Elastic Security SIEM alerts & rules
      athf elastic alerts --status open --severity high
      athf elastic rules --filter "alert.attributes.name:LSASS"
    """


@elastic.command()
@_common_auth_options
def test(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
) -> None:
    """Test Elasticsearch (and optional Kibana Security) connection."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        info = client.test_connection()

        console.print("\n[bold green]✓ Elasticsearch connection successful![/bold green]\n")
        console.print(f"[bold]Endpoint:[/bold]        {client.es_url}")
        console.print(f"[bold]Deployment:[/bold]      {info['deployment_type']}")
        console.print(f"[bold]Cluster:[/bold]         {info['cluster_name']}")
        console.print(f"[bold]Version:[/bold]         {info['version']} (flavor: {info['build_flavor']})")

        if client.kibana_url:
            kb_info = client.test_kibana_connection()
            console.print("\n[bold green]✓ Kibana Elastic Security connection successful![/bold green]\n")
            console.print(f"[bold]Kibana URL:[/bold]      {kb_info['kibana_url']}")
            console.print(f"[bold]Space:[/bold]           {kb_info['space']}")
            console.print(f"[bold]Detection Rules:[/bold] {kb_info['rules_total']}")
        else:
            console.print("\n[dim]KIBANA_URL not set — skipped Kibana Security check.[/dim]")
        console.print()
    except Exception as exc:
        console.print(f"\n[bold red]✗ Connection failed:[/bold red] {exc}\n", style="red")
        raise click.Abort()


@elastic.command()
@_common_auth_options
def config(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
) -> None:
    """Show current Elastic configuration and test connectivity."""
    console.print("\n[bold]Elastic Stack / SIEM Configuration:[/bold]\n")

    env_es = es_url or os.getenv("ELASTIC_URL")
    env_kb = kibana_url or os.getenv("KIBANA_URL")
    env_cid = cloud_id or os.getenv("ELASTIC_CLOUD_ID")
    env_key = api_key or os.getenv("ELASTIC_API_KEY")
    env_space = kibana_space or os.getenv("KIBANA_SPACE") or "default"
    env_ca = ca_certs or os.getenv("ELASTIC_CA_CERTS")
    env_verify = os.getenv("ELASTIC_VERIFY_SSL", "true") if verify_ssl is None else str(verify_ssl).lower()

    console.print(f"[bold]ELASTIC_URL:[/bold]        {env_es or '[dim]Not set[/dim]'}")
    console.print(f"[bold]KIBANA_URL:[/bold]         {env_kb or '[dim]Not set[/dim]'}")
    console.print(f"[bold]ELASTIC_CLOUD_ID:[/bold]   {'[green]Set[/green]' if env_cid else '[dim]Not set[/dim]'}")
    console.print(f"[bold]ELASTIC_API_KEY:[/bold]    {'[green]Set (API key auth)[/green]' if env_key else '[red]Not set[/red]'}")
    console.print(f"[bold]KIBANA_SPACE:[/bold]       {env_space}")
    console.print(f"[bold]ELASTIC_CA_CERTS:[/bold]   {env_ca or '[dim]System default[/dim]'}")
    console.print(f"[bold]ELASTIC_VERIFY_SSL:[/bold] {env_verify}")

    if env_key and (env_es or env_cid):
        console.print("\n[dim]Testing connection...[/dim]")
        try:
            client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
            info = client.test_connection()
            console.print(f"[bold green]✓ Connected ({info['deployment_type']}, {info['version']})[/bold green]\n")
        except Exception as exc:
            console.print(f"[bold red]✗ Connection failed:[/bold red] {exc}\n")
    else:
        console.print("\n[yellow]⚠ Set ELASTIC_URL (or ELASTIC_CLOUD_ID) and ELASTIC_API_KEY to connect[/yellow]\n")


@elastic.command()
@click.argument("pattern", default="*")
@_common_auth_options
@click.option("--include-hidden", is_flag=True, help="Include hidden indices and data streams (e.g., .alerts-security.*)")
@click.option("--format", "output_format", type=click.Choice(["table", "json", "list"]), default="table", help="Output format")
def indices(
    pattern: str,
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    include_hidden: bool,
    output_format: str,
) -> None:
    """List available Elasticsearch data streams, indices, and aliases."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        resolved = client.list_indices(pattern=pattern, include_hidden=include_hidden)

        if output_format == "json":
            click.echo(json.dumps(resolved, indent=2))
            return

        rows: List[dict[str, Any]] = []
        for ds in resolved.get("data_streams", []):
            rows.append({"type": "data_stream", "name": ds.get("name", ""), "timestamp_field": ds.get("timestamp_field", "@timestamp")})
        for idx in resolved.get("indices", []):
            if idx.get("data_stream"):
                continue  # backing index already represented by its data stream
            rows.append({"type": "index", "name": idx.get("name", ""), "timestamp_field": ""})
        for alias in resolved.get("aliases", []):
            rows.append({"type": "alias", "name": alias.get("name", ""), "timestamp_field": ""})

        rows.sort(key=lambda r: (r["type"], r["name"]))

        if output_format == "list":
            for r in rows:
                console.print(f"  • [{r['type']}] {r['name']}")
            return

        _render_rows_table(f"Elastic Targets matching '{pattern}' ({len(rows)} total)", rows, max_rows=200)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command()
@click.argument("target", default="logs-*")
@_common_auth_options
@click.option("--fields", "field_pattern", default="*", help="Field wildcard pattern (e.g., 'process.*', 'host.*')")
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table", help="Output format")
def fields(
    target: str,
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    field_pattern: str,
    output_format: str,
) -> None:
    """Inspect field mappings and capabilities (ECS discovery) for an index/data stream."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        caps = client.get_fields(target=target, fields=field_pattern)

        if output_format == "json":
            click.echo(json.dumps(caps, indent=2))
            return

        rows = [
            {
                "field": name,
                "types": ", ".join(spec["types"]),
                "searchable": spec["searchable"],
                "aggregatable": spec["aggregatable"],
            }
            for name, spec in caps.items()
        ]
        _render_rows_table(f"Fields for '{target}' matching '{field_pattern}' ({len(rows)} fields)", rows, max_rows=200)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


def _run_esql_command(
    query: str,
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    time_from: Optional[str],
    time_to: Optional[str],
    limit: Optional[int],
    output_format: str,
    use_async: bool,
    drop_null_columns: bool,
    time_zone: Optional[str],
    max_wait: int,
) -> None:
    """Shared implementation for `athf elastic esql` and `athf elastic search`."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)

        effective_query = query.strip()
        if limit is not None and not _LIMIT_PATTERN.search(effective_query):
            effective_query = f"{effective_query}\n| LIMIT {limit}"

        filter_dsl = build_time_filter(start=time_from, end=time_to)

        api_format = output_format if output_format in ("csv", "tsv", "txt") else "json"
        if use_async:
            if api_format != "json":
                raise click.UsageError("Async ES|QL queries only support --format json or table.")
            result = client.esql_async(
                effective_query,
                filter_dsl=filter_dsl,
                time_zone=time_zone,
                drop_null_columns=drop_null_columns,
                max_wait=max_wait,
            )
        else:
            result = client.esql(
                effective_query,
                filter_dsl=filter_dsl,
                time_zone=time_zone,
                drop_null_columns=drop_null_columns,
                output_format=api_format,
            )

        if api_format != "json":
            click.echo(result["raw"])
            return

        if output_format == "json":
            click.echo(json.dumps(result, indent=2, default=str))
        else:
            rows = result.get("rows", [])
            _render_rows_table(
                f"ES|QL Results ({result.get('row_count', 0)} rows, {result.get('took_ms', 0)}ms)",
                rows,
                max_rows=limit or 200,
            )
    except TimeoutError as exc:
        console.print(f"\n[bold red]Timeout:[/bold red] {exc}", style="red")
        raise click.Abort()
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command()
@click.argument("query")
@_common_auth_options
@click.option("--from", "time_from", default=None, help="Start time filter on @timestamp (e.g., 'now-7d', '2026-01-01T00:00:00Z')")
@click.option("--to", "time_to", default=None, help="End time filter on @timestamp (e.g., 'now')")
@click.option("--limit", default=None, type=int, help="Append '| LIMIT N' if the query has no LIMIT stage")
@click.option("--format", "output_format", type=click.Choice(["json", "table", "csv", "tsv", "txt"]), default="json", help="Output format")
@click.option("--async-query/--sync-query", "use_async", default=False, help="Use POST /_query/async for long-running queries")
@click.option("--drop-null-columns", is_flag=True, help="Omit columns whose values are all null")
@click.option("--time-zone", default=None, help="IANA time zone (e.g., 'UTC', 'America/New_York')")
@click.option("--max-wait", default=300, type=int, help="Max wait seconds for --async-query")
def esql(
    query: str,
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    time_from: Optional[str],
    time_to: Optional[str],
    limit: Optional[int],
    output_format: str,
    use_async: bool,
    drop_null_columns: bool,
    time_zone: Optional[str],
    max_wait: int,
) -> None:
    """Execute an ES|QL (Elasticsearch Query Language) query (primary query store)."""
    _run_esql_command(
        query, es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl,
        time_from, time_to, limit, output_format, use_async, drop_null_columns, time_zone, max_wait,
    )


@elastic.command()
@click.argument("query")
@_common_auth_options
@click.option("--from", "time_from", default=None, help="Start time filter on @timestamp (e.g., 'now-7d')")
@click.option("--to", "time_to", default=None, help="End time filter on @timestamp (e.g., 'now')")
@click.option("--limit", default=None, type=int, help="Append '| LIMIT N' if the query has no LIMIT stage")
@click.option("--format", "output_format", type=click.Choice(["json", "table", "csv", "tsv", "txt"]), default="json", help="Output format")
@click.option("--async-query/--sync-query", "use_async", default=False, help="Use POST /_query/async for long-running queries")
@click.option("--drop-null-columns", is_flag=True, help="Omit columns whose values are all null")
@click.option("--time-zone", default=None, help="IANA time zone")
@click.option("--max-wait", default=300, type=int, help="Max wait seconds for --async-query")
def search(
    query: str,
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    time_from: Optional[str],
    time_to: Optional[str],
    limit: Optional[int],
    output_format: str,
    use_async: bool,
    drop_null_columns: bool,
    time_zone: Optional[str],
    max_wait: int,
) -> None:
    """Execute an ES|QL query (alias for 'athf elastic esql')."""
    _run_esql_command(
        query, es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl,
        time_from, time_to, limit, output_format, use_async, drop_null_columns, time_zone, max_wait,
    )


@elastic.command()
@click.argument("index")
@click.argument("query")
@_common_auth_options
@click.option("--from", "time_from", default="now-24h", help="Start time filter on @timestamp (default: now-24h)")
@click.option("--to", "time_to", default="now", help="End time filter on @timestamp (default: now)")
@click.option("--size", default=100, type=int, help="Maximum matching events/sequences to return")
@click.option("--fetch-size", default=1000, type=int, help="Maximum events to fetch per batch for sequences")
@click.option("--format", "output_format", type=click.Choice(["json", "table"]), default="json", help="Output format")
@click.option("--async-query/--sync-query", "use_async", default=False, help="Poll async EQL search if it exceeds timeout")
@click.option("--max-wait", default=300, type=int, help="Max wait seconds for --async-query")
def eql(
    index: str,
    query: str,
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    time_from: str,
    time_to: str,
    size: int,
    fetch_size: int,
    output_format: str,
    use_async: bool,
    max_wait: int,
) -> None:
    """Execute an EQL (Event Query Language) single-event or sequence query."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        filter_dsl = build_time_filter(start=time_from, end=time_to)
        result = client.eql(
            index=index,
            query=query,
            size=size,
            fetch_size=fetch_size,
            filter_dsl=filter_dsl,
            use_async=use_async,
            max_wait=max_wait,
        )

        if output_format == "json":
            click.echo(json.dumps(result, indent=2, default=str))
            return

        if result["sequences"]:
            rows = [
                {
                    "sequence": idx + 1,
                    "join_keys": json.dumps(seq["join_keys"]),
                    "event_count": len(seq["events"]),
                    "timestamps": ", ".join(str(e.get("@timestamp", "")) for e in seq["events"]),
                }
                for idx, seq in enumerate(result["sequences"])
            ]
            _render_rows_table(f"EQL Sequences ({len(rows)} matched, {result['took_ms']}ms)", rows, max_rows=size)
        else:
            rows = [
                {
                    "@timestamp": ev.get("@timestamp", ""),
                    "host.name": (ev.get("host") or {}).get("name", "") if isinstance(ev.get("host"), dict) else ev.get("host.name", ""),
                    "event.category": ev.get("event", {}).get("category", "") if isinstance(ev.get("event"), dict) else ev.get("event.category", ""),
                    "process.name": (ev.get("process") or {}).get("name", "") if isinstance(ev.get("process"), dict) else ev.get("process.name", ""),
                    "user.name": (ev.get("user") or {}).get("name", "") if isinstance(ev.get("user"), dict) else ev.get("user.name", ""),
                }
                for ev in result["events"]
            ]
            _render_rows_table(f"EQL Events ({len(rows)} matched, {result['took_ms']}ms)", rows, max_rows=size)
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command()
@_common_auth_options
@click.option("--status", type=click.Choice(["open", "acknowledged", "closed"]), default=None, help="Filter by alert workflow status")
@click.option("--severity", type=click.Choice(["low", "medium", "high", "critical"]), default=None, help="Filter by alert severity")
@click.option("--rule", "rule_name", default=None, help="Filter by detection rule name")
@click.option("--since", default="now-7d", help="Lookback start time (default: now-7d)")
@click.option("--size", default=50, type=int, help="Maximum alerts to return")
@click.option("--format", "output_format", type=click.Choice(["json", "table"]), default="json", help="Output format")
def alerts(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    status: Optional[str],
    severity: Optional[str],
    rule_name: Optional[str],
    since: str,
    size: int,
    output_format: str,
) -> None:
    """Search Elastic Security detection alerts (Kibana SIEM API)."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        result = client.search_alerts(
            status=status,
            severity=severity,
            rule_name=rule_name,
            since=since,
            size=size,
        )

        if output_format == "json":
            click.echo(json.dumps(result, indent=2, default=str))
            return

        rows = []
        for alert in result["alerts"]:
            kibana_alert = (alert.get("kibana") or {}).get("alert") or {}
            rule = kibana_alert.get("rule") or {}
            rows.append(
                {
                    "@timestamp": alert.get("@timestamp", ""),
                    "severity": kibana_alert.get("severity", ""),
                    "status": kibana_alert.get("workflow_status", ""),
                    "rule": rule.get("name", ""),
                    "host": (alert.get("host") or {}).get("name", ""),
                }
            )
        _render_rows_table(f"Elastic Security Alerts ({result['count']} of {result['total']})", rows, max_rows=size)
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command()
@_common_auth_options
@click.option("--filter", "filter_query", default=None, help="KQL filter for rules (e.g., 'alert.attributes.enabled:true')")
@click.option("--page", default=1, type=int, help="Page number")
@click.option("--per-page", default=20, type=int, help="Rules per page")
@click.option("--format", "output_format", type=click.Choice(["json", "table"]), default="json", help="Output format")
def rules(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    filter_query: Optional[str],
    page: int,
    per_page: int,
    output_format: str,
) -> None:
    """List Elastic Security detection rules (supports GATES Additive checks)."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        result = client.list_rules(filter_query=filter_query, page=page, per_page=per_page)

        if output_format == "json":
            click.echo(json.dumps(result, indent=2, default=str))
            return

        rows = [
            {
                "rule_id": r.get("rule_id", ""),
                "name": r.get("name", ""),
                "type": r.get("type", ""),
                "severity": r.get("severity", ""),
                "enabled": r.get("enabled", False),
            }
            for r in result["rules"]
        ]
        _render_rows_table(f"Elastic Security Rules (page {page}, {result['total']} total)", rows, max_rows=per_page)
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command()
@_common_auth_options
@click.option("--status", type=click.Choice(["open", "in-progress", "closed"]), default=None, help="Filter by case status")
@click.option("--severity", type=click.Choice(["low", "medium", "high", "critical"]), default=None, help="Filter by case severity")
@click.option("--tag", "tags", multiple=True, help="Filter by tag (repeatable)")
@click.option("--search", "search_text", default=None, help="Search string for case title/description")
@click.option("--page", default=1, type=int, help="Page number")
@click.option("--per-page", default=20, type=int, help="Cases per page")
@click.option("--format", "output_format", type=click.Choice(["json", "table"]), default="json", help="Output format")
def cases(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    status: Optional[str],
    severity: Optional[str],
    tags: Tuple[str, ...],
    search_text: Optional[str],
    page: int,
    per_page: int,
    output_format: str,
) -> None:
    """List Elastic Security cases."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        result = client.list_cases(
            status=status,
            severity=severity,
            tags=list(tags) if tags else None,
            search=search_text,
            page=page,
            per_page=per_page,
        )

        if output_format == "json":
            click.echo(json.dumps(result, indent=2, default=str))
            return

        rows = [
            {
                "id": c.get("id", ""),
                "title": c.get("title", ""),
                "status": c.get("status", ""),
                "severity": c.get("severity", ""),
                "tags": ", ".join(c.get("tags") or []),
            }
            for c in result["cases"]
        ]
        _render_rows_table(f"Elastic Security Cases (page {page}, {result['total']} total)", rows, max_rows=per_page)
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command("case-create")
@_common_auth_options
@click.option("--title", required=True, help="Case title (max 160 chars)")
@click.option("--description", required=True, help="Case description (Markdown supported)")
@click.option("--severity", type=click.Choice(["low", "medium", "high", "critical"]), default="medium", help="Case severity")
@click.option("--tag", "tags", multiple=True, help="Case tags (repeatable)")
def case_create(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    title: str,
    description: str,
    severity: str,
    tags: Tuple[str, ...],
) -> None:
    """Create an Elastic Security case from hunt findings."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        created = client.create_case(
            title=title,
            description=description,
            severity=severity,
            tags=list(tags) if tags else None,
        )
        click.echo(json.dumps(created, indent=2, default=str))
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()


@elastic.command()
@_common_auth_options
@click.option("--list-id", default=None, help="Fetch items for a specific exception list_id")
@click.option("--namespace-type", type=click.Choice(["single", "agnostic"]), default="single", help="Exception list namespace type")
@click.option("--filter", "filter_query", default=None, help="Filter query when listing exception containers")
@click.option("--page", default=1, type=int, help="Page number")
@click.option("--per-page", default=20, type=int, help="Results per page")
@click.option("--format", "output_format", type=click.Choice(["json", "table"]), default="json", help="Output format")
def exceptions(
    es_url: Optional[str],
    kibana_url: Optional[str],
    cloud_id: Optional[str],
    api_key: Optional[str],
    kibana_space: Optional[str],
    ca_certs: Optional[str],
    verify_ssl: Optional[bool],
    list_id: Optional[str],
    namespace_type: str,
    filter_query: Optional[str],
    page: int,
    per_page: int,
    output_format: str,
) -> None:
    """List Elastic Security exception lists or items inside a list."""
    try:
        client = get_client(es_url, kibana_url, cloud_id, api_key, kibana_space, ca_certs, verify_ssl)
        if list_id:
            result = client.list_exception_items(
                list_id=list_id,
                namespace_type=namespace_type,
                page=page,
                per_page=per_page,
            )
            if output_format == "json":
                click.echo(json.dumps(result, indent=2, default=str))
                return
            rows = [
                {
                    "item_id": i.get("item_id", ""),
                    "name": i.get("name", ""),
                    "type": i.get("type", ""),
                    "description": i.get("description", ""),
                }
                for i in result["items"]
            ]
            _render_rows_table(f"Exception Items in '{list_id}' ({result['total']} total)", rows, max_rows=per_page)
        else:
            result = client.list_exception_lists(filter_query=filter_query, page=page, per_page=per_page)
            if output_format == "json":
                click.echo(json.dumps(result, indent=2, default=str))
                return
            rows = [
                {
                    "list_id": e.get("list_id", ""),
                    "name": e.get("name", ""),
                    "type": e.get("type", ""),
                    "namespace_type": e.get("namespace_type", ""),
                }
                for e in result["exception_lists"]
            ]
            _render_rows_table(f"Elastic Security Exception Lists ({result['total']} total)", rows, max_rows=per_page)
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}", style="red")
        raise click.Abort()
