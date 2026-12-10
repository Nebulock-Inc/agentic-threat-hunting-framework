"""Wazuh integration commands for ATHF.

This module provides CLI commands for interacting with the Wazuh indexer
(OpenSearch) via its REST API. It mirrors the Splunk integration so the same
hunt-execution workflow applies to Wazuh deployments.
"""

import json
import os
from typing import Optional

import click
from rich.console import Console
from rich.table import Table

from athf.core.wazuh_client import DEFAULT_INDEX, WazuhClient

console = Console()


def get_client(host: Optional[str], user: Optional[str], password: Optional[str], verify_ssl: Optional[bool]) -> WazuhClient:
    """Get a Wazuh client from CLI args or environment variables.

    Args:
        host: Wazuh indexer host (from CLI)
        user: Indexer username (from CLI)
        password: Indexer password (from CLI)
        verify_ssl: Whether to verify SSL (None to read from env)

    Returns:
        Configured WazuhClient

    Raises:
        click.UsageError: If credentials are not provided
    """
    # Try CLI args first, fall back to environment
    if not host:
        host = os.getenv("WAZUH_HOST")
    if not user:
        user = os.getenv("WAZUH_USER")
    if not password:
        password = os.getenv("WAZUH_PASSWORD")

    # Read verify_ssl from environment if not provided via CLI
    if verify_ssl is None:
        env_verify = os.getenv("WAZUH_VERIFY_SSL", "true")
        verify_ssl = env_verify.lower() in ("true", "1", "yes")

    if not host or not user or not password:
        raise click.UsageError(
            "Wazuh credentials required. Provide via:\n"
            "  • CLI: --host, --user and --password flags\n"
            "  • Environment: WAZUH_HOST, WAZUH_USER and WAZUH_PASSWORD variables\n"
            "  • Config file: Create .env with credentials"
        )

    return WazuhClient(host=host, user=user, password=password, verify_ssl=verify_ssl)


@click.group()
def wazuh() -> None:
    """Wazuh indexer (OpenSearch) REST API integration.

    \b
    Run hunt queries against the Wazuh indexer directly from the ATHF CLI.

    \b
    Setup:
      1. Create a read-only indexer user (least privilege):
         Dashboards → Security → Internal users, or the Security API.
         Grant it read + indices_monitor on wazuh-alerts-* and wazuh-archives-*.

      2. Set environment variables (recommended):
         export WAZUH_HOST="wazuh.example.com"
         export WAZUH_USER="hunt-ro"
         export WAZUH_PASSWORD="your-password"

      3. Or use --host, --user and --password flags with each command

    \b
    Examples:
      # Test connection
      athf wazuh test

      # List available indices
      athf wazuh indexes

      # Execute a query (query_string / Lucene syntax)
      athf wazuh search 'rule.level:>=12'

      # Query the archives index over a time range
      athf wazuh search 'rule.groups:authentication_failed' \\
        --index "wazuh-archives-*" --earliest "now-7d" --count 100
    """


@wazuh.command()
@click.option("--host", envvar="WAZUH_HOST", help="Wazuh indexer host (e.g., wazuh.example.com)")
@click.option("--user", envvar="WAZUH_USER", help="Indexer username (read-only account)")
@click.option("--password", envvar="WAZUH_PASSWORD", help="Indexer password")
@click.option("--verify-ssl/--no-verify-ssl", default=None, help="Verify SSL certificates")
def test(host: Optional[str], user: Optional[str], password: Optional[str], verify_ssl: Optional[bool]) -> None:
    """Test the Wazuh indexer connection and authentication.

    \b
    Validates that:
      • Host is reachable
      • Credentials are valid
      • API access is working

    \b
    Example:
      athf wazuh test
    """
    try:
        client = get_client(host, user, password, verify_ssl)
        info = client.test_connection()

        console.print("\n[bold green]✓ Connection successful![/bold green]\n")

        version = info.get("version", {}) if isinstance(info, dict) else {}
        console.print(f"[bold]Cluster:[/bold] {info.get('cluster_name', 'N/A')}")
        console.print(f"[bold]Node:[/bold] {info.get('name', 'N/A')}")
        console.print(f"[bold]Version:[/bold] {version.get('number', 'N/A')}")
        console.print(f"[bold]Distribution:[/bold] {version.get('distribution', 'N/A')}")

    except Exception as e:
        console.print(f"\n[bold red]✗ Connection failed:[/bold red] {e}\n", style="red")
        raise click.Abort()


@wazuh.command()
@click.option("--host", envvar="WAZUH_HOST", help="Wazuh indexer host")
@click.option("--user", envvar="WAZUH_USER", help="Indexer username")
@click.option("--password", envvar="WAZUH_PASSWORD", help="Indexer password")
@click.option("--verify-ssl/--no-verify-ssl", default=None, help="Verify SSL certificates")
@click.option("--format", "output_format", type=click.Choice(["table", "json", "list"]), default="list", help="Output format")
def indexes(
    host: Optional[str], user: Optional[str], password: Optional[str], verify_ssl: Optional[bool], output_format: str
) -> None:
    """List available indices.

    \b
    Shows all indices accessible with the current credentials.

    \b
    Example:
      athf wazuh indexes
      athf wazuh indexes --format json
    """
    try:
        client = get_client(host, user, password, verify_ssl)
        index_list = client.get_indexes()

        if not index_list:
            console.print("[yellow]No indices found[/yellow]")
            return

        if output_format == "json":
            click.echo(json.dumps({"indices": index_list}, indent=2))
        elif output_format == "table":
            table = Table(title=f"Wazuh Indices ({len(index_list)} total)")
            table.add_column("Index Name", style="cyan")
            for idx in sorted(index_list):
                table.add_row(idx)
            console.print(table)
        else:  # list
            console.print(f"\n[bold]Available Indices ({len(index_list)}):[/bold]\n")
            for idx in sorted(index_list):
                console.print(f"  • {idx}")
            console.print()

    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}", style="red")
        raise click.Abort()


@wazuh.command()
@click.argument("query")
@click.option("--host", envvar="WAZUH_HOST", help="Wazuh indexer host")
@click.option("--user", envvar="WAZUH_USER", help="Indexer username")
@click.option("--password", envvar="WAZUH_PASSWORD", help="Indexer password")
@click.option("--verify-ssl/--no-verify-ssl", default=None, help="Verify SSL certificates")
@click.option("--index", default=DEFAULT_INDEX, help="Index or index pattern (default: wazuh-alerts-*)")
@click.option("--earliest", default="now-24h", help="Earliest time, OpenSearch date math (e.g., 'now-24h')")
@click.option("--latest", default="now", help="Latest time (e.g., 'now')")
@click.option("--count", default=100, type=int, help="Maximum results to return")
@click.option("--format", "output_format", type=click.Choice(["json", "table", "raw"]), default="json", help="Output format")
def search(
    query: str,
    host: Optional[str],
    user: Optional[str],
    password: Optional[str],
    verify_ssl: Optional[bool],
    index: str,
    earliest: str,
    latest: str,
    count: int,
    output_format: str,
) -> None:
    """Execute a search query against the Wazuh indexer.

    \b
    Uses query_string (Lucene) syntax. An empty query matches everything in
    the time range. Hunt data is often in wazuh-archives-*, not wazuh-alerts-*.

    \b
    Query Examples:
      'rule.level:>=12'
      'rule.groups:authentication_failed AND data.srcip:10.0.0.5'
      'data.win.system.eventID:4625'

    \b
    Time Format Examples (OpenSearch date math):
      --earliest "now-1h"          (last hour)
      --earliest "now-7d"          (last 7 days)
      --earliest "2026-01-01T00:00:00"  (absolute time)

    \b
    Examples:
      # Basic search
      athf wazuh search 'rule.level:>=12'

      # Search the archives over a week
      athf wazuh search 'rule.groups:authentication_failed' \\
        --index "wazuh-archives-*" --earliest "now-7d" --count 1000

      # JSON output for parsing
      athf wazuh search 'rule.level:>=12' --format json
    """
    try:
        client = get_client(host, user, password, verify_ssl)

        console.print(f"\n[bold]Executing query:[/bold] {query}")
        console.print(f"[bold]Index:[/bold] {index}")
        console.print(f"[bold]Time range:[/bold] {earliest} to {latest}")
        console.print(f"[bold]Max results:[/bold] {count}\n")

        results = client.search(query=query, index=index, earliest_time=earliest, latest_time=latest, max_count=count)

        if not results:
            console.print("[yellow]No results found[/yellow]")
            return

        console.print(f"[green]✓ Found {len(results)} results[/green]\n")

        if output_format == "json":
            click.echo(json.dumps(results, indent=2, default=str))
        elif output_format == "table":
            all_fields: set[str] = set()
            for result in results:
                all_fields.update(result.keys())

            table = Table(title=f"Search Results ({len(results)} events)")
            for field in sorted(all_fields):
                table.add_column(field, overflow="fold")

            for result in results[:count]:
                row = [str(result.get(field, "")) for field in sorted(all_fields)]
                table.add_row(*row)

            console.print(table)
        else:  # raw
            for i, result in enumerate(results, 1):
                console.print(f"[bold cyan]Event {i}:[/bold cyan]")
                for key, value in result.items():
                    console.print(f"  {key}: {value}")
                console.print()

    except Exception as e:
        console.print(f"\n[bold red]Error:[/bold red] {e}", style="red")
        raise click.Abort()


@wazuh.command()
@click.option("--host", envvar="WAZUH_HOST", help="Wazuh indexer host")
@click.option("--user", envvar="WAZUH_USER", help="Indexer username")
@click.option("--password", envvar="WAZUH_PASSWORD", help="Indexer password")
@click.option("--verify-ssl/--no-verify-ssl", default=None, help="Verify SSL certificates")
def config(host: Optional[str], user: Optional[str], password: Optional[str], verify_ssl: Optional[bool]) -> None:
    """Show the current Wazuh configuration.

    \b
    Displays configuration from environment variables and validates credentials.

    \b
    Example:
      athf wazuh config
    """
    console.print("\n[bold]Wazuh Configuration:[/bold]\n")

    env_host = os.getenv("WAZUH_HOST")
    env_user = os.getenv("WAZUH_USER")
    env_password = os.getenv("WAZUH_PASSWORD")
    env_verify = os.getenv("WAZUH_VERIFY_SSL", "true")

    console.print(f"[bold]WAZUH_HOST:[/bold] {env_host or '[red]Not set[/red]'}")
    console.print(f"[bold]WAZUH_USER:[/bold] {env_user or '[red]Not set[/red]'}")
    console.print(f"[bold]WAZUH_PASSWORD:[/bold] {'[green]Set[/green]' if env_password else '[red]Not set[/red]'}")
    console.print(f"[bold]WAZUH_VERIFY_SSL:[/bold] {env_verify}")

    if (host or env_host) and (user or env_user) and (password or env_password):
        console.print("\n[dim]Testing connection...[/dim]")
        try:
            client = get_client(host, user, password, verify_ssl)
            client.test_connection()
            console.print("[bold green]✓ Connection successful[/bold green]\n")
        except Exception as e:
            console.print(f"[bold red]✗ Connection failed:[/bold red] {e}\n")
    else:
        console.print("\n[yellow]⚠ Missing credentials - cannot test connection[/yellow]\n")
        console.print("[dim]Set WAZUH_HOST, WAZUH_USER and WAZUH_PASSWORD environment variables[/dim]\n")
