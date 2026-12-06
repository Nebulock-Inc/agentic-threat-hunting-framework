#!/usr/bin/env python3
"""Example script demonstrating ATHF's native ElasticClient (ES|QL, EQL, and Kibana SIEM).

Prerequisites:
    export ELASTIC_URL="https://your-project.es.us-east-1.aws.elastic.cloud"
    export KIBANA_URL="https://your-project.kb.us-east-1.aws.elastic.cloud"
    export ELASTIC_API_KEY="your-encoded-api-key"
"""

import json

from athf.core.elastic_client import build_time_filter, create_client_from_env


def main() -> None:
    client = create_client_from_env()

    # 1. Verify Elasticsearch connection (works on 8.x, 9.x, and Serverless)
    info = client.test_connection()
    print(f"Connected to {info['deployment_type']} ({info['cluster_name']}, version={info['version']})")

    # 2. List log data streams
    resolved = client.list_indices("logs-*")
    streams = [ds["name"] for ds in resolved["data_streams"][:10]]
    print(f"Sample data streams ({len(resolved['data_streams'])} total): {streams}")

    # 3. Execute a COUNT-FIRST ES|QL query
    time_filter = build_time_filter(start="now-24h", end="now")
    esql_result = client.esql(
        'FROM logs-endpoint.events.process-* | STATS count = COUNT(*) BY process.name | SORT count DESC | LIMIT 10',
        filter_dsl=time_filter,
    )
    print("\nTop 10 processes (ES|QL):")
    print(json.dumps(esql_result["rows"], indent=2))

    # 4. Execute an EQL sequence query
    eql_result = client.eql(
        index="logs-endpoint.events.*",
        query=(
            'sequence by host.id with maxspan=5m '
            '[process where event.type == "start" and process.name == "powershell.exe"] '
            '[network where destination.port == 443]'
        ),
        filter_dsl=time_filter,
        size=10,
    )
    print(f"\nEQL sequences matched: {len(eql_result['sequences'])}")

    # 5. Query Elastic Security alerts & detection rules (when KIBANA_URL is set)
    if client.kibana_url:
        alerts = client.search_alerts(status="open", severity="high", since="now-7d", size=5)
        print(f"\nOpen high-severity Elastic Security alerts: {alerts['total']}")
        rules = client.list_rules(per_page=5)
        print(f"Total Elastic Security detection rules: {rules['total']}")


if __name__ == "__main__":
    main()
