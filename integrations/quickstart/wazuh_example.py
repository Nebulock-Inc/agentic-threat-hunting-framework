#!/usr/bin/env python3
"""Example: Using the Wazuh API integration with ATHF.

This script demonstrates how to programmatically execute Wazuh indexer queries
for threat hunting workflows.

Setup:
    export WAZUH_HOST="wazuh.example.com"
    export WAZUH_USER="hunt-ro"
    export WAZUH_PASSWORD="your-password-here"

Usage:
    python wazuh_example.py
"""

from athf.core.wazuh_client import create_client_from_env


def main():
    """Execute example threat hunting queries."""
    print("🔍 ATHF Wazuh Integration Example\n")

    # Create client from environment variables
    try:
        client = create_client_from_env()
    except ValueError as e:
        print(f"❌ Error: {e}")
        print("\nPlease set the Wazuh environment variables:")
        print("  export WAZUH_HOST='wazuh.example.com'")
        print("  export WAZUH_USER='hunt-ro'")
        print("  export WAZUH_PASSWORD='your-password-here'")
        return

    # Test connection
    print("Testing connection...")
    try:
        info = client.test_connection()
        version = info.get("version", {})
        print(f"✅ Connected to {info.get('cluster_name', 'cluster')} " f"(OpenSearch {version.get('number', 'N/A')})\n")
    except Exception as e:
        print(f"❌ Connection failed: {e}\n")
        return

    # List available indices
    print("Available indices:")
    try:
        indices = client.get_indexes()
        for idx in sorted(indices)[:10]:  # Show first 10
            print(f"  • {idx}")
        if len(indices) > 10:
            print(f"  ... and {len(indices) - 10} more")
        print()
    except Exception as e:
        print(f"❌ Error listing indices: {e}\n")

    # Hunt Example 1: High-severity alerts
    print("=" * 60)
    print("🎯 Hunt Example 1: High-Severity Alerts (rule.level >= 12)")
    print("=" * 60)

    query1 = "rule.level:>=12"
    print(f"\nQuery: {query1}")
    print("Counting first (last 24h)...")

    try:
        total = client.count(query1, index="wazuh-alerts-*", earliest_time="now-24h")
        print(f"Matching events: {total}")
        if total:
            results = client.search(query1, index="wazuh-alerts-*", earliest_time="now-24h", max_count=5)
            print("\nTop results:")
            for i, event in enumerate(results, 1):
                rule = event.get("rule", {})
                agent = event.get("agent", {})
                print(
                    f"{i}. level {rule.get('level', '?')} | {agent.get('name', 'N/A')} | " f"{rule.get('description', 'N/A')}"
                )
        else:
            print("✅ No high-severity alerts in the window")
    except Exception as e:
        print(f"❌ Query failed: {e}")

    print()

    # Hunt Example 2: Authentication failures from the archives
    print("=" * 60)
    print("🎯 Hunt Example 2: Authentication Failures (archives)")
    print("=" * 60)

    query2 = "rule.groups:authentication_failed"
    print(f"\nQuery: {query2}")
    print("Searching wazuh-archives-* (last 7d)...")

    try:
        results = client.search(query2, index="wazuh-archives-*", earliest_time="now-7d", max_count=10)
        if results:
            print(f"\n⚠️  Found {len(results)} authentication failures (showing up to 10):\n")
            for i, event in enumerate(results, 1):
                data = event.get("data", {})
                agent = event.get("agent", {})
                print(
                    f"{i}. src={data.get('srcip', 'N/A')} user={data.get('srcuser', 'N/A')} "
                    f"agent={agent.get('name', 'N/A')}"
                )
        else:
            print("✅ No authentication failures found (confirm archiving is enabled)")
    except Exception as e:
        print(f"❌ Query failed: {e}")

    print("\n" + "=" * 60)
    print("✅ Example complete!")
    print("=" * 60)
    print("\nNext steps:")
    print("  • Adjust queries for your environment and schema")
    print("  • Add findings to hunt files in hunts/ directory")
    print("  • Use 'athf wazuh search' for CLI execution")
    print("  • See integrations/quickstart/wazuh-api.md for more examples")


if __name__ == "__main__":
    main()
