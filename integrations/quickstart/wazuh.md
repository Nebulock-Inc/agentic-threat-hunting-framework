# Quickstart: Wazuh (OpenSearch) Native API Integration

This guide shows how to connect ATHF to the Wazuh indexer so Claude Code (or you,
from the CLI) can run hunt queries against your Wazuh data. The Wazuh indexer is
an OpenSearch distribution, so this uses its REST API with a read-only account.

## What You Get

Once configured, `athf wazuh` can:

- **Test** connectivity and authentication to the indexer
- **List** available indices
- **Search** with `query_string` (Lucene) syntax over a bounded time range
- **Count** matching events for count-first scoping

## Prerequisites

- A reachable Wazuh indexer (default port `9200`)
- ATHF installed with the `wazuh` extra: `pip install "agentic-threat-hunting-framework[wazuh]"`

## Setup Steps

### Step 1: Create a Read-Only Indexer User (Least Privilege)

Do **not** connect as `admin`. Create a dedicated read-only role and user scoped
to the hunt indices. You can do this in Dashboards (Security → Roles / Internal
users) or through the Security API.

Create the role:

```bash
curl -k -u admin:<admin-password> -X PUT \
  "https://<indexer-host>:9200/_plugins/_security/api/roles/hunt-readonly" \
  -H 'Content-Type: application/json' \
  -d '{
    "cluster_permissions": ["cluster_composite_ops_ro", "cluster_monitor"],
    "index_permissions": [
      {
        "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
        "allowed_actions": ["read", "indices_monitor"]
      }
    ]
  }'
```

Create the user:

```bash
curl -k -u admin:<admin-password> -X PUT \
  "https://<indexer-host>:9200/_plugins/_security/api/internalusers/hunt-ro" \
  -H 'Content-Type: application/json' \
  -d '{"password": "<choose-a-strong-password>"}'
```

Map the user to the role:

```bash
curl -k -u admin:<admin-password> -X PUT \
  "https://<indexer-host>:9200/_plugins/_security/api/rolesmapping/hunt-readonly" \
  -H 'Content-Type: application/json' \
  -d '{"users": ["hunt-ro"]}'
```

This gives the account read access to the alert and archive indices and nothing
else. It cannot write, delete, or touch the rest of the cluster.

### Step 2: Set Environment Variables

```bash
export WAZUH_HOST="wazuh.example.com"   # host or https://host:9200
export WAZUH_USER="hunt-ro"
export WAZUH_PASSWORD="<the-password-you-set>"
# Lab indexers often use the self-signed cert; disable verification only if needed:
# export WAZUH_VERIFY_SSL="false"
```

You can also pass `--host`, `--user`, and `--password` on each command instead.

### Step 3: Verify

```bash
athf wazuh test
athf wazuh indexes
```

`test` should print the cluster name and version. `indexes` should list your
`wazuh-alerts-*` and `wazuh-archives-*` indices.

## Running Hunt Queries

```bash
# High-severity alerts in the last 24h
athf wazuh search 'rule.level:>=12'

# Authentication failures from the archives over a week, as JSON
athf wazuh search 'rule.groups:authentication_failed' \
  --index "wazuh-archives-*" --earliest "now-7d" --count 1000 --format json
```

See [wazuh-api.md](wazuh-api.md) for the field reference and more query examples,
and [wazuh_example.py](wazuh_example.py) for the programmatic client.

## Security Considerations

- **Read-only account only.** The role above grants no write or delete actions.
- **Bound every query** by time (`--earliest`) and size (`--count`).
- **Never commit credentials.** Use environment variables or a local `.env`.
- **Rotate the password** per your security policy.

## Alerts vs Archives

`wazuh-alerts-*` holds events that fired a rule. `wazuh-archives-*` holds every
decoded event, but only when archiving (`logall_json`) is enabled on the manager.
Hunts for behavior without an existing rule usually need the archives. If a hunt
returns nothing, confirm you are querying the right index before concluding the
activity is absent.
