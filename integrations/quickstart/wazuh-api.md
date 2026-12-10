# Wazuh Native API Reference

Details for the `athf wazuh` commands and the underlying `WazuhClient`. The Wazuh
indexer is an OpenSearch distribution; queries use `query_string` (Lucene) syntax
and the OpenSearch time semantics.

## Commands

```bash
athf wazuh test                 # Verify connectivity and auth
athf wazuh indexes              # List indices (--format list|json|table)
athf wazuh search '<query>'     # Run a query_string search
athf wazuh config               # Show env configuration and test connection
```

### search options

| Option | Default | Meaning |
| --- | --- | --- |
| `--index` | `wazuh-alerts-*` | Index or index pattern to search |
| `--earliest` | `now-24h` | Start of range (OpenSearch date math) |
| `--latest` | `now` | End of range |
| `--count` | `100` | Maximum results |
| `--format` | `json` | `json`, `table`, or `raw` |

Credentials come from `--host/--user/--password` or the `WAZUH_HOST`,
`WAZUH_USER`, `WAZUH_PASSWORD` environment variables. SSL verification follows
`--verify-ssl/--no-verify-ssl` or `WAZUH_VERIFY_SSL` (default `true`).

## Common Fields

| Field | Example |
| --- | --- |
| `rule.level` | `rule.level:>=12` |
| `rule.id` | `rule.id:5710` |
| `rule.groups` | `rule.groups:authentication_failed` |
| `rule.description` | `rule.description:"sshd: authentication failed"` |
| `agent.name` / `agent.ip` | `agent.name:DC01` |
| `data.srcip` | `data.srcip:10.0.0.5` |
| `data.srcuser` | `data.srcuser:administrator` |
| `data.win.system.eventID` | `data.win.system.eventID:4625` |

## Example Queries

```bash
# Windows failed logons (Event ID 4625) in the archives, last 7 days
athf wazuh search 'data.win.system.eventID:4625' \
  --index "wazuh-archives-*" --earliest "now-7d" --count 500

# High-severity alerts grouped review (pull raw, inspect)
athf wazuh search 'rule.level:>=12' --format table

# Authentication failures from one source
athf wazuh search 'rule.groups:authentication_failed AND data.srcip:10.0.0.5'
```

## Programmatic Use

```python
from athf.core.wazuh_client import create_client_from_env

client = create_client_from_env()      # reads WAZUH_HOST/USER/PASSWORD
client.test_connection()

# Count first, then pull
n = client.count("rule.level:>=12", index="wazuh-alerts-*", earliest_time="now-24h")
if 0 < n <= 1000:
    results = client.search("rule.level:>=12", earliest_time="now-24h", max_count=n)
    for event in results:
        print(event.get("rule", {}).get("description"))
```

## Notes

- The indexer management/API port defaults to `9200`; the client adds it if the
  host has no port.
- OpenSearch search is synchronous, so there is no async/job model like Splunk's.
- Results are each document's `_source` plus `_id` and `_index` for reference.
