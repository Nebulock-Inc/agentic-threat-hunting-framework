# AGENTS.md - Elastic Stack & Elastic SIEM Integration Context for AI Assistants

**Purpose:** Provides AI assistant context for executing threat hunting queries against **Elastic Stack 8.x / 9.x** (Elastic Cloud Hosted or self-managed) and **Elastic Cloud Serverless** using ATHF's native Elastic CLI and MCP tools.

---

## Query Execution Method

**PRIMARY METHODS:**
- **CLI:** `athf elastic esql` (primary) and `athf elastic eql` (sequence hunting)
- **MCP:** `athf_elastic_esql`, `athf_elastic_eql`, `athf_elastic_indices`, `athf_elastic_fields`, `athf_elastic_alerts`, `athf_elastic_rules`, `athf_elastic_cases`, `athf_elastic_exceptions`

AI assistants MUST use the `athf elastic` CLI or `athf-mcp` tools rather than raw `curl`/HTTP requests. They automatically handle:
- **API key authentication** (`Authorization: ApiKey <key>`, plus `kbn-xsrf: true` for Kibana — Basic Auth is never used)
- **Elastic Stack 8.x/9.x & Serverless compatibility** (including `/_resolve/index`, `/_query`, `/_query/async`, and `/_eql/search`)
- **Time-range filters** (`--from` / `--to`), result caps (`| LIMIT`), and structured JSON/table output

**✅ CORRECT — Use CLI or MCP:**
```bash
athf elastic esql 'FROM logs-windows.security-* | WHERE event.code == "4624" | STATS logins = COUNT(*) BY host.name | SORT logins DESC | LIMIT 50' \
  --from now-7d \
  --to now \
  --format json
```

**❌ WRONG — Don't use raw HTTP calls, Basic Auth, or unbounded `FROM *` queries.**

---

## Authentication (API Key Only)

Elastic integration uses **API key authentication exclusively** (compatible with Elastic Stack 8.x/9.x self-managed, Elastic Cloud Hosted, and Elastic Cloud Serverless):

```bash
export ELASTIC_URL="https://your-project.es.us-east-1.aws.elastic.cloud"
export KIBANA_URL="https://your-project.kb.us-east-1.aws.elastic.cloud"
export ELASTIC_API_KEY="your-encoded-api-key"
# Optional:
# export ELASTIC_CLOUD_ID="deployment:base64..."
# export KIBANA_SPACE="default"
# export ELASTIC_CA_CERTS="/path/to/ca.crt"
# export ELASTIC_VERIFY_SSL="true"
```

**AI assistants should:**
- Assume credentials are already configured in environment variables / `.env`
- Run `athf elastic test` (or `athf_elastic_test`) before starting a hunt session
- Report 401/403 errors clearly to the user with the missing Elastic/Kibana privilege

**AI assistants should NOT:**
- Ask for usernames/passwords or attempt Basic Auth
- Hard-code API keys in hunt files or queries

---

## Standard Elastic Data Streams (ECS)

Always discover live data streams first via `athf elastic indices "logs-*"` and inspect field availability via `athf elastic fields "<target>" --fields "process.*"`.

| Data Stream | Telemetry |
|---|---|
| `logs-endpoint.events.process-*` | Elastic Defend process execution |
| `logs-endpoint.events.file-*` | Elastic Defend file operations |
| `logs-endpoint.events.network-*` | Elastic Defend network connections |
| `logs-endpoint.events.registry-*` | Elastic Defend Windows registry |
| `logs-windows.security-*` | Windows Security Event Log (4624, 4625, 4648, 4768, 4769) |
| `logs-windows.sysmon_operational-*` | Sysmon telemetry (Event IDs 1, 3, 7, 8, 10, 11, 13, 22) |
| `logs-windows.powershell_operational-*` | PowerShell ScriptBlock logging (Event ID 4104) |
| `logs-system.auth-*` / `logs-auditd.*` | Linux & macOS auth and auditd |
| `logs-aws.cloudtrail-*`, `logs-azure.*`, `logs-okta.system-*` | Cloud & IdP audit logs |
| `.alerts-security.alerts-*` | Elastic Security detection alerts (pass `--include-hidden` to `indices`) |

---

## ES|QL Query Guardrails (Primary Query Language)

### 1. Mandatory Time Bounds & Result Limits
- **Always bound `@timestamp`** either inline (`WHERE @timestamp >= NOW() - 7 days`) or via `--from now-7d --to now`
- **Always end raw/tabular queries with `| LIMIT 100`** (or pass `--limit 100`)
- **Project only needed ECS columns** with `| KEEP @timestamp, host.name, user.name, process.name, process.command_line`

### 2. COUNT-FIRST Strategy (Required)

Always count before pulling raw events:

#### Step 1: Baseline Count
```bash
athf elastic esql 'FROM logs-windows.security-* | WHERE event.code == "4624" | STATS total = COUNT(*)' \
  --from now-7d --format json
```

**Decision Tree:**
- `total == 0` → Stop or check data stream/ECS field name with `athf elastic fields`
- `total < 100` → Safe to inspect with `| KEEP ... | LIMIT 100`
- `total 100–1000` → Aggregate by `host.name`, `user.name`, `source.ip` first
- `total > 1000` → Narrow `WHERE` filters before pulling raw rows

#### Step 2: Filtered Aggregation (Example: RDP Lateral Movement)
```bash
athf elastic esql 'FROM logs-windows.security-*
| WHERE event.code == "4624" AND winlog.event_data.LogonType == "10"
| STATS
    logon_count = COUNT(*),
    unique_targets = COUNT_DISTINCT(host.name),
    targets = VALUES(host.name)
  BY source.ip, user.name
| WHERE unique_targets > 3
| SORT unique_targets DESC
| LIMIT 50' --from now-7d --format table
```

#### Step 3: Pull Targeted Events (Only if Anomalies Found)
```bash
athf elastic esql 'FROM logs-windows.security-*
| WHERE event.code == "4624" AND winlog.event_data.LogonType == "10" AND source.ip == "10.0.1.50"
| KEEP @timestamp, host.name, user.name, source.ip, winlog.event_data.WorkstationName
| SORT @timestamp DESC
| LIMIT 100' --from now-7d --format json
```

**STOP after each query** — present findings to the user and wait for feedback before pivoting.

---

## EQL Sequence Hunting (Secondary Query Language)

Use **EQL** (`athf elastic eql` or `athf_elastic_eql`) whenever temporal ordering across multiple events on the same host or process matters:

```bash
athf elastic eql "logs-endpoint.events.*" \
  'sequence by host.id with maxspan=5m
     [process where event.type == "start" and process.name in ("powershell.exe", "pwsh.exe")]
     [file where event.type in ("creation", "change") and file.extension in ("exe", "dll", "ps1")]
     [network where destination.port in (80, 443, 8443)]' \
  --from now-24h --size 50 --format json
```

**EQL Best Practices:**
- Always specify `with maxspan=...` (e.g., `1m`, `5m`, `15m`) on `sequence` queries
- Join on `host.id` or `process.entity_id` (more reliable than `host.name`)
- Scope target index pattern tightly (e.g., `logs-endpoint.events.*`, never `*`)

---

## Elastic Security SIEM Workflows (Kibana API)

Before writing a new detection or completing GATES validation, inspect the live SIEM state:

```bash
# Check recent open high/critical alerts related to your hunt
athf elastic alerts --status open --severity high --since now-7d --format table

# Check existing detection rules (required for GATES Additive gate!)
athf elastic rules --filter "alert.attributes.name:LSASS" --format table

# Check existing exception lists (useful for GATES Tunable gate!)
athf elastic exceptions --format table

# Escalate confirmed/suspected findings into an Elastic Security Case
athf elastic case-create \
  --title "Hunt H-0001: Suspicious macOS Credential Collection" \
  --description "Summary of findings, affected hosts, and ES|QL evidence..." \
  --severity high --tag athf --tag H-0001
```

---

## Common Mistakes to Avoid

| ❌ Wrong | ✅ Correct |
|---|---|
| `FROM *` | `FROM logs-endpoint.events.process-*` |
| Missing `@timestamp` filter | `WHERE @timestamp >= NOW() - 7 days` or `--from now-7d` |
| Missing `LIMIT` | End ES\|QL queries with `\| LIMIT 100` |
| Basic Auth (`user:pass`) | API Key only (`ELASTIC_API_KEY`) |
| Pulling raw events first | Run `STATS COUNT(*)` first (COUNT-FIRST) |
| Legacy non-ECS fields (`EventCode`, `src_ip`) | Use ECS fields (`event.code`, `source.ip`, `host.name`) |

---

## Resources

- **ECS Field Reference:** [knowledge/ECS_SCHEMA_REFERENCE.md](../../knowledge/ECS_SCHEMA_REFERENCE.md)
- **Native Elastic API Quickstart:** [integrations/quickstart/elastic-api.md](../quickstart/elastic-api.md)
- **Elastic MCP Setup:** [integrations/quickstart/elastic-mcp.md](../quickstart/elastic-mcp.md)
- **Elastic Documentation:** https://www.elastic.co/docs
