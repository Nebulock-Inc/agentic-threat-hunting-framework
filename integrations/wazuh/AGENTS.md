# AGENTS.md - Wazuh Integration Context for AI Assistants

**Purpose:** This file provides AI assistant context for executing threat hunting queries against the Wazuh indexer using ATHF's native API integration.

---

## Query Execution Method

**PRIMARY METHOD: Use the `athf wazuh search` CLI command**

AI assistants MUST use the `athf wazuh search` command for all query execution. This provides:
- Automatic authentication via environment variables
- Result limits and time bounds
- Structured output (JSON, table, raw)
- Retry logic and error handling

**✅ CORRECT - Use CLI:**
```bash
athf wazuh search 'rule.groups:authentication_failed AND data.srcip:10.0.0.5' \
  --index "wazuh-archives-*" \
  --earliest "now-7d" \
  --count 100 \
  --format json
```

**❌ WRONG - Don't use raw HTTP requests or manual curl calls**

---

## Alerts vs Archives: The Index That Trips Everyone Up

Wazuh writes to two different index patterns, and picking the wrong one is the
most common reason a hunt "finds nothing":

- **`wazuh-alerts-*`** holds events that **tripped a rule** (have an alert). This
  is the default and it is where triage-style hunts look.
- **`wazuh-archives-*`** holds **every decoded event**, rule or no rule, but only
  when archiving is enabled (`<logall_json>yes</logall_json>` in the manager).
  Hunts for behavior that does not already have a rule (for example raw
  authentication events, or a specific Windows Event ID) usually need the
  archives, not the alerts.

**Rule of thumb:** if a hunt depends on seeing events that would not have fired an
existing rule, search `wazuh-archives-*`. Confirm archiving is on before
concluding "no data."

---

## Default Index

The `search` and `count` operations default to `wazuh-alerts-*`. Pass
`--index "wazuh-archives-*"` when the hunt needs raw events.

---

## Query Syntax

Queries use **`query_string` (Lucene) syntax**, matched against the Wazuh schema.
Common fields:

- `rule.level` - alert severity (e.g. `rule.level:>=12`)
- `rule.id`, `rule.groups`, `rule.description`
- `agent.name`, `agent.ip`
- `data.srcip`, `data.srcuser`, `data.win.system.eventID`
- `@timestamp` - the time field (handled by `--earliest` / `--latest`)

Example queries:
```
rule.level:>=12
rule.groups:authentication_failed
data.win.system.eventID:4625 AND data.win.eventdata.ipAddress:10.*
```

---

## Query Guardrails

Follow the universal guardrails in the repository root `AGENTS.md`:

- **Count first.** Use `athf wazuh search '<query>' --count 0` style scoping or a
  small `--count` before pulling large result sets.
- **Always keep a time bound.** `--earliest` defaults to `now-24h`; widen it
  deliberately, not by habit.
- **One query at a time**, and stop for analyst review before the next.

---

## Credentials and Least Privilege

- Connect with a **dedicated read-only indexer user**, never the admin account.
- Grant it `read` and `indices_monitor` on `wazuh-alerts-*` and
  `wazuh-archives-*` only, plus `cluster_composite_ops_ro` and `cluster_monitor`.
- Provide credentials through `WAZUH_HOST`, `WAZUH_USER`, `WAZUH_PASSWORD`
  environment variables. Never commit them.

See [../quickstart/wazuh.md](../quickstart/wazuh.md) for the exact setup steps.
