# Level 3: Generative — Elastic Stack & Elastic SIEM Integration

At Level 3, your AI assistant executes **ES|QL** and **EQL** queries directly against Elasticsearch and interacts with **Elastic Security (Kibana)** for alerts, detection rules, cases, and exception lists — transforming the LOCK workflow from manual copy-paste into tool-integrated hunting.

## How Elastic Integration Enhances the LOCK Workflow

### Learn Phase
- Pull open Elastic Security alerts (`athf elastic alerts` / `athf_elastic_alerts`) and existing rules (`athf elastic rules` / `athf_elastic_rules`) to understand current coverage and alert context.

### Observe Phase
- Verify live data streams (`athf elastic indices "logs-*"`) and ECS field availability (`athf elastic fields "logs-endpoint.events.*"`) before finalizing observables.

### Check Phase
- Run COUNT-FIRST **ES|QL** queries (`athf elastic esql` / `athf_elastic_esql`) for baseline counts, aggregations, and anomaly triage.
- Run **EQL** sequence queries (`athf elastic eql` / `athf_elastic_eql`) for stateful multi-step event correlation.

### Keep Phase
- Escalate confirmed or suspected findings directly into Elastic Security Cases (`athf elastic case-create`) and check existing rules/exceptions before running GATES (`/gates --hunt H-XXXX`).

---

## Getting Started

ATHF provides two seamless ways to connect to **Elastic Stack 8.x / 9.x** (Elastic Cloud Hosted or self-managed) and **Elastic Cloud Serverless** — both using **API key authentication exclusively** (Basic Auth is not supported):

### Option 1: Native Elastic CLI & Python Client (`athf elastic`)

Best for CLI workflows, scripts, CI/CD, and direct agent terminal execution.

**[Start with Native Elastic API Integration →](quickstart/elastic-api.md)**

```bash
export ELASTIC_URL="https://your-project.es.us-east-1.aws.elastic.cloud"
export KIBANA_URL="https://your-project.kb.us-east-1.aws.elastic.cloud"
export ELASTIC_API_KEY="your-encoded-api-key"

athf elastic test
athf elastic indices "logs-*"
athf elastic esql 'FROM logs-endpoint.events.process-* | STATS c = COUNT(*) BY process.name | SORT c DESC | LIMIT 10' --from now-24h
```

### Option 2: MCP Integration (`athf-mcp` & Elastic Agent Builder MCP)

Best for AI assistants (Claude Code, Cursor, Windsurf, Copilot) executing queries and hunting operations directly via MCP tools.

**[Start with Elastic MCP Integration →](quickstart/elastic-mcp.md)**

**Recommendation:** Use both — `athf-mcp` (and optionally Elastic Agent Builder MCP) for interactive AI sessions, and `athf elastic` CLI for scripts and terminal workflows.

---

## Quick Example

### Without Elastic Integration (Level 2)
```
You: "Search for SSH brute force attempts"
AI: "Here's an ES|QL query you can run in Kibana Discover:
FROM logs-system.auth-* | WHERE event.outcome == \"failure\" | STATS c = COUNT(*) BY source.ip | LIMIT 100"
You: [Copies query to Kibana, runs it, pastes results back]
```

### With Elastic Integration (Level 3)
```
You: "Search for SSH brute force attempts"
AI: [Executes ES|QL via athf_elastic_esql]
"Found 3 source IPs with high failure rates over the past 24h:
- 203.0.113.45 (127 attempts)
- 198.51.100.22 (89 attempts)
- 192.0.2.15 (67 attempts)

203.0.113.45 also matched 2 open Elastic Security alerts. Should I pivot to
logs-endpoint.events.process-* on the affected hosts?"
```

---

## Security Considerations

- **API Key Only:** Use dedicated, time-limited Elasticsearch/Serverless API keys; never use username/password Basic Auth.
- **Least Privilege:** Grant `read` + `view_index_metadata` on hunting data streams (`logs-*`, `.alerts-security.alerts-*`), `monitor` cluster privilege, and scoped Kibana Security privileges.
- **Guardrails:** Follow [elastic/AGENTS.md](elastic/AGENTS.md) — always apply `@timestamp` bounds, COUNT-FIRST queries, and `LIMIT` caps.
