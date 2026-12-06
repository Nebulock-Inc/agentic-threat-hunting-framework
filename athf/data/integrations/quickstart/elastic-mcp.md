# Elastic SIEM MCP Server Quickstart

ATHF supports two complementary MCP integrations for Elastic Stack 8.x/9.x and Elastic Cloud Serverless — both using **API key authentication**:

1. **ATHF Built-in MCP Server (`athf-mcp`)** — exposes 26 tools covering both hunt memory (`athf_hunt_*`, `athf_similar`, `athf_context`, `athf_research_*`) and native Elastic SIEM execution (`athf_elastic_esql`, `athf_elastic_eql`, `athf_elastic_indices`, `athf_elastic_fields`, `athf_elastic_alerts`, `athf_elastic_rules`, `athf_elastic_cases`, `athf_elastic_exceptions`).
2. **Elastic Agent Builder MCP Server** — Elastic's built-in Kibana MCP endpoint (`{KIBANA_URL}/api/agent_builder/mcp`) for accessing Elastic Agent Builder tools and custom workflows directly from your AI client.

---

## Option 1: ATHF MCP Server (All-in-One Hunting + Elastic SIEM)

### 1. Install MCP support
```bash
pip install 'agentic-threat-hunting-framework[mcp]'
```

### 2. Configure your MCP client (e.g. `~/.claude/mcp-servers.json`)
```json
{
  "mcpServers": {
    "athf": {
      "command": "athf-mcp",
      "env": {
        "ATHF_WORKSPACE": "/path/to/your/athf-workspace",
        "ELASTIC_URL": "https://your-project.es.us-east-1.aws.elastic.cloud",
        "KIBANA_URL": "https://your-project.kb.us-east-1.aws.elastic.cloud",
        "ELASTIC_API_KEY": "your-encoded-api-key"
      }
    }
  }
}
```

For custom Kibana spaces or self-managed CAs, also add `KIBANA_SPACE` and `ELASTIC_CA_CERTS`.

### 3. Verify in your AI Assistant
Ask your assistant:
> "Run `athf_elastic_test`, list our `logs-*` data streams with `athf_elastic_indices`, and check past hunts similar to LSASS dumping."

---

## Option 2: Official Elastic Agent Builder MCP Server

Elastic provides a native MCP endpoint inside Kibana (Elastic Stack 9.2+ and Elastic Cloud Serverless):

- **Default space:** `{KIBANA_URL}/api/agent_builder/mcp`
- **Custom space:** `{KIBANA_URL}/s/{SPACE_ID}/api/agent_builder/mcp`

### Required API Key Privileges
In addition to least-privilege index `read` access on your target data streams, grant:
- Kibana application privileges: `feature_agentBuilder.read`, `feature_actions.read`
- Cluster privilege: `monitor_inference`

### Example MCP Client Configuration (using `mcp-remote`)
```json
{
  "mcpServers": {
    "elastic-agent-builder": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://your-project.kb.us-east-1.aws.elastic.cloud/api/agent_builder/mcp",
        "--header",
        "Authorization: ApiKey ${ELASTIC_API_KEY}"
      ],
      "env": {
        "ELASTIC_API_KEY": "your-encoded-api-key"
      }
    }
  }
}
```

---

## Security Best Practices
- **API Key Only:** Never configure username/password credentials.
- **Least Privilege:** Restrict index access to hunting data streams (`logs-*`, `.alerts-security.alerts-*`) and set an API key expiration date.
- **COUNT-FIRST Guardrails:** Follow `integrations/elastic/AGENTS.md` to count before pulling raw documents.
