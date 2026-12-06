# MCP Catalog for Elastic Threat Hunting

## ATHF MCP Server (Built-in)

ATHF includes its own MCP server that exposes both threat hunting memory operations and native **Elastic Stack / Elastic SIEM** query tools (ES|QL, EQL, ECS discovery, alerts, rules, cases, exceptions) using API key authentication.

**Install:**
```bash
pip install 'agentic-threat-hunting-framework[mcp]'
```

**Configure for Claude Code / MCP Clients** (`~/.claude/mcp-servers.json`):
```json
{
  "athf": {
    "command": "athf-mcp",
    "env": {
      "ATHF_WORKSPACE": "/path/to/your/hunts",
      "ELASTIC_URL": "https://your-project.es.us-east-1.aws.elastic.cloud",
      "KIBANA_URL": "https://your-project.kb.us-east-1.aws.elastic.cloud",
      "ELASTIC_API_KEY": "your-encoded-api-key"
    }
  }
}
```

### Available Tools (26)

#### Hunt Memory & Workflow Tools (17)

| Tool | Description |
|------|-------------|
| `athf_hunt_list` | List/filter hunts by status, tactic, technique, platform, hunt_type |
| `athf_hunt_search` | Full-text search across hunt files |
| `athf_hunt_get` | Get full details of a specific hunt |
| `athf_hunt_stats` | Hunt metrics (total, verdicts, success rate, hunt_type breakdown) |
| `athf_hunt_coverage` | MITRE ATT&CK coverage analysis |
| `athf_hunt_validate` | Validate hunt file structure, YAML frontmatter, and evidence gate |
| `athf_hunt_new` | Create a new hunt with LOCK structure |
| `athf_similar` | Semantic similarity search (TF-IDF) |
| `athf_context` | AI-optimized context bundle (environment + hunts + ECS/hunting knowledge) |
| `athf_research_list` | List research documents |
| `athf_research_view` | View specific research document |
| `athf_research_search` | Search research documents |
| `athf_research_stats` | Research metrics |
| `athf_investigate_list` | List investigations |
| `athf_investigate_search` | Search investigations |
| `athf_agent_run_hypothesis` | Generate hypothesis from threat intel (LLM-powered) |
| `athf_agent_run_researcher` | Deep 5-skill pre-hunt research with ECS mapping (LLM-powered) |

#### Native Elastic Stack & Elastic SIEM Tools (9)

| Tool | Description |
|------|-------------|
| `athf_elastic_test` | Verify Elasticsearch & Kibana Security connectivity (8.x/9.x & Serverless) |
| `athf_elastic_indices` | Resolve data streams, indices, and aliases matching a pattern |
| `athf_elastic_fields` | Inspect ECS field mappings and capabilities for a target data stream |
| `athf_elastic_esql` | Execute ES\|QL queries (primary query language) with time bounds & LIMIT |
| `athf_elastic_eql` | Execute EQL single-event or sequence correlation queries |
| `athf_elastic_alerts` | Search Elastic Security detection alerts via Kibana SIEM API |
| `athf_elastic_rules` | List Elastic Security detection rules (supports GATES Additive checks) |
| `athf_elastic_cases` | List Elastic Security cases |
| `athf_elastic_exceptions` | List Elastic Security exception lists and items (supports GATES Tunable checks) |

**Works with:** Claude Code, GitHub Copilot, Cursor, Windsurf, or any MCP-compatible client.

---

## Official Elastic Agent Builder MCP Server

In addition to `athf-mcp`, Elastic provides an official built-in MCP server in Kibana (Elastic Stack 9.2+ and Elastic Cloud Serverless):

- **Endpoint:** `{KIBANA_URL}/api/agent_builder/mcp` (or `{KIBANA_URL}/s/{SPACE_ID}/api/agent_builder/mcp`)
- **Authentication:** API key (`Authorization: ApiKey <key>`)
- **Complete setup guide:** [quickstart/elastic-mcp.md](quickstart/elastic-mcp.md)

---

## Additional Security MCP Servers

You can pair ATHF + Elastic SIEM with external MCP servers for enrichment and response (threat intel, ticketing, asset inventory):

- Check vendor repositories (e.g., <https://github.com/elastic>, <https://github.com/modelcontextprotocol/servers>)
- Follow least privilege: read-only API keys for telemetry and enrichment; scoped create permissions for case/ticket systems

---

## MCP Development Resources

- **MCP Documentation:** <https://modelcontextprotocol.io/docs>
- **Elastic Agent Builder MCP Docs:** <https://www.elastic.co/docs/explore-analyze/ai-features/agent-builder/mcp-server>
- **Elastic Security REST APIs:** <https://www.elastic.co/docs/api/kibana>
