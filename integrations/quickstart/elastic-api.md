# Native Elastic Stack & Elastic SIEM API Quickstart

**Integration Type:** Built-in Python Client & CLI (`athf elastic`)  
**Supported Platforms:** Elastic Stack 8.x / 9.x (Elastic Cloud Hosted or self-managed) and Elastic Cloud Serverless  
**Authentication:** API Key ONLY (Basic Auth is not supported)  
**Query Languages:** ES|QL (primary) and EQL (sequence correlation)

---

## Step 1: Create an Elastic API Key

### Elastic Cloud Serverless
1. Open your Security project in Kibana → **Help** (or Project selector) → **Connection details**.
2. Copy the **Elasticsearch endpoint** (`ELASTIC_URL`) and **Kibana endpoint** (`KIBANA_URL`).
3. Open the **API key** tab and create a dedicated API key scoped to least-privilege hunting permissions:
   - Elasticsearch index privileges: `read`, `view_index_metadata` on your log data streams (`logs-*`, `.alerts-security.alerts-*`)
   - Cluster privileges: `monitor` (for `GET /` connection check)
   - Kibana Security privileges (if using `alerts`, `rules`, `cases`, `exceptions`): `read` on Detections, Alerts, Exceptions, Cases (plus `all` on Cases if using `case-create`)

### Elastic Stack 8.x / 9.x (Elastic Cloud Hosted or Self-Managed)
1. In Kibana, navigate to **Stack Management → Security → API Keys → Create API key**.
2. Restrict privileges to read-only hunting access and set an expiration date.
3. Copy the **Encoded** API key string.

---

## Step 2: Configure Environment Variables

Add to `.env` in your workspace (see `config/.env.example`):

```bash
ELASTIC_URL="https://your-project.es.us-east-1.aws.elastic.cloud"
KIBANA_URL="https://your-project.kb.us-east-1.aws.elastic.cloud"
ELASTIC_API_KEY="your-encoded-api-key"

# Optional:
# ELASTIC_CLOUD_ID="my-deployment:dXMtZWFzdC0xLmF3cy5mb3VuZC5pbyQ..."
# KIBANA_SPACE="default"
# ELASTIC_CA_CERTS="/path/to/elastic-ca.crt"   # Self-managed clusters with custom CA
# ELASTIC_VERIFY_SSL="true"
```

---

## Step 3: Verify Connectivity

```bash
source .venv/bin/activate
athf elastic test
```

`athf elastic test` automatically detects whether you are connected to **Elastic Cloud Serverless** (`build_flavor: serverless`) or **Elastic Stack 8.x/9.x**, and also checks Kibana Elastic Security API connectivity when `KIBANA_URL` is configured.

---

## Step 4: Run Your First Hunting Queries

### Discover Data Streams & ECS Fields
```bash
athf elastic indices "logs-*"
athf elastic fields "logs-endpoint.events.process-*" --fields "process.*"
```

### Run an ES|QL Query (Primary)
```bash
# Baseline count (COUNT-FIRST)
athf elastic esql 'FROM logs-endpoint.events.process-* | STATS total = COUNT(*)' --from now-24h

# Top unsigned processes
athf elastic esql 'FROM logs-endpoint.events.process-*
| WHERE process.code_signature.trusted == false
| STATS executions = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY process.name, process.executable
| SORT executions DESC
| LIMIT 25' --from now-7d --format table

# Long-running historical query via async API
athf elastic esql 'FROM logs-windows.security-* | WHERE event.code == "4625" | STATS attempts = COUNT(*) BY source.ip, user.name | WHERE attempts > 20 | SORT attempts DESC | LIMIT 50' \
  --from now-30d --async-query --format json
```

### Run an EQL Sequence Query
```bash
athf elastic eql "logs-endpoint.events.*" \
  'sequence by host.id with maxspan=5m
     [process where event.type == "start" and process.name == "powershell.exe"]
     [network where destination.port in (443, 8443)]' \
  --from now-24h --size 50 --format table
```

### Query Elastic Security SIEM (Alerts, Rules, Cases, Exceptions)
```bash
athf elastic alerts --status open --severity high --since now-7d --format table
athf elastic rules --filter "alert.attributes.enabled:true" --format table
athf elastic cases --status open --format table
athf elastic exceptions --format table
```

---

## Python API Usage

See [elastic_example.py](elastic_example.py) for a complete runnable script using `athf.core.elastic_client.create_client_from_env()`.
