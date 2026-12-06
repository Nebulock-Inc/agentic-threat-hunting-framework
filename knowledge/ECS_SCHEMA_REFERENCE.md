# Elastic Common Schema (ECS) Reference for Threat Hunting

**Purpose:** Quick-reference mapping of Elastic Common Schema (ECS) fields, Elastic Security data streams, and ES|QL / EQL query patterns for ATHF threat hunts and LLM research agents.

---

## Standard Elastic Security Data Streams

| Data Stream Pattern | Source / Integration | Primary ECS Event Categories |
|---|---|---|
| `logs-endpoint.events.process-*` | Elastic Defend (EDR) | `process` |
| `logs-endpoint.events.file-*` | Elastic Defend (EDR) | `file` |
| `logs-endpoint.events.network-*` | Elastic Defend (EDR) | `network` |
| `logs-endpoint.events.registry-*` | Elastic Defend (Windows EDR) | `registry` |
| `logs-endpoint.events.library-*` | Elastic Defend (EDR) | `library`, `process` |
| `logs-windows.security-*` | Elastic Agent Windows Security | `authentication`, `iam`, `process` |
| `logs-windows.sysmon_operational-*` | Elastic Agent Sysmon | `process`, `file`, `network`, `registry` |
| `logs-windows.powershell_operational-*` | Elastic Agent PowerShell | `process` |
| `logs-system.auth-*` | Elastic Agent Linux/macOS Auth | `authentication` |
| `logs-auditd.*` / `auditbeat-*` | Linux Auditd | `process`, `file`, `authentication` |
| `logs-aws.cloudtrail-*` | AWS CloudTrail | `iam`, `configuration`, `api` |
| `logs-azure.auditlogs-*`, `logs-azure.signinlogs-*` | Microsoft Entra ID / Azure | `authentication`, `iam` |
| `logs-o365.audit-*` | Microsoft 365 | `email`, `file`, `iam` |
| `logs-okta.system-*` | Okta System Log | `authentication`, `iam` |
| `logs-network_traffic.*` / `packetbeat-*` | Network Flow / DNS / HTTP | `network`, `web` |
| `.alerts-security.alerts-*` | Elastic Security Detection Engine | Detection alerts |

---

## Core ECS Field Groups

### Event Classification
| Field | Description | Example Values |
|---|---|---|
| `@timestamp` | Event timestamp (UTC) | `2026-01-15T14:23:01.000Z` |
| `event.category` | High-level category (used by EQL) | `process`, `file`, `network`, `authentication`, `registry`, `iam` |
| `event.type` | Action type | `start`, `end`, `creation`, `change`, `deletion`, `allowed`, `denied` |
| `event.action` | Specific action string | `exec`, `fork`, `logon`, `AssumeRole`, `file_create` |
| `event.code` | Native event ID | `4624`, `4625`, `4688`, `1`, `10` |
| `event.outcome` | Result | `success`, `failure`, `unknown` |
| `data_stream.dataset` | Elastic integration dataset | `endpoint.events.process`, `windows.security`, `aws.cloudtrail` |

### Host & User
| Field | Description |
|---|---|
| `host.name` | Hostname |
| `host.id` | Unique host identifier (preferred EQL `sequence by host.id` join key) |
| `host.os.type` | `windows`, `linux`, `macos` |
| `user.name` | Actor or subject username |
| `user.domain` | User domain / realm |
| `user.target.name` | Target user in credential/privilege actions |

### Process Execution (`event.category == "process"`)
| Field | Description |
|---|---|
| `process.name` | Binary filename (e.g., `powershell.exe`, `osascript`, `curl`) |
| `process.executable` | Full executable path |
| `process.command_line` | Full command line string |
| `process.args` | Tokenized command arguments |
| `process.entity_id` | Unique process entity ID (preferred EQL process join key) |
| `process.parent.name` | Parent process name |
| `process.parent.executable` | Parent executable path |
| `process.parent.command_line` | Parent command line |
| `process.code_signature.trusted` | Boolean code-signing trust status |
| `process.code_signature.subject_name` | Signer name |
| `process.hash.sha256` | SHA-256 hash of binary |

### File Operations (`event.category == "file"`)
| Field | Description |
|---|---|
| `file.path` | Full path to file |
| `file.name` | File basename |
| `file.extension` | File extension |
| `file.directory` | Parent directory |
| `file.size` | File size in bytes |
| `file.hash.sha256` | File SHA-256 hash |

### Network & DNS (`event.category == "network"`)
| Field | Description |
|---|---|
| `source.ip`, `source.port` | Source IP and port |
| `destination.ip`, `destination.port` | Destination IP and port |
| `destination.domain` | Destination hostname/domain |
| `network.protocol` | Application protocol (`dns`, `http`, `tls`, `ssh`, `rdp`) |
| `network.direction` | `inbound`, `outbound`, `internal` |
| `dns.question.name` | Queried DNS domain |
| `tls.client.server_name` | TLS SNI hostname |
| `url.full`, `url.domain`, `http.request.method` | HTTP request attributes |

### Windows Security & Registry
| Field | Description |
|---|---|
| `winlog.event_id` | Windows Event ID (`4624`, `4625`, `4648`, `4697`, `4768`, `4769`, `7045`) |
| `winlog.event_data.LogonType` | Windows Logon Type (`2`, `3`, `10` = RDP) |
| `winlog.event_data.TargetUserName` | Target account |
| `winlog.event_data.IpAddress` | Source IP in Windows logon events |
| `registry.path` | Full Windows registry key/value path |
| `registry.value` | Registry value name |
| `registry.data.strings` | Registry string data |

### Cloud (AWS / Azure / GCP)
| Field | Description |
|---|---|
| `cloud.provider` | `aws`, `azure`, `gcp` |
| `cloud.account.id` | Cloud account / subscription / project ID |
| `cloud.region` | Cloud region |
| `user.id` / `aws.cloudtrail.user_identity.arn` | Cloud caller identity |
| `event.action` | Cloud API action (e.g., `CreateAccessKey`, `ConsoleLogin`, `PutBucketPolicy`) |
| `source.ip`, `user_agent.original` | Caller IP and user agent |

---

## ES|QL vs EQL Quick Selection Guide

- **Use ES|QL (primary)** for:
  - Baseline counts, aggregations (`STATS COUNT(*), COUNT_DISTINCT(...) BY ...`)
  - Rare / anomaly analysis, thresholds, time bucketing (`BUCKET(@timestamp, 1 hour)`)
  - String/regex filtering (`LIKE`, `RLIKE`), inline enrichment (`LOOKUP JOIN`), computed fields (`EVAL`)
  - Cross-data-stream analysis (`FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*`)
- **Use EQL (secondary)** for:
  - Stateful temporal event sequences (`sequence by host.id with maxspan=5m [process where ...] [file where ...] [network where ...]`)
  - Process ancestry + follow-on file/network/registry correlation on a single host/entity
  - `until` sequence termination patterns (e.g., logon followed by suspicious action without expected intermediate event)
