# ATHF Automation Loop

A local TypeScript daemon that polls GitHub Issues every 15 minutes, classifies them with Claude, autonomously implements ready issues into branches/PRs, and handles PR review feedback.

## Security Model

**Only text from accounts with write access reaches the agent.**

1. **Label gate**: issues must have the `auto:ready` label. This only gates readiness. Triage users can apply labels, so it is not an authorization check.
2. **Issue author gate**: the author's *effective* permission (`GET /repos/{repo}/collaborators/{user}/permission`, `user.permissions.push`) must be write, maintain or admin. Triage, read, outside accounts and API errors are all refused (fail closed). This gate can't be turned off. `requireCollaborator` is ignored.
3. **PR comment gate**: review comments on tracked PRs are forwarded only if their author passes the same write-permission check. Other comments are logged and dropped.
4. **No untrusted text in commands**: commit messages and PR titles the agent is told to run use the issue number, never the issue title.

5. **Sandboxed worker**: the agent runs in a fresh container per task, never on the host:
   - throwaway clone; no host mounts, secrets, `gh` credential or Docker socket
   - read-only root filesystem, non-root, all capabilities dropped, resource limits
   - internal network with no route out. The only reachable service is an Anthropic API proxy (`worker/proxy/`). It holds the real key (the worker gets a placeholder), forwards only `/v1/messages`, `/v1/messages/count_tokens` and `/v1/models`, and refuses server-side tools (`web_fetch`, `web_search`, code execution) and `mcp_servers`, so Anthropic's servers can't be used to reach third parties
   - the worker can't push. Its commits come back as a git bundle. The host checks them (builds on the expected base, no merges, at most 20 commits, no symlinks or submodules, no changes under `.github/`, `automation/`, `.gitmodules`, `.gitattributes`, `.athfconfig.yaml`, matched case-insensitively and checked per commit) and only then pushes to an `auto/*` branch and opens the PR.
   - the host never runs git inside the worker's clone, so hooks or config the agent plants there never execute on the host.
6. **Classifier has no tools**: it runs with `--tools ""` in an empty directory, because its reasoning is posted publicly.
7. **Revision check**: the issue is re-fetched right before the worker starts. If the title or body changed since it was gated, it waits for the next cycle.

Config and state files are excluded from git (local-only). Never commit `config.json`.

## Setup

### 1. Prerequisites

- `gh` CLI authenticated: `gh auth status`
- `claude` CLI available: `which claude`
- Docker running: `docker info`
- Bun installed: `which bun`

### 2. Build the sandbox

```bash
cd automation/
ATHF_WORKER_ANTHROPIC_API_KEY=... bun run sandbox:setup   # worker image (pinned to your claude version), API proxy, internal network
bun run sandbox:smoke   # isolation checks against the real containers; pushes nothing
```

Use a dedicated Anthropic key with a low spend limit, never your personal one. It goes only into the API proxy container; re-run setup to rotate it. The loop refuses to run a task if the image, network or proxy is missing.

### 3. Configure

```bash
cd automation/
cp config.example.json config.json
```

Edit `config.json`:
- Set `repoPath` to your local clone path
- Adjust `intervalMinutes` if desired
- Customize `readinessCriteria` for your standards

### 4. Create the trigger label on GitHub

```bash
gh label create "auto:ready" --repo Nebulock-Inc/agentic-threat-hunting-framework \
  --color "0075ca" --description "Cleared for automated implementation"
```

### 5. Test with dry-run

```bash
bun run dry-run
# or directly:
bun run loop.ts --dry-run
```

Dry-run mode reads issues and classifies them but posts no comments, creates no branches, and starts no workers.

## Running

### One-shot (for cron)

```bash
bun run once
# or:
bun run loop.ts --once
```

### Daemon (long-running process)

```bash
bun run start
# or:
bun run loop.ts --watch
```

### Cron setup (every 15 minutes)

```bash
crontab -e
```

Add:
```
*/15 * * * * cd /path/to/agentic-threat-hunting-framework && $(which bun) run automation/loop.ts --once >> automation/loop.log 2>&1
```

## Workflow

```
Every N minutes:
  ├─ Fetch open GitHub issues
  ├─ For each unlabeled/unprocessed issue → skip
  ├─ For each issue with 'auto:ready' label:
  │   ├─ Verify author has write permission (fail closed)
  │   ├─ Classify with Claude → ready / not-ready
  │   ├─ Not-ready → post draft comment (what's missing)
  │   └─ Ready → re-check issue unchanged, then sandboxed worker:
  │       ├─ Fresh clone in a container (no secrets, egress only to Anthropic)
  │       ├─ Activate .venv, read AGENTS.md
  │       ├─ Implement using ATHF CLI conventions
  │       ├─ Run pytest, commit locally (no push)
  │       └─ Host checks the bundle, pushes auto/issue-{N}-{slug}, opens PR (Closes #N)
  └─ For each tracked PR:
      ├─ Check for new review comments (writers only)
      └─ If new comments → sandboxed worker on the PR's auto/* branch; host checks + fast-forward pushes
```

## State

`state.json` (local, never committed) tracks:

```json
{
  "lastRun": "2026-04-13T12:00:00Z",
  "issues": {
    "42": { "status": "implemented", "prNumber": 15, "branchName": "auto/issue-42-add-hunt-template", "processedAt": "..." },
    "43": { "status": "not-ready", "processedAt": "..." }
  },
  "prs": {
    "15": { "issueNumber": 42, "lastCheckedAt": "...", "lastCommentId": 789 }
  }
}
```

Issue statuses: `not-ready` | `implementing` | `implemented` | `failed`

To re-process an issue, remove its entry from `state.json`.

## Files

| File | Purpose |
|---|---|
| `loop.ts` | Main entry point and orchestrator |
| `config.ts` | Config types and loader |
| `state.ts` | Atomic JSON state persistence |
| `github.ts` | `gh` CLI wrappers |
| `classifier.ts` | Claude issue readiness classifier |
| `implementer.ts` | Task orchestration: prompts, PR creation |
| `sandbox.ts` | Worker container, bundle import, push policy |
| `sandbox-setup.ts` / `sandbox-smoke.ts` | Build the sandbox / verify isolation |
| `worker/` | Worker image, entrypoint, Anthropic API proxy |
| `config.example.json` | Config template (committed) |
| `config.json` | Your local config (gitignored) |
| `state.json` | Runtime state (gitignored) |
| `loop.log` | Cron output log (gitignored) |
