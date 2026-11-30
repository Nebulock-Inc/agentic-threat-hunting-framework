/**
 * Run the implementing agent in a disposable, isolated container.
 *
 * Trust split:
 *   - The orchestrator (this process, on the host) holds the GitHub credential,
 *     clones, checks the agent's work against a policy, pushes and opens PRs.
 *   - The worker (container) gets a throwaway clone, no host mounts, no GitHub
 *     credential, no real API key, and no egress except the Anthropic API
 *     proxy (worker/proxy), which adds the key and refuses server-side tools.
 *
 * The worker's commits come back as a git bundle. The host never runs git
 * inside the worker's clone: a worker can plant hooks, `core.fsmonitor`,
 * `credential.helper` and the like in its own `.git/config`, and any of those
 * would execute on the host.
 */
import { spawnSync } from 'child_process';
import { chmodSync, constants as fsConstants, copyFileSync, lstatSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import type { Config } from './config.ts';

export const DEFAULT_WORKER_IMAGE = 'athf-automation-worker:local';
export const DEFAULT_WORKER_NETWORK = 'athf-worker-net';
export const PROXY_CONTAINER = 'athf-egress-proxy';
export const PROXY_PORT = 8080;
export const PROXY_IP = '172.31.250.2';
export const WORKER_SUBNET = '172.31.250.0/24';
/** Not a secret: the API proxy replaces it with the real key. */
export const PLACEHOLDER_KEY = 'placeholder-replaced-by-proxy';
export const DEFAULT_PROTECTED_PATHS = [
  '.github/',
  'automation/',
  '.gitmodules',
  '.gitattributes',
  '.athfconfig.yaml',
];
export const DEFAULT_MAX_COMMITS = 20;
export const MAX_BUNDLE_BYTES = 200 * 1024 * 1024;
export const WORKER_KEY_ENV = 'ATHF_WORKER_ANTHROPIC_API_KEY';

const GIT_SHA_RE = /^[0-9a-f]{40}$/;
const BRANCH_RE = /^auto\/[a-z0-9][a-z0-9._/-]{0,100}$/;

export interface SandboxSettings {
  image: string;
  network: string;
  protectedPaths: string[];
  maxCommits: number;
  timeoutMs: number;
}

export function sandboxSettings(config: Config, timeoutMs: number): SandboxSettings {
  return {
    image: config.workerImage ?? DEFAULT_WORKER_IMAGE,
    network: config.workerNetwork ?? DEFAULT_WORKER_NETWORK,
    protectedPaths: config.protectedPaths ?? DEFAULT_PROTECTED_PATHS,
    maxCommits: config.maxCommits ?? DEFAULT_MAX_COMMITS,
    timeoutMs,
  };
}

// ── Pure helpers (unit-tested) ─────────────────────────────────────────────

export interface WorkerArgsInput {
  name: string;
  image: string;
  network: string;
  uid: number;
  gid: number;
  repoDir: string;
  outDir: string;
  taskDir: string;
  baseSha: string;
  /** Test hook: replace the image entrypoint. Never used in production paths. */
  entrypointOverride?: string[];
}

/** `docker run` argv for the worker. The only host paths mounted are the three task dirs. */
export function buildWorkerArgs(i: WorkerArgsInput): string[] {
  if (!GIT_SHA_RE.test(i.baseSha)) throw new Error(`invalid base sha: ${i.baseSha}`);
  const args = [
    'run', '--rm', '--name', i.name,
    '--user', `${i.uid}:${i.gid}`,
    '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,nodev,size=512m,mode=1777',
    '--tmpfs', '/home/agent:rw,nosuid,nodev,size=256m,mode=1777',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--pids-limit', '512',
    '--memory', '4g',
    '--cpus', '2',
    '--network', i.network,
    '-v', `${i.repoDir}:/work:rw`,
    '-v', `${i.outDir}:/out:rw`,
    '-v', `${i.taskDir}:/task:ro`,
    '-w', '/work',
    // The worker never holds the real key; the API proxy adds it.
    '-e', `ANTHROPIC_API_KEY=${PLACEHOLDER_KEY}`,
    '-e', `ANTHROPIC_BASE_URL=http://${PROXY_CONTAINER}:${PROXY_PORT}`,
    '-e', `BASE_SHA=${i.baseSha}`,
    '-e', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1',
    '-e', 'DISABLE_TELEMETRY=1',
    '-e', 'DISABLE_ERROR_REPORTING=1',
    '-e', 'HOME=/home/agent',
  ];
  if (i.entrypointOverride) {
    args.push('--entrypoint', i.entrypointOverride[0], i.image, ...i.entrypointOverride.slice(1));
  } else {
    args.push(i.image);
  }
  return args;
}

/**
 * Check `git diff --raw -z --no-renames` output against the push policy.
 * Returns a list of violations; empty means allowed.
 */
export function checkDiffPolicy(rawZ: string, protectedPaths: string[]): string[] {
  const violations: string[] = [];
  const parts = rawZ.split('\0');
  // Records: ":<old mode> <new mode> <old sha> <new sha> <status>" NUL <path> NUL
  for (let k = 0; k + 1 < parts.length; k += 2) {
    const meta = parts[k];
    const path = parts[k + 1];
    if (!meta) continue;
    const m = meta.match(/^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z])\d*$/);
    if (!m) {
      violations.push(`unparseable diff record: ${JSON.stringify(meta)}`);
      continue;
    }
    const [, oldMode, newMode] = m;
    for (const mode of [oldMode, newMode]) {
      if (mode === '120000') violations.push(`symlink not allowed: ${path}`);
      if (mode === '160000') violations.push(`submodule not allowed: ${path}`);
    }
    // Case-folded: on a case-insensitive checkout (macOS, Windows) `Automation/x`
    // or `.GitHub/x` lands on the protected file.
    const folded = foldPath(path);
    const hit = protectedPaths.find(rule => {
      const p = foldPath(rule);
      return p.endsWith('/') ? folded.startsWith(p) : folded === p || folded.endsWith(`/${p}`);
    });
    if (hit) violations.push(`protected path changed: ${path} (rule: ${hit})`);
  }
  return [...new Set(violations)];
}

function foldPath(p: string): string {
  return p.normalize('NFC').toLowerCase();
}

export interface PRHead {
  ref: string;
  sha: string;
  repoFullName: string;
}

/** Feedback may only be pushed to automation branches in this repo, never a fork or a human branch. */
export function checkPRHead(head: PRHead, repo: string): string | null {
  if (head.repoFullName.toLowerCase() !== repo.toLowerCase()) return `PR head is in ${head.repoFullName}, not ${repo}`;
  if (!isAutomationBranch(head.ref)) return `PR head branch '${head.ref}' is not an auto/* branch`;
  if (!GIT_SHA_RE.test(head.sha)) return `invalid PR head sha: ${head.sha}`;
  return null;
}

export function isAutomationBranch(name: string): boolean {
  return BRANCH_RE.test(name) && !name.includes('..') && !name.endsWith('/') && !name.endsWith('.lock');
}

// ── Side-effecting steps ───────────────────────────────────────────────────

function run(cmd: string, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number } = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], ...opts });
  if (r.error) throw r.error;
  if (r.status !== 0) {
    throw new Error(`${cmd} ${args.slice(0, 3).join(' ')} exited ${r.status}: ${(r.stderr ?? '').substring(0, 300)}`);
  }
  return r.stdout ?? '';
}

// Host git always runs against host-owned repos, with config that can't be
// steered by repository content.
const HOST_GIT = [
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'transfer.fsckObjects=true',
  '-c', 'fetch.fsckObjects=true',
  '-c', 'protocol.file.allow=never',
];

function hostGit(gitDir: string, ...args: string[]): string {
  return run('git', [...HOST_GIT, '--git-dir', gitDir, ...args]);
}

/** Fail closed unless the worker image, internal network and egress proxy all exist. */
export function assertSandboxReady(s: SandboxSettings): void {
  const missing: string[] = [];
  const probe = (args: string[]) => spawnSync('docker', args, { stdio: 'ignore' }).status === 0;
  if (!probe(['image', 'inspect', s.image])) missing.push(`image ${s.image}`);
  const internal = spawnSync('docker', ['network', 'inspect', s.network, '--format', '{{.Internal}}'], { encoding: 'utf-8' });
  if (internal.status !== 0 || internal.stdout.trim() !== 'true') missing.push(`internal network ${s.network}`);
  const proxy = spawnSync('docker', ['inspect', PROXY_CONTAINER, '--format', '{{.State.Running}}'], { encoding: 'utf-8' });
  if (proxy.status !== 0 || proxy.stdout.trim() !== 'true') missing.push(`running container ${PROXY_CONTAINER}`);
  if (missing.length) {
    throw new Error(`Sandbox not ready (run: bun run sandbox:setup). Missing: ${missing.join('; ')}`);
  }
}

export interface TaskWorkspace {
  root: string;
  hostGitDir: string; // bare, host-only, never mounted
  repoDir: string;    // worker-writable clone
  outDir: string;
  taskDir: string;
}

export function createTaskWorkspace(repo: string, branch: string | null): TaskWorkspace {
  const root = mkdtempSync(join(tmpdir(), 'athf-task-'));
  const ws: TaskWorkspace = {
    root,
    hostGitDir: join(root, 'host.git'),
    repoDir: join(root, 'repo'),
    outDir: join(root, 'out'),
    taskDir: join(root, 'task'),
  };
  mkdirSync(ws.outDir);
  mkdirSync(ws.taskDir);
  const url = `https://github.com/${repo}.git`;
  run('git', [...HOST_GIT, 'clone', '--quiet', '--bare', url, ws.hostGitDir]);
  // Second clone over the network: a local clone would hardlink object files
  // the worker could then rewrite underneath the host repo.
  run('git', [...HOST_GIT, 'clone', '--quiet', ...(branch ? ['--branch', branch] : []), url, ws.repoDir]);
  run('git', ['-C', ws.repoDir, 'config', 'user.name', 'athf-automation']);
  run('git', ['-C', ws.repoDir, 'config', 'user.email', 'athf-automation@users.noreply.github.com']);
  return ws;
}

export function revParse(ws: TaskWorkspace, ref: string): string {
  const sha = hostGit(ws.hostGitDir, 'rev-parse', '--verify', `${ref}^{commit}`).trim();
  if (!GIT_SHA_RE.test(sha)) throw new Error(`could not resolve ${ref}`);
  return sha;
}

export interface WorkerResult {
  exitCode: number | null;
  timedOut: boolean;
}

export function runWorker(
  ws: TaskWorkspace,
  s: SandboxSettings,
  prompt: string,
  baseSha: string,
  /** Smoke tests only: replace the agent with a scripted attacker. */
  entrypointOverride?: string[],
): WorkerResult {
  writeFileSync(join(ws.taskDir, 'prompt.txt'), prompt, { mode: 0o644 });
  // The container user must be able to write its clone and outbox.
  chmodSync(ws.outDir, 0o777);
  const name = `athf-worker-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const args = buildWorkerArgs({
    name,
    image: s.image,
    network: s.network,
    uid: process.getuid?.() ?? 10001,
    gid: process.getgid?.() ?? 10001,
    repoDir: ws.repoDir,
    outDir: ws.outDir,
    taskDir: ws.taskDir,
    baseSha,
    entrypointOverride,
  });
  const r = spawnSync('docker', args, {
    encoding: 'utf-8',
    timeout: s.timeoutMs,
    stdio: ['ignore', 'inherit', 'inherit'],
  });
  const timedOut = r.error !== undefined || r.signal !== null;
  if (timedOut) {
    // Killing the docker CLI does not stop the container.
    spawnSync('docker', ['rm', '-f', name], { stdio: 'ignore' });
  }
  return { exitCode: r.status, timedOut };
}

/**
 * Copy the worker's bundle out of its writable outbox into a host-only path.
 * The outbox is worker-controlled: `result.bundle` may be a symlink (to a host
 * path, or relative into the worker's clone), a directory or a fifo, so it is
 * lstat'ed and must be a bounded regular file. Returns null when absent.
 */
function takeBundle(ws: TaskWorkspace): string | null {
  const src = join(ws.outDir, 'result.bundle');
  let st;
  try {
    st = lstatSync(src);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
  if (!st.isFile()) throw new Error('worker result refused: result.bundle is not a regular file');
  if (st.size > MAX_BUNDLE_BYTES) {
    throw new Error(`worker result refused: bundle is ${st.size} bytes, limit ${MAX_BUNDLE_BYTES}`);
  }
  const dst = join(ws.root, 'result.bundle');
  copyFileSync(src, dst, fsConstants.COPYFILE_EXCL);
  return dst;
}

/**
 * Import the worker's bundle into the host-only repo as `branch`, then enforce
 * the push policy. Returns the new head sha, or null if the worker made no commits.
 */
export function importAndCheck(ws: TaskWorkspace, s: SandboxSettings, baseSha: string, branch: string): string | null {
  if (!isAutomationBranch(branch)) throw new Error(`refusing non-automation branch ${branch}`);
  const bundle = takeBundle(ws);
  if (!bundle) return null;

  const staging = `refs/athf-staging/${Date.now()}`;
  hostGit(ws.hostGitDir, 'bundle', 'verify', '--quiet', bundle);
  // A bundle is objects + refs only (no config, no hooks), so the file
  // transport is allowed for this one fetch; it stays off everywhere else.
  run('git', [...HOST_GIT, '-c', 'protocol.file.allow=always', '--git-dir', ws.hostGitDir,
    'fetch', '--quiet', '--no-tags', bundle, `+HEAD:${staging}`]);
  const head = hostGit(ws.hostGitDir, 'rev-parse', '--verify', `${staging}^{commit}`).trim();

  const fail = (why: string): never => {
    throw new Error(`worker result refused: ${why}`);
  };
  if (spawnSync('git', [...HOST_GIT, '--git-dir', ws.hostGitDir, 'merge-base', '--is-ancestor', baseSha, head]).status !== 0) {
    fail('history does not build on the expected base');
  }
  const count = parseInt(hostGit(ws.hostGitDir, 'rev-list', '--count', `${baseSha}..${head}`).trim(), 10);
  if (count === 0) return null;
  if (count > s.maxCommits) fail(`${count} commits exceeds limit of ${s.maxCommits}`);
  if (hostGit(ws.hostGitDir, 'rev-list', '--merges', `${baseSha}..${head}`).trim()) fail('merge commits not allowed');

  const diffArgs = ['diff', '--raw', '-z', '--no-renames', '--no-ext-diff', '--no-textconv'];
  const violations = checkDiffPolicy(hostGit(ws.hostGitDir, ...diffArgs, baseSha, head), s.protectedPaths);
  // Every commit is pushed, not just the net result: a change made in one
  // commit and reverted in the next must still be refused.
  const commits = hostGit(ws.hostGitDir, 'rev-list', `${baseSha}..${head}`).trim().split('\n').filter(Boolean);
  for (const c of commits) {
    if (!GIT_SHA_RE.test(c)) fail(`unexpected rev-list output: ${JSON.stringify(c)}`);
    for (const v of checkDiffPolicy(hostGit(ws.hostGitDir, ...diffArgs, `${c}^`, c), s.protectedPaths)) {
      violations.push(`${c.slice(0, 12)}: ${v}`);
    }
  }
  if (violations.length) fail([...new Set(violations)].join('; '));

  hostGit(ws.hostGitDir, 'update-ref', `refs/heads/${branch}`, head);
  return head;
}

/** Push `branch` from the host-only repo. Never forces, so feedback pushes must fast-forward. */
export function pushBranch(ws: TaskWorkspace, repo: string, branch: string): void {
  if (!isAutomationBranch(branch)) throw new Error(`refusing to push non-automation branch ${branch}`);
  run('git', [
    ...HOST_GIT,
    '-c', 'credential.helper=',
    '-c', 'credential.helper=!gh auth git-credential',
    '--git-dir', ws.hostGitDir,
    'push', '--quiet', `https://github.com/${repo}.git`, `refs/heads/${branch}:refs/heads/${branch}`,
  ]);
}

export function cleanupTaskWorkspace(ws: TaskWorkspace): void {
  try {
    rmSync(ws.root, { recursive: true, force: true });
  } catch {
    /* best effort */
  }
}
