/**
 * Build the worker image and the API proxy, and create the internal network.
 * Idempotent: safe to re-run after pulling changes or rotating the key.
 *
 *   ATHF_WORKER_ANTHROPIC_API_KEY=... bun run sandbox:setup
 *
 * The key goes only to the proxy container. Use a dedicated key with a low
 * spend limit.
 */
import { spawnSync } from 'child_process';
import { join } from 'path';
import { getScriptDir } from './utils.ts';
import { DEFAULT_WORKER_IMAGE, DEFAULT_WORKER_NETWORK, PROXY_CONTAINER, PROXY_IP, WORKER_KEY_ENV, WORKER_SUBNET } from './sandbox.ts';

const PROXY_IMAGE = 'athf-egress-proxy:local';

const here = getScriptDir(import.meta.url);
const repoRoot = join(here, '..');

function sh(cmd: string, args: string[], opts: { input?: Buffer; cwd?: string; env?: NodeJS.ProcessEnv } = {}): string {
  const r = spawnSync(cmd, args, { encoding: 'utf-8', stdio: [opts.input ? 'pipe' : 'ignore', 'pipe', 'inherit'], maxBuffer: 1 << 30, ...opts });
  if (r.status !== 0) {
    console.error(`${cmd} ${args.join(' ')} failed (${r.status})`);
    process.exit(1);
  }
  return r.stdout ?? '';
}

const ok = (cmd: string, args: string[]) => spawnSync(cmd, args, { stdio: 'ignore' }).status === 0;

const workerKey = process.env[WORKER_KEY_ENV];
if (!workerKey) {
  console.error(`${WORKER_KEY_ENV} is required (dedicated, spend-limited key; it is given only to the API proxy).`);
  process.exit(1);
}

// Pin the worker's Claude Code to the version the operator runs.
const version = sh('claude', ['--version']).match(/(\d+\.\d+\.\d+)/)?.[1];
if (!version) {
  console.error('Could not determine claude version');
  process.exit(1);
}

// Build context = tracked files only, so .env, .venv and local state never reach the daemon.
console.log(`Building ${DEFAULT_WORKER_IMAGE} (claude-code ${version})...`);
const files = sh('git', ['-C', repoRoot, 'ls-files', '-z', '--cached']);
const tar = spawnSync('tar', ['-cf', '-', '--null', '-T', '-'], { cwd: repoRoot, input: files, maxBuffer: 1 << 30 });
if (tar.status !== 0) {
  console.error('tar failed');
  process.exit(1);
}
sh('docker', [
  'build', '-t', DEFAULT_WORKER_IMAGE,
  '--build-arg', `CLAUDE_CODE_VERSION=${version}`,
  '-f', 'automation/worker/Dockerfile', '-',
], { input: tar.stdout as Buffer });

console.log(`Building ${PROXY_IMAGE}...`);
sh('docker', ['build', '-t', PROXY_IMAGE, join(here, 'worker', 'proxy')]);

if (!ok('docker', ['network', 'inspect', DEFAULT_WORKER_NETWORK])) {
  console.log(`Creating internal network ${DEFAULT_WORKER_NETWORK}...`);
  sh('docker', ['network', 'create', '--internal', '--subnet', WORKER_SUBNET, DEFAULT_WORKER_NETWORK]);
}

console.log(`(Re)starting ${PROXY_CONTAINER}...`);
spawnSync('docker', ['rm', '-f', PROXY_CONTAINER], { stdio: 'ignore' });
// Create, attach to the worker network at a fixed address, then start, so the
// proxy can bind to that address only. The key is passed by name; its value
// comes from this process's environment, never argv.
sh('docker', [
  'create', '--name', PROXY_CONTAINER,
  '--restart', 'unless-stopped',
  '--read-only', '--tmpfs', '/tmp',
  '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
  '--pids-limit', '128', '--memory', '256m',
  '--network', 'bridge',
  '-e', 'ANTHROPIC_API_KEY',
  '-e', `LISTEN_HOST=${PROXY_IP}`,
  PROXY_IMAGE,
], { env: { ...process.env, ANTHROPIC_API_KEY: workerKey } });
sh('docker', ['network', 'connect', '--ip', PROXY_IP, DEFAULT_WORKER_NETWORK, PROXY_CONTAINER]);
sh('docker', ['start', PROXY_CONTAINER]);

console.log('Sandbox ready.');
