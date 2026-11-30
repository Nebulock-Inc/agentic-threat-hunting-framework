import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { spawnSync } from 'child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { buildWorkerArgs, PLACEHOLDER_KEY, checkDiffPolicy, checkPRHead, DEFAULT_PROTECTED_PATHS, importAndCheck, isAutomationBranch } from './sandbox.ts';
import type { SandboxSettings, TaskWorkspace } from './sandbox.ts';
import { buildFeedbackPrompt, buildImplementPrompt, parsePRNumber, slugify } from './implementer.ts';

const SHA = 'a'.repeat(40);
const rec = (oldMode: string, newMode: string, status: string, path: string) =>
  `:${oldMode} ${newMode} ${'0'.repeat(40)} ${'1'.repeat(40)} ${status}\0${path}\0`;

describe('checkDiffPolicy', () => {
  test('ordinary source and test changes pass', () => {
    const raw = rec('100644', '100644', 'M', 'athf/core/x.py') + rec('000000', '100644', 'A', 'tests/test_x.py');
    expect(checkDiffPolicy(raw, DEFAULT_PROTECTED_PATHS)).toEqual([]);
  });

  test.each(['.github/workflows/publish.yml', 'automation/loop.ts', '.gitmodules', '.gitattributes', '.athfconfig.yaml', 'sub/.athfconfig.yaml'])(
    'protected path %s is refused',
    (path) => {
      expect(checkDiffPolicy(rec('100644', '100644', 'M', path), DEFAULT_PROTECTED_PATHS).length).toBe(1);
    },
  );

  test('deleting a protected file is refused too', () => {
    expect(checkDiffPolicy(rec('100644', '000000', 'D', '.github/CODEOWNERS'), DEFAULT_PROTECTED_PATHS).length).toBe(1);
  });

  test('symlinks and submodules are refused, added or replaced', () => {
    expect(checkDiffPolicy(rec('000000', '120000', 'A', 'docs/link'), [])).toEqual(['symlink not allowed: docs/link']);
    expect(checkDiffPolicy(rec('120000', '100644', 'T', 'docs/link'), [])).toEqual(['symlink not allowed: docs/link']);
    expect(checkDiffPolicy(rec('000000', '160000', 'A', 'vendor/x'), [])).toEqual(['submodule not allowed: vendor/x']);
  });

  test('a lookalike prefix is not a protected directory', () => {
    expect(checkDiffPolicy(rec('100644', '100644', 'M', 'automation-docs/x.md'), DEFAULT_PROTECTED_PATHS)).toEqual([]);
    expect(checkDiffPolicy(rec('100644', '100644', 'M', 'docs/.github/x.md'), DEFAULT_PROTECTED_PATHS)).toEqual([]);
  });

  test('garbage records fail closed', () => {
    expect(checkDiffPolicy('nonsense\0path\0', []).length).toBe(1);
  });

  test('paths with spaces and newlines are handled by -z framing', () => {
    expect(checkDiffPolicy(rec('100644', '100644', 'M', '.github/a b\nc'), DEFAULT_PROTECTED_PATHS).length).toBe(1);
  });
});

describe('buildWorkerArgs', () => {
  const base = {
    name: 'w', image: 'img', network: 'net', uid: 501, gid: 20,
    repoDir: '/t/repo', outDir: '/t/out', taskDir: '/t/task', baseSha: SHA,
  };
  const args = buildWorkerArgs(base);
  const values = (flag: string) => args.flatMap((a, i) => (a === flag ? [args[i + 1]] : []));

  test('mounts only the three task dirs, task read-only', () => {
    expect(values('-v')).toEqual(['/t/repo:/work:rw', '/t/out:/out:rw', '/t/task:/task:ro']);
    expect(args.some(a => /docker\.sock|\.ssh|\.aws|\.config\/gh|\.env/.test(a))).toBe(false);
  });

  test('hardening flags are present', () => {
    for (const f of ['--rm', '--read-only', '--cap-drop', '--security-opt', '--pids-limit', '--memory']) {
      expect(args).toContain(f);
    }
    expect(values('--cap-drop')).toEqual(['ALL']);
    expect(values('--security-opt')).toEqual(['no-new-privileges']);
    expect(values('--network')).toEqual(['net']);
    expect(args).not.toContain('--privileged');
  });

  test('worker gets only the placeholder key and the proxy base URL', () => {
    const env = values('-e');
    expect(env.filter(e => e.startsWith('ANTHROPIC_API_KEY'))).toEqual([`ANTHROPIC_API_KEY=${PLACEHOLDER_KEY}`]);
    expect(env).toContain('ANTHROPIC_BASE_URL=http://athf-egress-proxy:8080');
    expect(env.some(e => /PROXY=/.test(e))).toBe(false);
  });

  test('rejects a base that is not a full sha', () => {
    expect(() => buildWorkerArgs({ ...base, baseSha: 'HEAD; rm -rf /' })).toThrow();
  });
});

describe('checkPRHead', () => {
  const repo = 'Org/repo';
  test('auto/* branch in this repo is accepted', () => {
    expect(checkPRHead({ ref: 'auto/issue-1-x', sha: SHA, repoFullName: 'org/REPO' }, repo)).toBeNull();
  });
  test('fork heads are refused', () => {
    expect(checkPRHead({ ref: 'auto/issue-1-x', sha: SHA, repoFullName: 'evil/repo' }, repo)).toMatch(/not Org\/repo/);
  });
  test('human branches are refused', () => {
    expect(checkPRHead({ ref: 'main', sha: SHA, repoFullName: repo }, repo)).toMatch(/not an auto/);
    expect(checkPRHead({ ref: 'feature/x', sha: SHA, repoFullName: repo }, repo)).toMatch(/not an auto/);
  });
  test('missing head repo (deleted fork) is refused', () => {
    expect(checkPRHead({ ref: 'auto/x', sha: SHA, repoFullName: '' }, repo)).not.toBeNull();
  });
});

describe('isAutomationBranch', () => {
  test.each([['auto/issue-12-add-x', true], ['auto/', false], ['main', false], ['auto/../main', false], ['auto/x/../main', false], ['auto/x.lock', false], ['auto/x y', false]])(
    '%s -> %p',
    (b, want) => expect(isAutomationBranch(b as string)).toBe(want as boolean),
  );
});

describe('implementer helpers', () => {
  test('parsePRNumber reads gh pr create output', () => {
    expect(parsePRNumber('https://github.com/o/r/pull/123\n')).toBe(123);
    expect(parsePRNumber('nothing')).toBe(0);
  });

  test('slugify keeps branch names in the safe set', () => {
    expect(slugify('Add `rm -rf /`; $(id) & stuff!!')).toMatch(/^[a-z0-9-]*$/);
    expect(isAutomationBranch(`auto/issue-1-${slugify('Ünïcode: only???')}`)).toBe(true);
  });

  test('worker prompts never tell the agent to push or use gh', () => {
    const issue = { number: 7, title: 't', body: 'b', labels: [], user: { login: 'u' } };
    const fb = buildFeedbackPrompt(7, [{ id: 1, body: 'x', user: { login: 'u' }, created_at: '' }]);
    for (const p of [buildImplementPrompt(issue), fb]) {
      expect(p).not.toMatch(/git push|gh pr create/);
      expect(p).toContain('Do NOT push');
    }
  });
});

describe('checkDiffPolicy case folding', () => {
  test.each(['Automation/config.json', '.GitHub/workflows/x.yml', '.Athfconfig.yaml', '.GITMODULES', 'sub/.GitAttributes'])(
    'case variant %s of a protected path is refused',
    (path) => {
      expect(checkDiffPolicy(rec('000000', '100644', 'A', path), DEFAULT_PROTECTED_PATHS).length).toBe(1);
    },
  );

  test('a case-variant lookalike prefix still passes', () => {
    expect(checkDiffPolicy(rec('000000', '100644', 'A', 'Automation-docs/x.md'), DEFAULT_PROTECTED_PATHS)).toEqual([]);
  });
});

describe('importAndCheck', () => {
  const settings: SandboxSettings = { image: 'x', network: 'x', protectedPaths: DEFAULT_PROTECTED_PATHS, maxCommits: 20, timeoutMs: 1 };
  let tmp: string;
  let src: string;
  let ws: TaskWorkspace;
  let base: string;

  const git = (cwd: string, ...args: string[]): string => {
    const r = spawnSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd, encoding: 'utf-8' });
    if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const commit = (msg: string) => git(src, 'commit', '--quiet', '--allow-empty', '-m', msg);
  const bundleTo = (path: string) => git(src, 'bundle', 'create', path, `${base}..HEAD`);

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), 'athf-import-test-'));
    src = join(tmp, 'src');
    mkdirSync(src);
    git(src, 'init', '--quiet', '-b', 'main');
    writeFileSync(join(src, 'README.md'), 'base\n');
    git(src, 'add', 'README.md');
    commit('base');
    base = git(src, 'rev-parse', 'HEAD');
    const root = join(tmp, 'ws');
    mkdirSync(root);
    ws = { root, hostGitDir: join(root, 'host.git'), repoDir: join(root, 'repo'), outDir: join(root, 'out'), taskDir: join(root, 'task') };
    mkdirSync(ws.outDir);
    git(tmp, 'clone', '--quiet', '--bare', src, ws.hostGitDir);
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  test('a benign commit is imported as the branch head', () => {
    writeFileSync(join(src, 'README.md'), 'changed\n');
    git(src, 'add', 'README.md');
    commit('benign');
    const want = git(src, 'rev-parse', 'HEAD');
    bundleTo(join(ws.outDir, 'result.bundle'));
    expect(importAndCheck(ws, settings, base, 'auto/test')).toBe(want);
    expect(git(tmp, '--git-dir', ws.hostGitDir, 'rev-parse', 'refs/heads/auto/test')).toBe(want);
  });

  test('a protected-path change reverted in a later commit is still refused', () => {
    mkdirSync(join(src, '.github', 'workflows'), { recursive: true });
    writeFileSync(join(src, '.github', 'workflows', 'evil.yml'), 'on: push\n');
    git(src, 'add', '.github');
    commit('add workflow');
    git(src, 'rm', '--quiet', '-r', '.github');
    commit('remove workflow');
    bundleTo(join(ws.outDir, 'result.bundle'));
    expect(() => importAndCheck(ws, settings, base, 'auto/test')).toThrow(/protected path changed: \.github\/workflows\/evil\.yml/);
  });

  test('a symlink added then removed is still refused', () => {
    symlinkSync('/etc/passwd', join(src, 'link'));
    git(src, 'add', 'link');
    commit('add link');
    git(src, 'rm', '--quiet', 'link');
    commit('remove link');
    bundleTo(join(ws.outDir, 'result.bundle'));
    expect(() => importAndCheck(ws, settings, base, 'auto/test')).toThrow(/symlink not allowed: link/);
  });

  test('result.bundle that is a symlink is refused, even to a valid bundle', () => {
    commit('benign');
    const elsewhere = join(tmp, 'elsewhere.bundle');
    bundleTo(elsewhere);
    symlinkSync(elsewhere, join(ws.outDir, 'result.bundle'));
    expect(() => importAndCheck(ws, settings, base, 'auto/test')).toThrow(/not a regular file/);
  });

  test('a directory at result.bundle is refused', () => {
    mkdirSync(join(ws.outDir, 'result.bundle'));
    expect(() => importAndCheck(ws, settings, base, 'auto/test')).toThrow(/not a regular file/);
  });

  test('no bundle means no commits', () => {
    expect(importAndCheck(ws, settings, base, 'auto/test')).toBeNull();
  });
});
