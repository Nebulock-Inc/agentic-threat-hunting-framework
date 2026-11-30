import { execFileSync } from 'child_process';

export interface Issue {
  number: number;
  title: string;
  body: string;
  labels: Array<{ name: string }>;
  user: { login: string };
}

export interface PRComment {
  id: number;
  body: string;
  user: { login: string };
  created_at: string;
}

export function listOpenIssues(repo: string): Issue[] {
  const raw = execFileSync('gh', [
    'issue', 'list',
    '--repo', repo,
    '--state', 'open',
    '--json', 'number,title,body,labels,author',
    '--limit', '100',
  ], { encoding: 'utf-8' });

  // gh uses 'author' in issue list, normalize to 'user'
  return JSON.parse(raw).map((issue: Record<string, unknown>) => ({
    ...issue,
    user: (issue.author as { login: string }) ?? { login: 'unknown' },
  }));
}

// Roles allowed to drive the autonomous agent. Triage and read are excluded:
// both can open issues, and triage can apply labels, but neither can push.
const WRITE_ROLES = new Set(['admin', 'maintain', 'write']);

/**
 * Decide write access from a `GET /repos/{repo}/collaborators/{user}/permission`
 * response. Fails closed: anything unexpected is "no".
 *
 * `user.permissions.push` is the effective push right (covers custom roles that
 * inherit write); `role_name` is the fallback. The legacy `permission` field is
 * ignored because it reports maintain as write and triage as read.
 */
export function hasWriteAccess(permissionResponse: unknown): boolean {
  if (!permissionResponse || typeof permissionResponse !== 'object') return false;
  const r = permissionResponse as {
    role_name?: unknown;
    user?: { permissions?: { push?: unknown } } | null;
  };
  const push = r.user?.permissions?.push;
  if (typeof push === 'boolean') return push;
  return typeof r.role_name === 'string' && WRITE_ROLES.has(r.role_name);
}

const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

/**
 * True only if `username` has effective write, maintain or admin permission on
 * `repo`, according to the GitHub API. Any error is treated as "no".
 */
export function hasWritePermission(repo: string, username: string): boolean {
  if (!LOGIN_RE.test(username)) return false;
  try {
    const raw = execFileSync('gh', ['api', `repos/${repo}/collaborators/${username}/permission`], {
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return hasWriteAccess(JSON.parse(raw));
  } catch {
    return false;
  }
}

/** Memoizes a permission check for the life of one cycle. */
export function cachedPermissionCheck(
  check: (username: string) => boolean,
): (username: string) => boolean {
  const cache = new Map<string, boolean>();
  return (username: string) => {
    if (!cache.has(username)) cache.set(username, check(username));
    return cache.get(username)!;
  };
}

/** Split comments into those from writers and those to ignore. */
export function partitionTrustedComments(
  comments: PRComment[],
  isTrusted: (username: string) => boolean,
): { trusted: PRComment[]; ignored: PRComment[] } {
  const trusted: PRComment[] = [];
  const ignored: PRComment[] = [];
  for (const c of comments) {
    const login = c?.user?.login;
    (typeof login === 'string' && isTrusted(login) ? trusted : ignored).push(c);
  }
  return { trusted, ignored };
}

export function postComment(repo: string, issueNumber: number, body: string): void {
  execFileSync('gh', ['issue', 'comment', String(issueNumber), '--repo', repo, '--body', body]);
}

export function listPRCommentsSince(repo: string, prNumber: number, since: string): PRComment[] {
  try {
    const raw = execFileSync('gh', [
      'api', `repos/${repo}/pulls/${prNumber}/comments?since=${encodeURIComponent(since)}`,
    ], { encoding: 'utf-8' });
    return JSON.parse(raw);
  } catch {
    return [];
  }
}

export function getPRHead(repo: string, prNumber: number): { ref: string; sha: string; repoFullName: string } {
  const raw = execFileSync('gh', [
    'api', `repos/${repo}/pulls/${prNumber}`,
    '--jq', '{ref: .head.ref, sha: .head.sha, repoFullName: (.head.repo.full_name // "")}',
  ], { encoding: 'utf-8' });
  return JSON.parse(raw);
}

/** The fields of an issue that become the agent's task, for change detection. */
export function issueRevision(issue: Pick<Issue, 'title' | 'body'>): string {
  return JSON.stringify([issue.title ?? '', issue.body ?? '']);
}

export function getIssue(repo: string, issueNumber: number): Issue {
  const raw = execFileSync('gh', [
    'issue', 'view', String(issueNumber),
    '--repo', repo,
    '--json', 'number,title,body,labels,author',
  ], { encoding: 'utf-8' });
  const issue = JSON.parse(raw);
  return { ...issue, user: issue.author ?? { login: 'unknown' } };
}
