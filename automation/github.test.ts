import { describe, expect, test } from 'bun:test';
import { hasWriteAccess, partitionTrustedComments, cachedPermissionCheck, type PRComment } from './github.ts';

// Shapes of GET /repos/{repo}/collaborators/{user}/permission
const perm = (role_name: string, push: boolean | undefined, permission = role_name) => ({
  permission,
  role_name,
  user: { login: 'x', permissions: push === undefined ? undefined : { push } },
});

describe('hasWriteAccess (ATHF-3 issue author gate)', () => {
  test.each([
    ['admin', true],
    ['maintain', true],
    ['write', true],
  ])('%s is allowed', (role, push) => {
    expect(hasWriteAccess(perm(role, push))).toBe(true);
  });

  test('triage is refused even though it can label issues', () => {
    // Legacy `permission` reports triage as "read"; push is false.
    expect(hasWriteAccess(perm('triage', false, 'read'))).toBe(false);
  });

  test('read and none are refused', () => {
    expect(hasWriteAccess(perm('read', false))).toBe(false);
    expect(hasWriteAccess(perm('none', false))).toBe(false);
  });

  test('push=false wins over a write-sounding role name', () => {
    expect(hasWriteAccess(perm('write', false))).toBe(false);
  });

  test('custom role with effective push is allowed', () => {
    expect(hasWriteAccess(perm('security-engineer', true))).toBe(true);
  });

  test('unknown custom role without push info is refused', () => {
    expect(hasWriteAccess(perm('security-engineer', undefined))).toBe(false);
  });

  test.each([null, undefined, 'write', 42, {}, { user: null }, { role_name: 7 }])(
    'malformed response %p fails closed',
    (r) => {
      expect(hasWriteAccess(r)).toBe(false);
    },
  );
});

describe('partitionTrustedComments (ATHF-3 PR review comment gate)', () => {
  const c = (id: number, login: unknown): PRComment =>
    ({ id, body: `b${id}`, user: { login }, created_at: '' }) as unknown as PRComment;

  test('only comments from writers are forwarded', () => {
    const writers = new Set(['maintainer']);
    const { trusted, ignored } = partitionTrustedComments(
      [c(1, 'maintainer'), c(2, 'drive-by'), c(3, 'maintainer')],
      (u) => writers.has(u),
    );
    expect(trusted.map((x) => x.id)).toEqual([1, 3]);
    expect(ignored.map((x) => x.id)).toEqual([2]);
  });

  test('comments with missing or odd user are ignored', () => {
    const broken = [c(1, undefined), { id: 2, body: '', created_at: '' } as unknown as PRComment];
    const { trusted, ignored } = partitionTrustedComments(broken, () => true);
    expect(trusted).toEqual([]);
    expect(ignored.length).toBe(2);
  });
});

describe('cachedPermissionCheck', () => {
  test('calls the API once per user per cycle', () => {
    let calls = 0;
    const check = cachedPermissionCheck((u) => {
      calls++;
      return u === 'a';
    });
    expect([check('a'), check('a'), check('b'), check('b')]).toEqual([true, true, false, false]);
    expect(calls).toBe(2);
  });
});
