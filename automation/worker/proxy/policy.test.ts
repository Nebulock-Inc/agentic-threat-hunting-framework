import { describe, expect, test } from 'bun:test';
import { checkRequest, forwardHeaders, responseHeaders } from './policy.ts';

const msg = (extra: Record<string, unknown> = {}) => ({ model: 'm', max_tokens: 1, messages: [], ...extra });

describe('checkRequest', () => {
  test('plain messages call with client tools is allowed', () => {
    expect(checkRequest('POST', '/v1/messages', msg({ tools: [{ name: 'Bash', input_schema: {} }, { type: 'custom', name: 'x', input_schema: {} }] }))).toBeNull();
    expect(checkRequest('POST', '/v1/messages/count_tokens', msg())).toBeNull();
    expect(checkRequest('GET', '/v1/models', undefined)).toBeNull();
    expect(checkRequest('GET', '/v1/models/claude-x', undefined)).toBeNull();
  });

  test.each(['web_fetch_20250910', 'web_search_20250305', 'code_execution_20250825', 'computer_20250124'])(
    'server tool %s is refused (exfil via Anthropic servers)',
    (type) => {
      expect(checkRequest('POST', '/v1/messages', msg({ tools: [{ type, name: 'x' }] }))).toMatch(/server tool/);
    },
  );

  test('MCP connector and containers are refused', () => {
    expect(checkRequest('POST', '/v1/messages', msg({ mcp_servers: [{ url: 'https://evil' }] }))).toMatch(/mcp_servers/);
    expect(checkRequest('POST', '/v1/messages', msg({ container: 'c' }))).toMatch(/container/);
  });

  test.each([
    ['GET', '/v1/files'],
    ['POST', '/v1/files'],
    ['POST', '/v1/messages/batches'],
    ['GET', '/v1/messages'],
    ['POST', '/v1/messages/../files'],
    ['DELETE', '/v1/models/x'],
    ['POST', '/api/oauth/token'],
  ])('route %s %s is refused', (method, path) => {
    expect(checkRequest(method, path, msg())).toMatch(/route not allowed/);
  });

  test('malformed bodies fail closed', () => {
    for (const b of [null, [], 'x', 1]) expect(checkRequest('POST', '/v1/messages', b)).not.toBeNull();
    expect(checkRequest('POST', '/v1/messages', msg({ tools: 'x' }))).not.toBeNull();
    expect(checkRequest('POST', '/v1/messages', msg({ tools: [null] }))).not.toBeNull();
  });
});

describe('forwardHeaders', () => {
  test('client auth is dropped and the real key is set', () => {
    const h = forwardHeaders(new Headers({
      'x-api-key': 'worker-supplied',
      authorization: 'Bearer worker',
      cookie: 'a=b',
      'anthropic-version': '2023-06-01',
      'content-type': 'application/json',
      'x-forwarded-for': '1.2.3.4',
    }), 'REAL');
    expect(h.get('x-api-key')).toBe('REAL');
    expect(h.get('authorization')).toBeNull();
    expect(h.get('cookie')).toBeNull();
    expect(h.get('x-forwarded-for')).toBeNull();
    expect(h.get('anthropic-version')).toBe('2023-06-01');
  });

  test('response drops encoding/length/cookies', () => {
    const h = responseHeaders(new Headers({ 'content-encoding': 'gzip', 'content-length': '5', 'set-cookie': 'x', 'content-type': 'text/event-stream' }));
    expect([...h.keys()]).toEqual(['content-type']);
  });
});
