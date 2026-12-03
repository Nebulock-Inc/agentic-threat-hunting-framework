/**
 * Request policy for the worker's Anthropic API proxy.
 *
 * The worker only ever holds a placeholder key; the proxy adds the real one.
 * Because every allowed request is billed to that key and executed by
 * Anthropic, the proxy also refuses features that make Anthropic's servers
 * reach third parties on the worker's behalf (server tools such as web_fetch,
 * MCP connector), since those would be an exfiltration channel.
 */
export const UPSTREAM = 'https://api.anthropic.com';
export const MAX_BODY_BYTES = 32 * 1024 * 1024;

const ROUTES: Array<{ method: string; path: RegExp }> = [
  { method: 'POST', path: /^\/v1\/messages$/ },
  { method: 'POST', path: /^\/v1\/messages\/count_tokens$/ },
  { method: 'GET', path: /^\/v1\/models(\/[A-Za-z0-9._-]+)?$/ },
];

const FORWARD_HEADERS = ['content-type', 'accept', 'anthropic-version', 'anthropic-beta', 'user-agent'];

/** Returns why the request is refused, or null if it may be forwarded. */
export function checkRequest(method: string, pathname: string, body: unknown): string | null {
  if (!ROUTES.some(r => r.method === method && r.path.test(pathname))) {
    return `route not allowed: ${method} ${pathname}`;
  }
  if (method !== 'POST') return null;
  if (!body || typeof body !== 'object' || Array.isArray(body)) return 'body must be a JSON object';
  const b = body as Record<string, unknown>;
  for (const k of ['mcp_servers', 'container']) {
    if (k in b) return `field not allowed: ${k}`;
  }
  if (b.tools !== undefined) {
    if (!Array.isArray(b.tools)) return 'tools must be an array';
    for (const t of b.tools) {
      if (!t || typeof t !== 'object') return 'malformed tool';
      const type = (t as Record<string, unknown>).type;
      // Client tools carry no type (or "custom"); anything else is a server tool.
      if (type !== undefined && type !== 'custom') return `server tool not allowed: ${String(type)}`;
    }
  }
  return null;
}

/** Outbound headers: an allowlist of the client's, plus the real key. Client auth is never forwarded. */
export function forwardHeaders(incoming: Headers, apiKey: string): Headers {
  const out = new Headers();
  for (const name of FORWARD_HEADERS) {
    const v = incoming.get(name);
    if (v !== null) out.set(name, v);
  }
  out.set('x-api-key', apiKey);
  return out;
}

/** Response headers safe to pass back (body is already decoded by fetch). */
export function responseHeaders(upstream: Headers): Headers {
  const out = new Headers(upstream);
  for (const h of ['content-encoding', 'content-length', 'set-cookie', 'transfer-encoding']) out.delete(h);
  return out;
}
