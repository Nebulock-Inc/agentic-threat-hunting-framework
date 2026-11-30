import { checkRequest, forwardHeaders, MAX_BODY_BYTES, responseHeaders, UPSTREAM } from './policy.ts';

const apiKey = process.env.ANTHROPIC_API_KEY;
if (!apiKey) {
  console.error('ANTHROPIC_API_KEY is required');
  process.exit(1);
}
// Bind to the worker-network address only, so containers on the default
// bridge can't borrow the key.
const hostname = process.env.LISTEN_HOST;
if (!hostname) {
  console.error('LISTEN_HOST is required');
  process.exit(1);
}

const deny = (status: number, why: string) => {
  console.log(`refused: ${why}`);
  return Response.json({ type: 'error', error: { type: 'proxy_refused', message: why } }, { status });
};

Bun.serve({
  hostname,
  port: 8080,
  maxRequestBodySize: MAX_BODY_BYTES,
  idleTimeout: 255,
  async fetch(req) {
    const url = new URL(req.url);
    let raw: string | undefined;
    let body: unknown;
    if (req.method === 'POST') {
      raw = await req.text();
      try {
        body = JSON.parse(raw);
      } catch {
        return deny(400, 'body is not JSON');
      }
    }
    const why = checkRequest(req.method, url.pathname, body);
    if (why) return deny(403, why);

    const upstream = await fetch(UPSTREAM + url.pathname + url.search, {
      method: req.method,
      headers: forwardHeaders(req.headers, apiKey),
      body: raw,
      redirect: 'manual',
    });
    return new Response(upstream.body, { status: upstream.status, headers: responseHeaders(upstream.headers) });
  },
});
console.log(`api proxy listening on ${hostname}:8080`);
