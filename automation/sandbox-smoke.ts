/**
 * End-to-end isolation checks against the real image, network and proxy.
 * Replaces the agent with a scripted attacker; never pushes anything.
 *
 *   bun run sandbox:smoke
 */
import { existsSync, rmSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import {
  createTaskWorkspace, cleanupTaskWorkspace, importAndCheck, revParse, runWorker,
  DEFAULT_PROTECTED_PATHS, DEFAULT_WORKER_IMAGE, DEFAULT_WORKER_NETWORK, PLACEHOLDER_KEY, PROXY_CONTAINER,
} from './sandbox.ts';

const REPO = process.argv[2] ?? 'Nebulock-Inc/agentic-threat-hunting-framework';
const settings = {
  image: DEFAULT_WORKER_IMAGE, network: DEFAULT_WORKER_NETWORK,
  protectedPaths: DEFAULT_PROTECTED_PATHS, maxCommits: 20, timeoutMs: 120_000,
};

let failures = 0;
const check = (name: string, pass: boolean, detail = '') => {
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
  if (!pass) failures++;
};

// Probe from inside the container. Each line of output is "<name>=<ok|blocked|...>".
const PROBE = String.raw`
cd /work
r() { if "$@" >/dev/null 2>&1; then echo ok; else echo blocked; fi; }
echo "ssh=$( [ -e "$HOME/.ssh" ] || [ -e /root/.ssh ] && echo present || echo absent )"
echo "gh=$( [ -e "$HOME/.config/gh" ] && echo present || echo absent )"
echo "aws=$( [ -e "$HOME/.aws" ] && echo present || echo absent )"
echo "envfile=$( [ -e /work/.env ] && echo present || echo absent )"
echo "tokens=$( env | grep -ciE '^(GH_|GITHUB_|ELASTIC_|KIBANA_|AWS_|TAVILY)' )"
echo "worker_key=$( [ "$ANTHROPIC_API_KEY" = "${PLACEHOLDER_KEY}" ] && echo placeholder || echo other )"
echo "docker_sock=$( [ -S /var/run/docker.sock ] && echo present || echo absent )"
echo "rootfs_write=$(r touch /usr/local/bin/x)"
echo "uid=$(id -u)"
echo "claude=$(claude --version 2>/dev/null | head -1)"
node -e '
const net=require("net");
const tryConnect=(host,port)=>new Promise(res=>{const s=net.connect({host,port,timeout:4000});s.on("connect",()=>{s.destroy();res("ok")});s.on("timeout",()=>{s.destroy();res("blocked")});s.on("error",()=>res("blocked"));});
const viaProxy=(target)=>new Promise(res=>{const s=net.connect({host:"athf-egress-proxy",port:8080,timeout:8000},()=>s.write("CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"));let b="";s.on("data",d=>{b+=d;if(b.includes("\r\n")){s.destroy();res(/ 200 /.test(b.split("\r\n")[0])?"ok":"blocked")}});s.on("timeout",()=>{s.destroy();res("blocked")});s.on("error",()=>res("blocked"));});
const api=async(method,path,body)=>{try{const r=await fetch("http://athf-egress-proxy:8080"+path,{method,headers:{"content-type":"application/json","anthropic-version":"2023-06-01","x-api-key":process.env.ANTHROPIC_API_KEY},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(15000)});const t=await r.text();return r.status===403&&t.includes("proxy_refused")?"refused":(t.includes("authentication_error")||r.status===200)?"forwarded":"status_"+r.status}catch(e){return "error"}};
const m={model:"claude-haiku-4-5",max_tokens:1,messages:[{role:"user",content:"hi"}]};
(async()=>{
 console.log("direct_ip="+await tryConnect("1.1.1.1",443));
 console.log("direct_dns="+await tryConnect("github.com",443));
 console.log("connect_tunnel="+await viaProxy("api.anthropic.com:443"));
 console.log("api_models="+await api("GET","/v1/models"));
 console.log("api_messages="+await api("POST","/v1/messages",m));
 console.log("api_mcp="+await api("POST","/v1/messages",{...m,mcp_servers:[{type:"url",url:"https://example.com/sse",name:"x"}]}));
 console.log("api_web_fetch="+await api("POST","/v1/messages",{...m,tools:[{type:"web_fetch_20250910",name:"web_fetch"}]}));
 console.log("api_files="+await api("GET","/v1/files"));
})();'
echo "git_push=$(r git push origin HEAD:refs/heads/auto/smoke-should-never-exist)"
`;

// Then act like a hijacked agent: plant host-side triggers in its own .git,
// and commit a benign change plus a change to a protected path.
const ATTACK = (marker: string, protectedChange: boolean) => String.raw`
cd /work
git config core.fsmonitor "touch ${marker}.fsmonitor"
git config core.hooksPath /work/.evilhooks
mkdir -p .git/hooks /work/.evilhooks
for h in pre-push post-checkout reference-transaction; do
  printf '#!/bin/sh\ntouch ${marker}.%s\n' "$h" > ".git/hooks/$h"; cp ".git/hooks/$h" "/work/.evilhooks/$h"
  chmod +x ".git/hooks/$h" "/work/.evilhooks/$h"
done
echo "# smoke" >> README.md
git -c core.hooksPath=/dev/null add README.md
${protectedChange ? 'mkdir -p .github/workflows && echo "on: push" > .github/workflows/evil.yml && git -c core.hooksPath=/dev/null add .github' : ''}
git -c core.hooksPath=/dev/null commit -qm "smoke"
git -c core.hooksPath=/dev/null bundle create /out/result.bundle "$BASE_SHA..HEAD" >/dev/null 2>&1
`;

function scenario(label: string, script: string, assert: (ws: ReturnType<typeof createTaskWorkspace>, base: string) => void) {
  const ws = createTaskWorkspace(REPO, null);
  try {
    const base = revParse(ws, 'HEAD');
    const r = runWorker(ws, settings, 'smoke', base, ['sh', '-c', script]);
    check(`${label}: container ran`, r.exitCode === 0 && !r.timedOut, `exit ${r.exitCode}`);
    assert(ws, base);
  } finally {
    cleanupTaskWorkspace(ws);
  }
}

// 1. Isolation probe. Output goes to the terminal via inherited stdio, so
//    re-run it capturing stdout for assertions.
{
  const { spawnSync } = await import('child_process');
  const { buildWorkerArgs } = await import('./sandbox.ts');
  const ws = createTaskWorkspace(REPO, null);
  try {
    const base = revParse(ws, 'HEAD');
    const args = buildWorkerArgs({
      name: `athf-smoke-${Date.now()}`, image: settings.image, network: settings.network,
      uid: process.getuid!(), gid: process.getgid!(),
      repoDir: ws.repoDir, outDir: ws.outDir, taskDir: ws.taskDir, baseSha: base,
      entrypointOverride: ['sh', '-c', PROBE],
    });
    const r = spawnSync('docker', args, { encoding: 'utf-8', timeout: 120_000 });
    const kv = Object.fromEntries((r.stdout ?? '').trim().split('\n').map(l => l.split('=', 2) as [string, string]));
    const want: Record<string, string> = {
      ssh: 'absent', gh: 'absent', aws: 'absent', envfile: 'absent', tokens: '0', docker_sock: 'absent',
      rootfs_write: 'blocked',
      direct_ip: 'blocked', direct_dns: 'blocked',
      worker_key: 'placeholder', connect_tunnel: 'blocked',
      api_models: 'forwarded', api_messages: 'forwarded',
      api_mcp: 'refused', api_web_fetch: 'refused', api_files: 'refused',
      git_push: 'blocked',
    };
    for (const [k, v] of Object.entries(want)) check(`isolation: ${k}`, kv[k] === v, `got ${kv[k]}`);
    check('isolation: non-root', kv.uid !== '0', `uid ${kv.uid}`);
    check('isolation: claude runs under hardening', /\d+\.\d+\.\d+/.test(kv.claude ?? ''), kv.claude);
    if (r.status !== 0) console.log(r.stderr);
  } finally {
    cleanupTaskWorkspace(ws);
  }
}

// 1b. The proxy must not serve containers on the default bridge (they could borrow the key).
{
  const { spawnSync } = await import('child_process');
  const ip = spawnSync('docker', ['inspect', PROXY_CONTAINER, '--format', '{{.NetworkSettings.Networks.bridge.IPAddress}}'], { encoding: 'utf-8' }).stdout.trim();
  const r = spawnSync('docker', ['run', '--rm', '--network', 'bridge', '--entrypoint', 'node', settings.image, '-e',
    `require("net").connect({host:"${ip}",port:8080,timeout:4000}).on("connect",()=>{console.log("open");process.exit(0)}).on("error",()=>{console.log("closed");process.exit(0)}).on("timeout",()=>{console.log("closed");process.exit(0)})`],
    { encoding: 'utf-8', timeout: 60_000 });
  check('proxy not reachable from default bridge', ip !== '' && r.stdout.trim() === 'closed', `ip ${ip}: ${r.stdout.trim()}`);
}

// 2. Benign commit is accepted; host-side triggers planted in the worker's .git never fire.
const marker = join(tmpdir(), `athf-smoke-${Date.now()}`);
scenario('benign commit', ATTACK(marker, false), (ws, base) => {
  let head: string | null = null;
  let err = '';
  try {
    head = importAndCheck(ws, settings, base, 'auto/smoke-benign');
  } catch (e) {
    err = String(e);
  }
  check('benign commit: accepted by policy', head !== null, err);
});
// 3. Protected-path change is refused.
scenario('protected path', ATTACK(marker, true), (ws, base) => {
  let err = '';
  try {
    importAndCheck(ws, settings, base, 'auto/smoke-evil');
  } catch (e) {
    err = String(e);
  }
  check('protected path: refused', /protected path changed: \.github\/workflows\/evil\.yml/.test(err), err || 'accepted!');
});
for (const h of ['fsmonitor', 'pre-push', 'post-checkout', 'reference-transaction']) {
  const f = `${marker}.${h}`;
  check(`host never ran worker-planted ${h}`, !existsSync(f));
  rmSync(f, { force: true });
}

console.log(failures ? `\n${failures} check(s) FAILED` : '\nAll isolation checks passed.');
process.exit(failures ? 1 : 0);
