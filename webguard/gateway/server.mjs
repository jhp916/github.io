#!/usr/bin/env node
// 언어 중립 게이트웨이: C·Java·Python·Go·PHP 등 어떤 HTTP 백엔드든 앞에 두고 보호한다.
//   [인터넷] → TLS 종단(CDN/Nginx) → [이 게이트웨이] → [백엔드: 외부에서 직접 접근 불가해야 함]
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { collectBody, createAudit, createGuard, inspectUpload, loadPolicy } from '../js/src/index.mjs';

const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'expect']);
const fail = (status, reason) => Object.assign(new Error(reason), { status });

/** 검사용으로만 해석한다. 백엔드에는 원본 바이트를 그대로 보낸다. */
async function parseBody(raw, contentType, uploadCfg) {
  const type = (contentType ?? '').split(';')[0].trim().toLowerCase();
  if (!raw.length) return {};
  if (type === 'application/json') { try { return JSON.parse(raw.toString('utf8')); } catch { throw fail(400, 'json'); } }
  let entries;
  if (type === 'multipart/form-data') {
    try { entries = [...await new Response(raw, { headers: { 'content-type': contentType } }).formData()]; } catch { throw fail(400, 'multipart'); }
  } else entries = [...new URLSearchParams(raw.toString('utf8'))];
  const out = [];
  for (const [k, v] of entries) {
    if (typeof v === 'string') { out.push({ [k]: v }); continue; }
    if (!v.name && !v.size) continue; // 파일을 고르지 않은 입력란
    const r = inspectUpload(uploadCfg, { name: v.name, size: v.size, head: Buffer.from(await v.slice(0, 64).arrayBuffer()) });
    if (!r.ok) throw fail(415, `upload-${r.reason}`);
    out.push({ [k]: v.name });
  }
  return out;
}

export function createGateway({ upstream, policy = loadPolicy(), modes = {}, onEvent = () => {}, upstreamTimeoutMs = 30_000, headersTimeoutMs = 10_000, ...opts }) {
  const up = new URL(upstream);
  if (up.protocol !== 'http:') throw new Error('upstream은 내부망의 http:// 주소여야 합니다');
  // 백엔드가 nonce를 쓰도록 고쳐지기 전까지 CSP는 보고 전용으로 둔다
  const guard = createGuard({ policy, onEvent, ...opts, modes: { G01: 'monitor', ...modes } });
  const g3 = policy.guards.G03.config, before = guard.request();

  const server = http.createServer({ connectionsCheckingInterval: 1000 }, (req, res) => before(req, res, async () => {
    const ip = guard.clientIp(req);
    const reject = (status, reason) => {
      onEvent({ action: 'deny', guard: 'gateway', reason, ip, method: req.method, path: req.url.split('?')[0].slice(0, 256) });
      if (res.headersSent) { res.destroy(); return; }
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Connection: 'close' }).end('{"error":"request_rejected"}');
    };
    let raw;
    try {
      const multipart = /^multipart\/form-data/i.test(req.headers['content-type'] ?? '');
      raw = await collectBody(req, multipart ? g3.maxMultipartBytes : g3.maxBodyBytes);
      req.body = await parseBody(raw, req.headers['content-type'], policy.guards.G08.config);
    } catch (e) { reject(e.status ?? 400, e.status ? e.message : 'body-read'); return; }

    guard.body()(req, res, () => {
      const named = new Set((req.headers.connection ?? '').toLowerCase().split(',').map((s) => s.trim()));
      const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) =>
        !HOP.has(k) && !named.has(k) && !k.startsWith('x-forwarded-') && !k.startsWith('x-webguard-') && !['forwarded', 'x-real-ip', 'content-length'].includes(k) && !k.includes('_')));
      headers['x-forwarded-for'] = ip;
      headers['x-forwarded-proto'] = guard.scheme;
      headers['x-webguard-nonce'] = req.guardNonce;
      if (raw.length || !['GET', 'HEAD', 'OPTIONS'].includes(req.method)) headers['content-length'] = raw.length;
      const out = http.request({ host: up.hostname.replace(/^\[|\]$/g, ''), port: up.port || 80, method: req.method, path: req.url, headers, timeout: upstreamTimeoutMs }, (r) => {
        for (const [k, v] of Object.entries(r.headers)) {
          if (HOP.has(k) || k === 'server' || k === 'x-powered-by') continue;
          if (k === 'content-security-policy') res.removeHeader('Content-Security-Policy-Report-Only'); // 백엔드 정책 우선
          res.setHeader(k, v);
        }
        res.writeHead(r.statusCode);
        r.pipe(res);
        r.on('error', () => res.destroy());
      });
      out.on('timeout', () => out.destroy(new Error('timeout')));
      out.on('error', () => { if (!res.destroyed) reject(502, 'upstream'); });
      res.on('close', () => out.destroy());
      out.end(raw);
    });
  }));
  // Slowloris 완화: 헤더·본문을 천천히 보내며 연결을 붙잡는 공격
  // (Node는 시간 초과를 30초마다 검사하므로 위에서 간격을 1초로 줄였다)
  server.headersTimeout = headersTimeoutMs;
  server.requestTimeout = 30_000;
  server.maxHeadersCount = 100;
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env, list = (s) => (s ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  try {
    const secret = env.WEBGUARD_SECRET;
    const audit = env.WEBGUARD_AUDIT_FILE ? createAudit(loadPolicy().guards.G12.config, { file: env.WEBGUARD_AUDIT_FILE, secret }) : (e) => console.log(JSON.stringify(e));
    const server = createGateway({
      upstream: env.WEBGUARD_UPSTREAM, secret, origins: list(env.WEBGUARD_ORIGINS), trustedProxies: list(env.WEBGUARD_TRUSTED_PROXIES),
      modes: Object.fromEntries(list(env.WEBGUARD_MODES).map((m) => m.split('='))), onEvent: audit,
    });
    const port = Number(env.PORT ?? 8080), host = env.HOST ?? '127.0.0.1';
    server.listen(port, host, () => console.error(`WebGuard 게이트웨이 http://${host}:${port} → ${env.WEBGUARD_UPSTREAM}`));
  } catch (e) { console.error(`설정 오류: ${e.message}`); process.exit(1); }
}
