import { randomBytes, randomUUID } from 'node:crypto';
import { clientIp, ipKey } from './ip.mjs';
import { inspect } from './waf.mjs';
import { deriveKey, issueCsrf, verifyCsrf } from './tokens.mjs';

/** 단일 프로세스용 저장소. 여러 프로세스라면 같은 add()를 Redis 등으로 구현해 넘긴다. */
export class MemoryStore {
  #m = new Map(); #max;
  constructor(max = 100_000) { this.#max = max; }
  /** 현재 창에 amount를 더하고 {cur, prev}를 돌려준다. */
  add(key, amount, windowSec, now) {
    const w = Math.floor(now / windowSec);
    let e = this.#m.get(key);
    if (!e || e.w !== w) {
      e = { w, cur: 0, prev: e?.w === w - 1 ? e.cur : 0, exp: (w + 2) * windowSec };
      this.#m.delete(key);
      if (this.#m.size >= this.#max) this.#evict(now);
      this.#m.set(key, e);
    }
    e.cur += amount;
    return { cur: e.cur, prev: e.prev };
  }
  #evict(now) {
    for (const [k, e] of this.#m) if (e.exp <= now) this.#m.delete(k);
    while (this.#m.size >= this.#max) this.#m.delete(this.#m.keys().next().value);
  }
}

const decode = (s) => { try { return decodeURIComponent(s); } catch { return null; } };
const underPrefix = (path, p) => path === p || path.startsWith(p + '/');

function parseUrl(url) {
  const i = url.indexOf('?');
  let path = decode(i < 0 ? url : url.slice(0, i));
  const query = i < 0 ? [] : [...new URLSearchParams(url.slice(i + 1))];
  const canon = path?.toLowerCase().replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
  return { path, canon, query };
}

/** 본문을 [경로, 값] 목록으로 편다. 한도를 넘으면 null. */
function flatten(body, cfg) {
  const out = [], keys = [], stack = [[body, '', 0]];
  while (stack.length) {
    const [v, name, depth] = stack.pop();
    if (depth > cfg.maxDepth) return null;
    if (v !== null && typeof v === 'object') {
      for (const k of Object.keys(v)) {
        if (keys.push(k) > cfg.maxFields) return null;
        stack.push([v[k], name ? `${name}.${k}` : k, depth + 1]);
      }
    } else if (v !== null && v !== undefined) out.push([name, String(v)]);
  }
  return { fields: out, keys };
}

export function createGuard({ policy, secret, origins, store = new MemoryStore(), trustedProxies = [], modes = {}, getSessionId = () => null, onEvent = () => {}, clock = () => Date.now() / 1000 }) {
  if (!secret || Buffer.byteLength(secret) < 32) throw new Error('secret은 32바이트 이상이어야 합니다');
  if (!origins?.length) throw new Error('origins가 필요합니다. 예: ["https://example.com"]');
  const originSet = new Set(origins.map((o) => new URL(o).origin));
  const hosts = new Set([...originSet].map((o) => new URL(o).host));
  const G = policy.guards, cfg = (id) => G[id].config;
  for (const [id, m] of Object.entries(modes)) {
    if (!/^G(0[1-5]|13)$/.test(id) || !['enforce', 'monitor', 'off'].includes(m)) throw new Error(`modes 설정 오류: ${id}=${m}`);
  }
  const mode = (id) => modes[id] ?? G[id].mode;
  const csrfKey = deriveKey(secret, 'csrf');
  const banned = new Set(cfg('G03').bannedKeys);

  const estimate = ({ cur, prev }, windowSec, now) => prev * (1 - (now % windowSec) / windowSec) + cur;
  async function limited(key, { limit, windowSec }) {
    const now = clock();
    const over = estimate(await store.add(key, 1, windowSec, now), windowSec, now) > limit;
    return over ? Math.ceil(windowSec - (now % windowSec)) : 0;
  }
  async function suspicion(ip, amount) {
    const { windowSec, quarantineScore } = cfg('G13'), now = clock();
    return estimate(await store.add(`agent:${ip}`, amount, windowSec, now), windowSec, now) >= quarantineScore;
  }

  /** 검사 하나의 결과를 모드에 따라 거부/기록/무시로 처리한다. */
  function runner(req) {
    const ip = clientIp(req.remoteAddr, req.headers['x-forwarded-for'], trustedProxies);
    const ctx = { ip, key: ipKey(ip), crossSite: req.headers['sec-fetch-site'] === 'cross-site' };
    const events = [];
    const emit = (action, guard, reason, extra) => {
      const e = { action, guard, reason, ip, method: req.method, path: req.url.split('?')[0].slice(0, 256), ...extra };
      events.push(e); onEvent(e);
    };
    const check = async (guard, fn) => {
      if (mode(guard) === 'off') return null;
      const r = await fn();
      if (!r) return null;
      const { status, reason, signal, headers = {}, ...extra } = r;
      const enforce = mode(guard) === 'enforce';
      emit(enforce ? 'deny' : 'monitor', guard, reason, extra);
      if (enforce && signal) await score(signal);
      return enforce ? { action: 'deny', status, guard, reason, headers, events } : null;
    };
    const score = async (signal) => {
      if (mode('G13') === 'off' || ctx.crossSite) return;
      if (await suspicion(ctx.key, cfg('G13').scores[signal])) emit(mode('G13') === 'enforce' ? 'quarantine' : 'monitor', 'G13', `threshold:${signal}`);
    };
    return { ctx, events, check };
  }
  const runAll = async ({ events, check }, checks) => {
    for (const [id, fn] of checks) { const d = await check(id, fn); if (d) return d; }
    return { action: 'allow', events };
  };

  /** 1단계: 본문을 읽기 전. req = {method, url, headers(소문자 키), remoteAddr} */
  async function evaluateRequest(req) {
    const run = runner(req), h = req.headers, u = parseUrl(req.url), c3 = cfg('G03'), c13 = cfg('G13');
    return runAll(run, [
      ['G13', async () => {
        if (await suspicion(run.ctx.key, 0)) return { status: 403, reason: 'quarantined' };
        if (run.ctx.crossSite) return null;
        if (u.canon && c13.traps.some((p) => underPrefix(u.canon, p))) return { status: 404, reason: 'trap', signal: 'trap' };
        const ua = (h['user-agent'] ?? '').toLowerCase();
        const tool = c13.tools.find((t) => ua.includes(t));
        return tool ? { status: 403, reason: 'tool', signal: 'tool', tool } : null;
      }],
      ['G02', async () => {
        const c = cfg('G02');
        const rule = c.rules.find((r) => r.prefixes.some((p) => u.canon !== null && u.canon !== undefined && underPrefix(u.canon, p))) ?? { name: 'default', ...c.default };
        const retry = await limited(`rate:${rule.name}:${run.ctx.key}`, rule);
        return retry ? { status: 429, reason: `rate:${rule.name}`, headers: { 'Retry-After': String(retry) } } : null;
      }],
      ['G03', () => {
        if (!c3.methods.includes(req.method)) return { status: 405, reason: 'method' };
        if (!hosts.has((h.host ?? '').toLowerCase())) return { status: 421, reason: 'host' };
        if (!req.url.startsWith('/')) return { status: 400, reason: 'url-form' };
        if (req.url.length > c3.maxUrlLength) return { status: 414, reason: 'url-length' };
        if (u.path === null || /[\x00-\x1f\x7f]/.test(u.path)) return { status: 400, reason: 'path-encoding' };
        if (u.path.split(/[\/\\]/).includes('..')) return { status: 400, reason: 'path-traversal', signal: 'shape' };
        if (u.query.length > c3.maxFields) return { status: 400, reason: 'too-many-fields' };
        if (u.query.some(([k]) => k.split(/[.[\]]/).some((p) => banned.has(p)))) return { status: 400, reason: 'banned-key', signal: 'shape' };
        const len = h['content-length'], te = h['transfer-encoding'];
        if (len !== undefined && te !== undefined) return { status: 400, reason: 'ambiguous-length' };
        if (len !== undefined && !/^\d{1,15}$/.test(len)) return { status: 400, reason: 'content-length' };
        if (te !== undefined || Number(len ?? 0) > 0) {
          const type = (h['content-type'] ?? '').split(';')[0].trim().toLowerCase();
          if (!c3.contentTypes.includes(type)) return { status: 415, reason: 'content-type' };
          if (Number(len ?? 0) > (type === 'multipart/form-data' ? c3.maxMultipartBytes : c3.maxBodyBytes)) return { status: 413, reason: 'body-size' };
        }
        return null;
      }],
      ['G04', () => {
        if (cfg('G04').safeMethods.includes(req.method)) return null;
        const bad = { status: 403, reason: 'origin' };
        if (h.origin !== undefined) return originSet.has(h.origin.toLowerCase()) ? null : bad;
        if (h['sec-fetch-site'] !== undefined) return ['same-origin', 'none'].includes(h['sec-fetch-site']) ? null : bad;
        return h.cookie ? bad : null;
      }],
      ['G05', () => {
        const c = cfg('G05');
        const r = inspect(c, [['path', u.path ?? ''], ...u.query.flatMap(([k, v]) => [[k, k], [k, v]]), ...c.headers.filter((n) => h[n]).map((n) => [n, h[n]])]);
        return r.hit ? { status: 403, reason: 'signature', signal: 'signature', rules: r.rules, field: r.field } : null;
      }],
    ]);
  }

  /** 2단계: 본문을 파싱한 뒤, 핸들러 실행 전. */
  async function evaluateBody(req, body, sessionId = null) {
    const run = runner(req), c3 = cfg('G03'), c4 = cfg('G04');
    const flat = flatten(body ?? {}, c3);
    return runAll(run, [
      ['G03', () => {
        if (!flat) return { status: 400, reason: 'body-structure' };
        return flat.keys.some((k) => k.split(/[.[\]]/).some((p) => banned.has(p))) ? { status: 400, reason: 'banned-key', signal: 'shape' } : null;
      }],
      ['G04', () => {
        if (!sessionId || c4.safeMethods.includes(req.method)) return null;
        const token = req.headers[c4.header] ?? (Object.hasOwn(body ?? {}, c4.field) ? body[c4.field] : undefined);
        return verifyCsrf(csrfKey, sessionId, token, clock()) ? null : { status: 403, reason: 'csrf-token' };
      }],
      ['G05', () => {
        const r = inspect(cfg('G05'), (flat?.fields ?? []).flatMap(([k, v]) => [[k, k], [k, v]]));
        return r.hit ? { status: 403, reason: 'signature', signal: 'signature', rules: r.rules, field: r.field } : null;
      }],
    ]);
  }

  const toReq = (req) => ({ method: req.method, url: req.originalUrl ?? req.url, headers: req.headers, remoteAddr: req.socket.remoteAddress });
  function deny(res, d) {
    if (res.headersSent) { res.destroy(); return; }
    for (const [k, v] of Object.entries(d.headers ?? {})) res.setHeader(k, v);
    res.statusCode = d.status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Connection', 'close');
    // 규칙 이름은 알려 주지 않는다: 공격자가 우회를 조정하는 단서가 된다
    res.end(JSON.stringify({ error: 'request_rejected', id: randomUUID() }));
  }
  /** 가드 자체의 오류는 통과가 아니라 거부로 처리한다. */
  const wrap = (fn) => async (req, res, next) => {
    let d;
    try { d = await fn(req, res); } catch (e) {
      try { onEvent({ action: 'error', guard: 'core', reason: String(e?.message ?? e).slice(0, 200) }); } catch { /* 기록 실패도 거부로 이어진다 */ }
      d = { action: 'deny', status: 503 };
    }
    if (d.action === 'deny') deny(res, d); else next();
  };

  return {
    evaluateRequest, evaluateBody, policy,
    scheme: new URL([...originSet][0]).protocol.slice(0, -1),
    clientIp: (req) => clientIp(req.socket.remoteAddress, req.headers['x-forwarded-for'], trustedProxies),
    csrfToken: (sessionId) => issueCsrf(csrfKey, sessionId, cfg('G04').ttlSec, clock()),
    /** 계정 단위 제한. 막아야 하면 true. */
    limitAccount: async (account) => (await limited(`account:${deriveKey(secret, 'account:' + String(account).trim().toLowerCase()).toString('hex')}`, cfg('G02').account)) > 0,
    /** 본문 파서보다 먼저 등록한다. */
    request: () => wrap(async (req, res) => {
      req.guardNonce = randomBytes(16).toString('base64');
      if (mode('G01') !== 'off') for (const [k, v] of Object.entries(cfg('G01').headers)) {
        const name = mode('G01') === 'monitor' && k === 'Content-Security-Policy' ? `${k}-Report-Only` : k;
        res.setHeader(name, v.replaceAll('{nonce}', req.guardNonce));
      }
      res.removeHeader('X-Powered-By');
      return evaluateRequest(toReq(req));
    }),
    /** 본문 파서·세션 뒤, 라우트 앞에 등록한다. */
    body: () => wrap((req) => evaluateBody(toReq(req), req.body, getSessionId(req))),
  };
}

/** 본문을 모은다. 한도를 넘으면 소켓을 끊지 않고 413 예외를 던져, 호출부가 응답할 수 있게 한다. */
export function collectBody(req, maxBytes) {
  return new Promise((ok, fail) => {
    const chunks = []; let n = 0;
    const onData = (c) => {
      n += c.length;
      if (n <= maxBytes) { chunks.push(c); return; }
      req.off('data', onData); req.pause();
      fail(Object.assign(new Error('body-size'), { status: 413 }));
    };
    req.on('data', onData).on('end', () => ok(Buffer.concat(chunks))).on('error', fail).on('close', () => fail(Object.assign(new Error('aborted'), { status: 400 })));
  });
}

/** Express 없이 쓸 때의 본문 파서(JSON·urlencoded). 한도를 넘으면 예외를 던진다. */
export async function readBody(req, maxBytes) {
  const raw = await collectBody(req, maxBytes);
  if (!raw.length) return {};
  const text = raw.toString('utf8'), type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
  if (type === 'application/x-www-form-urlencoded') return Object.assign(Object.create(null), Object.fromEntries(new URLSearchParams(text)));
  if (type !== 'application/json') throw Object.assign(new Error('unsupported type'), { status: 415 });
  try { return JSON.parse(text); } catch { throw Object.assign(new Error('invalid json'), { status: 400 }); }
}
