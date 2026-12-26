import https from 'node:https';
import http from 'node:http';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { isBlockedIp } from './ip.mjs';

const deny = (m) => { throw new Error(`SSRF 차단: ${m}`); };

/** URL을 검증하고 접속할 IP를 확정한다. */
export async function resolvePublic(cfg, url, resolve = (h) => lookup(h, { all: true })) {
  const u = new URL(url), scheme = u.protocol.slice(0, -1);
  if (!cfg.schemes.includes(scheme)) deny('scheme');
  if (u.username || u.password) deny('credentials');
  if (!cfg.ports.includes(Number(u.port || (scheme === 'https' ? 443 : 80)))) deny('port');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = isIP(host) ? [{ address: host, family: isIP(host) }] : await resolve(host);
  if (!addrs.length || addrs.some((a) => isBlockedIp(a.address, cfg.blockedCidrs))) deny('address');
  return { url: u, address: addrs[0].address, family: addrs[0].family };
}

/** 검증한 IP로만 접속한다. 리다이렉트는 따라가지 않고 그대로 돌려준다. */
export async function safeFetch(cfg, url, { method = 'GET', headers = {}, body, resolve } = {}) {
  const t = await resolvePublic(cfg, url, resolve);
  return new Promise((ok, fail) => {
    const req = (t.url.protocol === 'https:' ? https : http).request(t.url, {
      method, headers, agent: false, signal: AbortSignal.timeout(cfg.timeoutMs),
      lookup: (_h, o, cb) => (o.all ? cb(null, [{ address: t.address, family: t.family }]) : cb(null, t.address, t.family)),
    }, (res) => {
      const chunks = []; let n = 0;
      res.on('data', (c) => { n += c.length; if (n > cfg.maxResponseBytes) req.destroy(new Error('응답 크기 초과')); else chunks.push(c); });
      res.on('end', () => ok({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', fail);
    });
    req.on('error', fail);
    req.end(body);
  });
}
