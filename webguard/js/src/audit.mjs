import { createHmac, timingSafeEqual } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, fstatSync, openSync, readSync } from 'node:fs';
import { deriveKey } from './tokens.mjs';

const GENESIS = '0'.repeat(64);
const link = (key, prev, json) => createHmac('sha256', key).update(`${prev}\n${json}`).digest('hex');

export function redact(cfg, v, depth = 0) {
  if (typeof v === 'string') return v.length > cfg.maxValueLength ? v.slice(0, cfg.maxValueLength) + '…' : v;
  if (v === null || typeof v !== 'object') return v;
  if (depth > 5) return '[depth]';
  if (Array.isArray(v)) return v.slice(0, 50).map((x) => redact(cfg, x, depth + 1));
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cfg.redactKeys.some((r) => k.toLowerCase().includes(r)) ? '[redacted]' : redact(cfg, x, depth + 1)]));
}
function lastMac(file) {
  if (!existsSync(file)) return GENESIS;
  const fd = openSync(file, 'r');
  try {
    const size = fstatSync(fd).size, buf = Buffer.alloc(Math.min(size, 65536));
    readSync(fd, buf, 0, buf.length, size - buf.length);
    return buf.toString('utf8').trimEnd().split('\n').pop().slice(0, 64) || GENESIS;
  } finally { closeSync(fd); }
}
/** 파일 하나에는 프로세스 하나만 써야 한다. 여러 프로세스라면 파일을 나눈다. */
export function createAudit(cfg, { file, secret }) {
  const key = deriveKey(secret, 'audit');
  let prev = lastMac(file);
  return (event) => {
    const json = JSON.stringify(redact(cfg, { ts: new Date().toISOString(), ...event }));
    const mac = link(key, prev, json);
    appendFileSync(file, `${mac} ${json}\n`, { mode: 0o600 });
    prev = mac;
  };
}
/** 문제가 있는 첫 줄 번호(1부터). 이상이 없으면 0. */
export function verifyAudit(text, secret) {
  const key = deriveKey(secret, 'audit');
  let prev = GENESIS;
  const lines = text.split('\n').filter(Boolean);
  for (let i = 0; i < lines.length; i++) {
    const mac = lines[i].slice(0, 64), want = link(key, prev, lines[i].slice(65));
    if (mac.length !== 64 || !timingSafeEqual(Buffer.from(want), Buffer.from(mac.replace(/[^0-9a-f]/g, '0')))) return i + 1;
    prev = mac;
  }
  return 0;
}
