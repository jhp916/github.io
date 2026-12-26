import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const deriveKey = (secret, purpose) => createHmac('sha256', secret).update(`webguard/${purpose}`).digest();
const mac = (key, sid, nonce, exp) => createHmac('sha256', key).update(`${sid}|${nonce}|${exp}`).digest('base64url');

export function issueCsrf(key, sid, ttlSec, now = Date.now() / 1000) {
  const nonce = randomBytes(16).toString('base64url'), exp = Math.floor(now) + ttlSec;
  return `${nonce}.${exp}.${mac(key, sid, nonce, exp)}`;
}
export function verifyCsrf(key, sid, token, now = Date.now() / 1000) {
  const m = /^([\w-]{22})\.(\d{1,12})\.([\w-]{43})$/.exec(typeof token === 'string' ? token : '');
  if (!m || Number(m[2]) < now) return false;
  return timingSafeEqual(Buffer.from(mac(key, sid, m[1], m[2])), Buffer.from(m[3]));
}
