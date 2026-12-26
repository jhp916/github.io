import { isIP } from 'node:net';

/** IP 문자열 → 바이트 배열(4 또는 16). 유효하지 않거나 zone ID가 있으면 null. */
export function ipBytes(ip) {
  const v = isIP(ip ?? '');
  if (v === 4) return ip.split('.').map(Number);
  if (v !== 6 || ip.includes('%')) return null;
  let s = ip;
  const v4 = /:(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const b = v4[1].split('.').map(Number);
    s = s.slice(0, -v4[1].length) + ((b[0] << 8) | b[1]).toString(16) + ':' + ((b[2] << 8) | b[3]).toString(16);
  }
  const [l, r] = s.split('::');
  const a = l ? l.split(':') : [], z = r ? r.split(':') : [];
  const g = r === undefined ? a : [...a, ...Array(8 - a.length - z.length).fill('0'), ...z];
  return g.flatMap((h) => { const n = parseInt(h, 16); return [n >> 8, n & 255]; });
}

/** IPv4-mapped IPv6(::ffff:a.b.c.d)를 IPv4 바이트로 바꾼다. */
const unmap = (b) => (b?.length === 16 && b.slice(0, 10).every((x) => !x) && b[10] === 255 && b[11] === 255 ? b.slice(12) : b);

export function inCidr(bytes, cidr) {
  const [net, len] = cidr.split('/');
  const n = ipBytes(net);
  if (!n || n.length !== bytes.length) return false;
  let bits = len === undefined ? n.length * 8 : Number(len);
  for (let i = 0; bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 255 : (255 << (8 - bits)) & 255;
    if ((n[i] & mask) !== (bytes[i] & mask)) return false;
  }
  return true;
}

export const isBlockedIp = (ip, cidrs) => { const b = ipBytes(ip); return !b || cidrs.some((c) => inCidr(b, c)); };

/** 신뢰하는 프록시를 거친 경우에만 X-Forwarded-For를 오른쪽부터 해석한다. */
export function clientIp(remote, xff, trusted = []) {
  const isTrusted = (ip) => { const b = unmap(ipBytes(ip)); return !!b && trusted.some((c) => inCidr(b, c)); };
  if (!xff || !isTrusted(remote)) return remote;
  let cur = remote;
  for (const hop of xff.split(',').map((s) => s.trim()).reverse()) {
    if (!ipBytes(hop)) return cur;
    cur = hop;
    if (!isTrusted(hop)) return cur;
  }
  return cur;
}

/** 제한 키: IPv4는 주소 그대로, IPv6는 /64. */
export function ipKey(ip) {
  const b = unmap(ipBytes(ip));
  if (!b) return 'unknown';
  return b.length === 4 ? b.join('.') : Buffer.from(b.slice(0, 8)).toString('hex');
}
