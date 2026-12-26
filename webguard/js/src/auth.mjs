import { randomBytes, scrypt as _scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(_scrypt);
const derive = (pw, salt, { ln, r, p }) => scrypt(pw.normalize('NFKC'), salt, 32, { N: 2 ** ln, r, p, maxmem: 256 * 2 ** ln * r });

export async function hashPassword(cfg, pw) {
  if (typeof pw !== 'string' || [...pw].length < cfg.minLength || [...pw].length > cfg.maxLength) throw new Error(`비밀번호는 ${cfg.minLength}~${cfg.maxLength}자여야 합니다`);
  const salt = randomBytes(16), { ln, r, p } = cfg.scrypt;
  return `$scrypt$ln=${ln},r=${r},p=${p}$${salt.toString('base64url')}$${(await derive(pw, salt, cfg.scrypt)).toString('base64url')}`;
}
/** 계정이 없을 때도 stored=null로 호출하면 비슷한 시간이 걸려 계정 존재 여부가 드러나지 않는다. */
export async function verifyPassword(cfg, pw, stored) {
  if (typeof pw !== 'string' || [...pw].length > cfg.maxLength) return false;
  const m = /^\$scrypt\$ln=(\d{1,2}),r=(\d{1,2}),p=(\d)\$([\w-]+)\$([\w-]+)$/.exec(stored ?? '');
  if (!m) { await derive(pw, Buffer.alloc(16), cfg.scrypt); return false; }
  const got = await derive(pw, Buffer.from(m[4], 'base64url'), { ln: +m[1], r: +m[2], p: +m[3] }), want = Buffer.from(m[5], 'base64url');
  return got.length === want.length && timingSafeEqual(got, want);
}
export const newSessionId = () => randomBytes(32).toString('base64url');
export const sessionCookie = (cfg, id) => `${cfg.cookieName}=${encodeURIComponent(id)}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${cfg.absoluteSec}`;
