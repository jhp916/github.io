import { randomBytes } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';

/** @param {{name:string,size:number,head:Buffer}} f head는 파일 앞 16바이트 이상 */
export function inspectUpload(cfg, { name, size, head }) {
  const ext = /\.([a-z0-9]{1,8})$/i.exec(String(name))?.[1].toLowerCase();
  if (!ext || !Object.hasOwn(cfg.types, ext)) return { ok: false, reason: 'extension' };
  if (!(size > 0 && size <= cfg.maxBytes)) return { ok: false, reason: 'size' };
  const t = cfg.types[ext];
  if (!t.magic.every(([o, hex]) => head.subarray(o, o + hex.length / 2).toString('hex') === hex)) return { ok: false, reason: 'magic' };
  return { ok: true, mime: t.mime, storedName: `${randomBytes(16).toString('hex')}.${ext}` };
}

// Windows는 이름 끝의 점·공백을 무시하고(".. " → ".."), CON·NUL 등을 장치로 연다
const WIN_BAD = /[. ]$|^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i;

export function safeJoin(base, user, maxLength = 1024) {
  const fail = () => { throw new Error('허용되지 않은 경로'); };
  if (typeof user !== 'string' || !user || user.length > maxLength || /[\x00-\x1f\x7f\\:]/.test(user) || user.startsWith('/') || user.split('/').includes('..')) fail();
  if (sep === '\\' && user.split('/').some((s) => WIN_BAD.test(s))) fail();
  const root = realpathSync(base), full = join(root, user);
  let p = full;
  while (!existsSync(p)) p = dirname(p);
  const real = realpathSync(p);
  if (real !== root && !real.startsWith(root.endsWith(sep) ? root : root + sep)) fail();
  return full;
}
