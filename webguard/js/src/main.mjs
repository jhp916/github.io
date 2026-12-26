import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** 이 모듈이 직접 실행됐는가. 심볼릭 링크와 Windows 드라이브 문자의 대소문자 차이를 흡수한다. */
export function isMain(moduleUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => { const r = realpathSync(p); return process.platform === 'win32' ? r.toLowerCase() : r; };
  try { return norm(process.argv[1]) === norm(fileURLToPath(moduleUrl)); } catch { return false; }
}
