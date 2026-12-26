#!/usr/bin/env node
// 저장소 루트의 정적 HTML에 인라인 스크립트 해시 기반 <meta> CSP를 넣는다. --check: 확인만
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const META = /<meta http-equiv="Content-Security-Policy" content="[^"]*">/;
export function applyCsp(html) {
  if (!META.test(html)) return null; // CSP를 쓰지 않는 페이지는 건드리지 않는다
  // 브라우저는 줄바꿈을 LF로 바꾼 뒤 해시한다
  const hashes = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map((m) => `'sha256-${createHash('sha256').update(m[1].replace(/\r\n?/g, '\n')).digest('base64')}'`);
  const csp = `default-src 'none'; script-src ${hashes.join(' ') || "'none'"}; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'`;
  return html.replace(META, () => `<meta http-equiv="Content-Security-Policy" content="${csp}">`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = fileURLToPath(new URL('../../', import.meta.url)), check = process.argv.includes('--check');
  let stale = 0;
  for (const f of readdirSync(root).filter((x) => /\.html?$/i.test(x))) {
    const src = readFileSync(root + f, 'utf8'), out = applyCsp(src);
    if (out === null) { console.log(`${f}: CSP 없음(건너뜀)`); continue; }
    if (out === src) { console.log(`${f}: 최신`); continue; }
    stale++;
    if (check) console.error(`${f}: 스크립트가 바뀌었습니다. webguard에서 npm run site를 실행하세요`);
    else { writeFileSync(root + f, out); console.log(`${f}: 갱신`); }
  }
  process.exit(check && stale ? 1 : 0);
}
