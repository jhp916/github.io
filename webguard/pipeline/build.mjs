#!/usr/bin/env node
// policy/*.md → dist/policy.json, dist/rules.json, docs/GUARDS.md, docs/THREATS.md
// --check: 산출물이 원본 Markdown과 다르면 실패(CI용)
import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { matchRules } from '../js/src/waf.mjs';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const MODES = ['enforce', 'monitor', 'off'];
const RUNTIME = ['G01', 'G02', 'G03', 'G04', 'G05', 'G13']; // mode 전환을 지원하는 가드
const SEVERITIES = ['high', 'medium', 'low'];

// 가드별 필수 키와 타입. 여기에 없는 키는 오타로 보고 거부한다.
const SCHEMA = {
  G01: { headers: 'object' },
  G02: { default: 'object', rules: 'array', account: 'object' },
  G03: { methods: 'array', contentTypes: 'array', maxUrlLength: 'int', maxBodyBytes: 'int', maxMultipartBytes: 'int', maxDepth: 'int', maxFields: 'int', bannedKeys: 'array' },
  G04: { safeMethods: 'array', header: 'string', field: 'string', ttlSec: 'int' },
  G05: { threshold: 'int', exemptFields: 'array', headers: 'array', rules: 'array' },
  G06: { urlSchemes: 'array' },
  G07: { scalarOnly: 'boolean' },
  G08: { maxBytes: 'int', types: 'object' },
  G09: { maxLength: 'int' },
  G10: { schemes: 'array', ports: 'array', timeoutMs: 'int', maxResponseBytes: 'int', blockedCidrs: 'array' },
  G11: { minLength: 'int', maxLength: 'int', scrypt: 'object', cookieName: 'string', idleSec: 'int', absoluteSec: 'int' },
  G12: { redactKeys: 'array', maxValueLength: 'int' },
  G13: { windowSec: 'int', quarantineScore: 'int', scores: 'object', traps: 'array', tools: 'array' },
};
const typeOf = (v) => (Array.isArray(v) ? 'array' : Number.isInteger(v) && v > 0 ? 'int' : typeof v);

export function parsePolicy(file, text) {
  const fail = (m) => { throw new Error(`${file}: ${m}`); };
  const fm = /^---\n([\s\S]*?)\n---\n/.exec(text) ?? fail('front matter가 없습니다');
  const meta = Object.fromEntries(fm[1].split('\n').map((l) => {
    const i = l.indexOf(':');
    if (i < 1) fail(`front matter 형식 오류: ${l}`);
    return [l.slice(0, i).trim(), l.slice(i + 1).trim()];
  }));
  for (const k of ['id', 'title', 'kind']) if (!meta[k]) fail(`front matter에 ${k}가 필요합니다`);
  const fence = { guard: 'guard', static: 'rules', threat: 'threats' }[meta.kind] ?? fail(`알 수 없는 kind: ${meta.kind}`);
  const blocks = [...text.matchAll(/^```json (\w+)\n([\s\S]*?)^```$/gm)].filter((m) => m[1] === fence);
  if (blocks.length !== 1) fail(`\`\`\`json ${fence} 블록이 정확히 1개여야 합니다 (현재 ${blocks.length}개)`);
  let data;
  try { data = JSON.parse(blocks[0][2]); } catch (e) { fail(`JSON 오류: ${e.message}`); }

  if (meta.kind === 'guard') {
    const schema = SCHEMA[meta.id] ?? fail(`알 수 없는 가드 ID: ${meta.id}`);
    if (!MODES.includes(meta.mode)) fail(`mode는 ${MODES.join('|')} 중 하나여야 합니다`);
    if (!RUNTIME.includes(meta.id) && meta.mode !== 'enforce') fail('이 가드는 enforce만 지원합니다');
    for (const k of Object.keys(data)) if (!schema[k]) fail(`알 수 없는 키: ${k}`);
    for (const [k, t] of Object.entries(schema)) if (typeOf(data[k]) !== t) fail(`${k}의 타입은 ${t}여야 합니다`);
  }
  const rules = meta.kind === 'static' ? data : meta.id === 'G05' ? data.rules : [];
  for (const r of rules) {
    if (!r.id || !r.pattern || !r.bad?.length || !r.good?.length) fail(`규칙 ${r.id}: id/pattern/bad/good이 필요합니다`);
    if (r.pattern.includes('~')) fail(`규칙 ${r.id}: '~'는 PHP 구분자라 쓸 수 없습니다`);
    const hit = meta.id === 'G05'
      ? (s) => matchRules([r], s).length > 0
      : ((re) => (s) => re.test(s))(new RegExp(r.pattern, 'iu'));
    for (const s of r.bad) if (!hit(s)) fail(`규칙 ${r.id}: bad 예시를 탐지하지 못함: ${s}`);
    for (const s of r.good) if (hit(s)) fail(`규칙 ${r.id}: good 예시를 오탐: ${s}`);
    if (meta.kind === 'static' && (!SEVERITIES.includes(r.severity) || !r.message || !r.fix)) fail(`규칙 ${r.id}: severity/message/fix 확인`);
    if (meta.id === 'G05' && typeOf(r.score) !== 'int') fail(`규칙 ${r.id}: score는 양의 정수여야 합니다`);
  }
  return { meta, data };
}

export function build(root = ROOT) {
  const guards = {}, stat = [], threats = [], rows = [], seen = new Set();
  const hash = createHash('sha256');
  for (const f of readdirSync(`${root}policy`).filter((x) => x.endsWith('.md')).sort()) {
    const text = readFileSync(`${root}policy/${f}`, 'utf8').replaceAll('\r\n', '\n');
    const { meta, data } = parsePolicy(f, text);
    if (seen.has(meta.id)) throw new Error(`${f}: 중복 ID ${meta.id}`);
    seen.add(meta.id);
    hash.update(f + '\0' + text + '\0');
    if (meta.kind === 'guard') {
      guards[meta.id] = { title: meta.title, mode: meta.mode, config: data };
      rows.push(`| ${meta.id} | [${meta.title}](../policy/${f}) | \`${meta.mode}\` | ${meta.owasp ?? ''} |`);
    } else if (meta.kind === 'threat') threats.push(...data);
    else {
      const ext = meta.ext.split(',').map((s) => s.trim());
      for (const { bad, good, ...r } of data) stat.push({ ...r, ext });
    }
  }
  const missing = Object.keys(SCHEMA).filter((k) => !guards[k]);
  if (missing.length) throw new Error(`누락된 가드 정책: ${missing.join(', ')}`);
  // 위협마다 실재하는 가드가 연결돼 있고, 쓰이지 않는 정적 규칙이 없는지 확인한다
  const ruleIds = new Set(stat.map((r) => r.id));
  for (const t of threats) {
    if (!t.id || !t.name || !t.signal || !t.residual || !t.guards?.length || !Array.isArray(t.rules)) throw new Error(`위협 ${t.id}: 필수 항목 누락`);
    const bad = [...t.guards.filter((g) => !guards[g]), ...t.rules.filter((r) => !ruleIds.has(r))];
    if (bad.length) throw new Error(`위협 ${t.id}: 존재하지 않는 참조 ${bad.join(', ')}`);
    new RegExp(t.detect, 'iu');
  }
  const sourceHash = hash.digest('hex');
  const md = [
    '<!-- 자동 생성 파일: policy/*.md를 고친 뒤 `npm run build`를 실행하세요. -->', '# 가드 목록', '',
    '| ID | 가드 | 모드 | OWASP Top 10:2025 |', '|---|---|---|---|', ...rows, '',
    '## 정적 분석 규칙', '', '| ID | 심각도 | 내용 | 조치 |', '|---|---|---|---|',
    ...stat.map((r) => `| \`${r.id}\` | ${r.severity} | ${r.message} | ${r.fix} |`), ''].join('\n');
  return {
    'dist/policy.json': JSON.stringify({ sourceHash, guards }, null, 2) + '\n',
    'dist/rules.json': JSON.stringify({ sourceHash, rules: stat, threats }, null, 2) + '\n',
    'docs/GUARDS.md': md,
    'docs/THREATS.md': ['<!-- 자동 생성 파일: policy/T01-threats.md를 고친 뒤 `npm run build`를 실행하세요. -->', '# 위협 → 무력화 매트릭스', '',
      '| 공격 기법 | 식별 신호 | 무력화 가드 | 코드 검사 규칙 | 남는 위험 |', '|---|---|---|---|---|',
      ...threats.map((t) => `| ${t.name} | ${t.signal} | ${t.guards.join(', ')} | ${t.rules.map((r) => `\`${r}\``).join(', ') || '—'} | ${t.residual} |`), ''].join('\n'),
  };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const out = build();
    const stale = Object.entries(out).filter(([f, c]) => !existsSync(ROOT + f) || readFileSync(ROOT + f, 'utf8') !== c).map(([f]) => f);
    if (process.argv.includes('--check')) {
      if (stale.length) throw new Error(`정책과 산출물이 다릅니다: ${stale.join(', ')} — npm run build 후 커밋하세요`);
      console.log('정책 산출물이 최신입니다.');
    } else {
      for (const f of stale) writeFileSync(ROOT + f, out[f]);
      console.log(stale.length ? `갱신: ${stale.join(', ')}` : '변경 없음');
    }
  } catch (e) { console.error(`[build] ${e.message}`); process.exit(1); }
}
