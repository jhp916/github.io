#!/usr/bin/env node
// 사용법: scan.mjs <경로> [--out 디렉터리] [--fail-on high|medium|low|never]
// 예외: 같은 줄 또는 바로 윗줄에  webguard-ignore <규칙ID> -- <사유>
import { readFileSync, writeFileSync, readdirSync, mkdirSync, statSync } from 'node:fs';
import { join, relative, extname, basename, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const SKIP = new Set(['.git', 'node_modules', 'vendor', 'reports', 'dist']);
const MAX_FILE = 2 * 1024 * 1024;
const RANK = { high: 3, medium: 2, low: 1, never: 9 };
const { rules: RULES, threats: THREATS } = JSON.parse(readFileSync(new URL('../dist/rules.json', import.meta.url), 'utf8'));
const surface = THREATS.map((t) => ({ ...t, re: t.detect ? new RegExp(t.detect, 'iu') : null }));
const STACK = { js: 'JavaScript', mjs: 'JavaScript', cjs: 'JavaScript', jsx: 'JavaScript', ts: 'TypeScript', tsx: 'TypeScript', php: 'PHP', phtml: 'PHP', inc: 'PHP', html: 'HTML', htm: 'HTML', c: 'C/C++', h: 'C/C++', cc: 'C/C++', cpp: 'C/C++', cxx: 'C/C++', hpp: 'C/C++', java: 'Java', jsp: 'Java', kt: 'Kotlin', py: 'Python', cs: 'C#', cshtml: 'C#', go: 'Go', rb: 'Ruby', erb: 'Ruby' };
const compiled = RULES.map((r) => ({ ...r, re: new RegExp(r.pattern, 'iu') }));

function* walk(p) {
  if (statSync(p).isFile()) { yield p; return; }
  for (const e of readdirSync(p, { withFileTypes: true })) {
    if (SKIP.has(e.name)) continue;
    // 정책·테스트는 공격 예시를 담고 있어 제외한다
    if (e.isDirectory() && basename(p) === 'webguard' && ['policy', 'tests'].includes(e.name)) continue;
    if (e.isDirectory()) yield* walk(join(p, e.name));
    else if (e.isFile()) yield join(p, e.name);
  }
}

export function scanText(text, ext) {
  const rules = compiled.filter((r) => r.ext.includes(ext));
  const lines = text.split(/\r?\n/), findings = [], ignored = [];
  lines.forEach((line, i) => {
    if (/^\s*(?:\/\/|\*|#(?!!|define))/.test(line)) return;
    for (const r of rules) {
      if (!r.re.test(line)) continue;
      const sup = [line, lines[i - 1] ?? ''].map((l) => /webguard-ignore\s+([\w-]+)\s+--\s+(\S.*)/.exec(l)).find((m) => m?.[1] === r.id);
      (sup ? ignored : findings).push({ rule: r.id, severity: r.severity, line: i + 1, message: r.message, fix: r.fix, reason: sup?.[2] });
    }
  });
  return { findings, ignored };
}

export function scan(target) {
  const root = resolve(target), findings = [], ignored = [], skipped = [], stack = {}, exposed = {};
  let files = 0;
  const base = statSync(root).isFile() ? join(root, '..') : root;
  for (const f of walk(root)) {
    const ext = basename(f).startsWith('.env') ? 'env' : extname(f).slice(1).toLowerCase();
    if (!compiled.some((r) => r.ext.includes(ext))) continue;
    const file = relative(base, f).replaceAll('\\', '/');
    if (statSync(f).size > MAX_FILE) { skipped.push(file); continue; }
    files++;
    const text = readFileSync(f, 'utf8'), r = scanText(text, ext);
    if (STACK[ext]) {
      stack[STACK[ext]] = (stack[STACK[ext]] ?? 0) + 1;
      // 공격 표면: 이 기법의 표적이 되는 기능이 코드에 있는가
      for (const t of surface) if (t.re?.test(text)) (exposed[t.id] ??= []).push(file);
    }
    findings.push(...r.findings.map((x) => ({ file, ...x })));
    ignored.push(...r.ignored.map((x) => ({ file, ...x })));
  }
  findings.sort((a, b) => RANK[b.severity] - RANK[a.severity] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  const threats = surface.map((t) => ({ id: t.id, name: t.name, guards: t.guards, residual: t.residual, always: !t.re, files: exposed[t.id] ?? [],
    findings: findings.filter((f) => t.rules.includes(f.rule)).length }));
  return { files, findings, ignored, skipped, stack, threats };
}

const cell = (s) => String(s).replaceAll('|', '\\|').replaceAll('`', "'").replace(/[\r\n]/g, ' ');
export function toMarkdown({ files, findings, ignored, skipped, stack, threats }, failed) {
  const n = (s) => findings.filter((f) => f.severity === s).length;
  const out = ['# WebGuard 정적 분석 보고서', '', `- 결과: **${failed ? '실패' : '통과'}**`, `- 검사 파일: ${files}개`,
    `- 발견: high ${n('high')} · medium ${n('medium')} · low ${n('low')}`, `- 예외 처리: ${ignored.length}건`, ''];
  out.push('## 1. 기술 스택', '', Object.entries(stack).map(([k, v]) => `${k} ${v}개`).join(' · ') || '해당 파일 없음', '',
    '## 2. 공격 표면과 무력화 가드', '', '| 공격 기법 | 표적 기능 | 코드 발견 | 적용할 가드 | 남는 위험 |', '|---|---|---|---|---|',
    ...threats.filter((t) => t.always || t.files.length || t.findings).map((t) => `| ${t.name} | ${t.always ? '모든 서비스' : t.files.slice(0, 3).map((f) => `\`${cell(f)}\``).join(', ') + (t.files.length > 3 ? ` 외 ${t.files.length - 3}개` : '')} | ${t.findings}건 | ${t.guards.join(', ')} | ${t.residual} |`), '',
    `표적 기능이 보이지 않은 기법: ${threats.filter((t) => !t.always && !t.files.length && !t.findings).map((t) => t.name).join(', ') || '없음'}`, '',
    '## 3. 코드 발견 사항', '');
  if (!findings.length) out.push('없음', '');
  if (findings.length) out.push('| 심각도 | 위치 | 규칙 | 내용 | 조치 |', '|---|---|---|---|---|',
    ...findings.map((f) => `| ${f.severity} | \`${cell(f.file)}:${f.line}\` | \`${f.rule}\` | ${cell(f.message)} | ${cell(f.fix)} |`), '');
  if (ignored.length) out.push('## 예외 처리', '', ...ignored.map((f) => `- \`${cell(f.file)}:${f.line}\` \`${f.rule}\` — ${cell(f.reason)}`), '');
  if (skipped.length) out.push('## 검사하지 못한 파일(크기 초과)', '', ...skipped.map((f) => `- \`${cell(f)}\``), '');
  return out.join('\n');
}
export function toSarif({ findings }) {
  return { version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json', runs: [{
    tool: { driver: { name: 'WebGuard', rules: RULES.map((r) => ({ id: r.id, shortDescription: { text: r.message }, help: { text: r.fix } })) } },
    results: findings.map((f) => ({ ruleId: f.rule, level: { high: 'error', medium: 'warning', low: 'note' }[f.severity], message: { text: f.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(f.file) }, region: { startLine: f.line } } }] })) }] };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const a = process.argv.slice(2);
  const opt = (k, d) => { const i = a.indexOf(k); return i < 0 ? d : a.splice(i, 2)[1]; };
  const outDir = opt('--out', 'reports'), failOn = opt('--fail-on', 'high');
  if (!RANK[failOn]) { console.error(`--fail-on 값 오류: ${failOn}`); process.exit(2); }
  const r = scan(a[0] ?? '.');
  const failed = r.findings.some((f) => RANK[f.severity] >= RANK[failOn]);
  mkdirSync(outDir, { recursive: true });
  const md = toMarkdown(r, failed);
  writeFileSync(join(outDir, 'report.md'), md);
  writeFileSync(join(outDir, 'report.sarif'), JSON.stringify(toSarif(r), null, 2));
  console.log(md);
  process.exit(failed ? 1 : 0);
}
