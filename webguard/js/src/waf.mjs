const NAMED = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&', colon: ':', lpar: '(', rpar: ')', tab: ' ', newline: ' ' };
const chr = (n) => (n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? String.fromCodePoint(n) : ' ');
const pct = (s) => s.replace(/(?:%[0-9a-f]{2})+/gi, (m) => Buffer.from(m.replaceAll('%', ''), 'hex').toString('utf8'));
const entities = (s) => s
  .replace(/&#x([0-9a-f]{1,6});?/gi, (_, h) => chr(parseInt(h, 16)))
  .replace(/&#(\d{1,7});?/g, (_, d) => chr(Number(d)))
  .replace(/&(lt|gt|quot|apos|amp|colon|lpar|rpar|tab|newline);/gi, (_, n) => NAMED[n.toLowerCase()]);

/** 우회용 인코딩을 벗긴다. php/src/Waf.php와 결과가 같아야 한다(tests/vectors.json). */
export function normalize(s) {
  s = String(s);
  for (let i = 0; i < 3; i++) { const n = entities(pct(s)); if (n === s) break; s = n; }
  return s.replace(/\0/g, '').replace(/\/\*!\d*/g, ' ').replace(/\/\*[\s\S]*?\*\//g, ' ').replaceAll('*/', ' ')
    .toLowerCase().replace(/[\s\u00a0]+/gu, ' ');
}

const WIN = 8192, OVERLAP = 512, cache = new Map();
const re = (p) => cache.get(p) ?? (cache.set(p, new RegExp(p, 'iu')), cache.get(p));

/** 긴 입력은 겹치는 창으로 나눠 검사해 정규식 비용을 제한한다. */
export function matchRules(rules, raw) {
  const s = normalize(raw), hits = new Map();
  for (let i = 0; i === 0 || i < s.length; i += WIN - OVERLAP) {
    const w = s.slice(i, i + WIN);
    for (const r of rules) if (!hits.has(r.id) && re(r.pattern).test(w)) hits.set(r.id, r);
  }
  return [...hits.values()];
}

/** @param {[string,string][]} fields */
export function inspect(cfg, fields) {
  const exempt = new Set(cfg.exemptFields), found = new Map();
  let field = null;
  for (const [name, value] of fields) {
    if (exempt.has(String(name).split('.').pop().toLowerCase())) continue;
    for (const r of matchRules(cfg.rules, value)) { if (!found.has(r.id)) found.set(r.id, r.score); field ??= name; }
  }
  const score = [...found.values()].reduce((a, b) => a + b, 0);
  return { score, hit: score >= cfg.threshold, rules: [...found.keys()], field };
}
