const scalar = (v) => {
  if (v === null || ['string', 'boolean', 'bigint'].includes(typeof v) || (typeof v === 'number' && Number.isFinite(v)) || v instanceof Date || Buffer.isBuffer(v)) return v;
  throw new TypeError('SQL 값은 스칼라여야 합니다');
};
class Ident { constructor(name) { this.name = name; } }
/** 테이블·컬럼 이름은 개발자가 준 허용 목록에서만 고른다. */
export function ident(name, allowed) {
  if (typeof name !== 'string' || !allowed.includes(name) || !/^[A-Za-z_]\w{0,62}$/.test(name)) throw new Error('허용되지 않은 식별자');
  return new Ident(name);
}
/** sql`SELECT * FROM u WHERE id = ${id}` → {text: '... $1', sql: '... ?', values} (pg / mysql2 execute) */
export function sql(parts, ...vals) {
  let text = parts[0], q = parts[0];
  const values = [];
  vals.forEach((v, i) => {
    if (v instanceof Ident) { text += v.name; q += v.name; } else { values.push(scalar(v)); text += `$${values.length}`; q += '?'; }
    text += parts[i + 1]; q += parts[i + 1];
  });
  return { text, sql: q, values };
}
