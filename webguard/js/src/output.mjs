const MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const escapeHtml = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => MAP[c]);

class SafeHtml { constructor(s) { this.s = s; } toString() { return this.s; } }
const render = (v) => (v instanceof SafeHtml ? v.s : Array.isArray(v) ? v.map(render).join('') : escapeHtml(v));
/** 자동 이스케이프 템플릿. 속성값은 반드시 따옴표로 감싼다. */
export const html = (s, ...v) => new SafeHtml(s.reduce((a, x, i) => a + render(v[i - 1]) + x));

/** <script nonce> 안에 데이터를 넣을 때 쓴다. */
export const jsonForScript = (v) => new SafeHtml(JSON.stringify(v ?? null).replace(/[<>&\u2028\u2029]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')));

/** 허용 스킴의 절대 URL 또는 같은 사이트 경로만 통과시킨다. 아니면 '#'. */
export function safeUrl(v, schemes = ['http', 'https', 'mailto']) {
  const s = String(v ?? '').trim();
  if (/[\x00-\x20\x7f\\]/.test(s)) return '#';
  if (/^\/(?!\/)|^[?#]/.test(s)) return s;
  const m = /^([a-z][a-z0-9+.-]*):/i.exec(s);
  return m && schemes.includes(m[1].toLowerCase()) ? s : '#';
}

/** CSV 셀 하나. 스프레드시트가 수식으로 실행하지 않게 문자열로 만든다(숫자는 그대로). */
export function csvCell(v) {
  let s = String(v ?? '');
  if (/^[\s]*[=+\-@]|^[\t\r\n]/.test(s) && !/^-?\d+(?:\.\d+)?$/.test(s)) s = `'${s}`;
  return `"${s.replaceAll('"', '""')}"`;
}
