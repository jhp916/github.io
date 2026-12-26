---
id: S01
title: 정적 분석 규칙 — JavaScript
kind: static
ext: js, mjs, cjs, ts, jsx, tsx, html, htm
---
한 줄 단위 정규식 검사다. 데이터 흐름은 추적하지 않으므로 CodeQL·Semgrep을 대체하지 않는다.

```json rules
[
  { "id": "js-eval", "severity": "high", "pattern": "(?<![\\w.$])eval\\s*\\(|\\bnew\\s+Function\\s*\\(", "message": "문자열을 코드로 실행합니다.", "fix": "JSON.parse 또는 명시적 분기로 바꾸세요.", "bad": ["eval(x)", "new Function(a)"], "good": ["medieval(x)", "model.eval()"] },
  { "id": "js-inner-html", "severity": "medium", "pattern": "\\.(?:innerHTML|outerHTML)\\s*\\+?=(?!=)(?!\\s*(['\"])(?:(?!\\1).)*\\1\\s*(?:;|$))", "message": "동적 HTML 대입은 DOM XSS로 이어질 수 있습니다.", "fix": "textContent를 쓰거나 값을 escapeHtml로 인코딩하세요.", "bad": ["el.innerHTML = name", "el.innerHTML += '<b>' + x + '</b>';"], "good": ["el.innerHTML = '';", "if (el.innerHTML === x)"] },
  { "id": "js-document-write", "severity": "medium", "pattern": "\\bdocument\\.write(?:ln)?\\s*\\(", "message": "document.write는 XSS 위험이 있습니다.", "fix": "DOM API를 사용하세요.", "bad": ["document.write(x)"], "good": ["file.write(x)"] },
  { "id": "js-command", "severity": "high", "pattern": "(?:child_process\\.|(?<![\\w.]))exec(?:Sync)?\\s*\\(\\s*(?:\\x60[^\\x60]*\\$\\{|(['\"])[^'\"]*\\1\\s*\\+)", "message": "셸 명령에 값을 이어 붙입니다.", "fix": "execFile(cmd, [args])을 사용하세요.", "bad": ["exec('ls ' + dir)", "execSync(`ls ${d}`)"], "good": ["execFile('ls', [dir])", "re.exec('a' + b)"] },
  { "id": "js-sql-concat", "severity": "high", "pattern": "\\.(?:query|execute|raw)\\s*\\(\\s*(?:\\x60[^\\x60]*\\$\\{|\"[^\"]*\"\\s*\\+|'[^']*'\\s*\\+)", "message": "SQL에 값을 이어 붙입니다.", "fix": "파라미터 바인딩(sql 태그)을 사용하세요.", "bad": ["db.query(`SELECT * FROM u WHERE id=${id}`)", "db.query(\"SELECT '\" + x)"], "good": ["db.query('SELECT * FROM u WHERE id=?', [id])", "db.query(sql`SELECT ${id}`)"] },
  { "id": "js-tls-off", "severity": "high", "pattern": "rejectUnauthorized\\s*:\\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "message": "TLS 인증서 검증을 끕니다.", "fix": "사설 CA는 ca 옵션으로 추가하세요.", "bad": ["{ rejectUnauthorized: false }"], "good": ["{ rejectUnauthorized: true }"] },
  { "id": "js-weak-random", "severity": "medium", "pattern": "(?:token|secret|session|nonce|otp|password)\\w*\\s*[:=][^;]*Math\\.random\\s*\\(", "message": "예측 가능한 난수로 비밀값을 만듭니다.", "fix": "crypto.randomBytes 또는 crypto.getRandomValues를 사용하세요.", "bad": ["const token = Math.random()"], "good": ["const x = Math.random()"] },
  { "id": "js-postmessage", "severity": "medium", "pattern": "\\.postMessage\\s*\\([^;]*,\\s*['\"]\\*['\"]", "message": "모든 출처로 메시지를 보냅니다.", "fix": "대상 origin을 지정하세요.", "bad": ["w.postMessage(d, '*')"], "good": ["w.postMessage(d, 'https://a.test')"] }
]
```
