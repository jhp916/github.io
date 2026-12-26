---
id: S06
title: 정적 분석 규칙 — Python
kind: static
ext: py
---

```json rules
[
  {"id": "py-eval", "severity": "high", "pattern": "(?<![\\w.])(?:eval|exec)\\s*\\(", "message": "문자열을 코드로 실행합니다.", "fix": "ast.literal_eval 또는 명시적 분기로 바꾸세요.", "bad": ["eval(x)"], "good": ["ast.literal_eval(x)"]},
  {"id": "py-command", "severity": "high", "pattern": "\\bos\\.(?:system|popen)\\s*\\(|shell\\s*=\\s*True", "message": "셸을 거쳐 명령을 실행합니다.", "fix": "subprocess.run([cmd, arg])을 사용하세요.", "bad": ["os.system(c)", "subprocess.run(c, shell=True)"], "good": ["subprocess.run([\"ls\", d])"]},
  {"id": "py-sql-format", "severity": "high", "pattern": "\\.execute(?:many)?\\s*\\(\\s*(?:f[\"']|([\"']).*\\1\\s*(?:%|\\+|\\.format))", "message": "SQL에 값을 이어 붙입니다.", "fix": "execute(sql, params)로 바인딩하세요.", "bad": ["cur.execute(f\"SELECT {x}\")", "cur.execute(\"SELECT %s\" % x)"], "good": ["cur.execute(\"SELECT %s\", (x,))"]},
  {"id": "py-deserialize", "severity": "high", "pattern": "\\b(?:c?pickle|marshal|dill)\\.loads?\\s*\\(|\\byaml\\.load\\s*\\((?![^)]*SafeLoader)", "message": "역직렬화로 코드가 실행될 수 있습니다.", "fix": "json 또는 yaml.safe_load를 사용하세요.", "bad": ["pickle.loads(b)", "yaml.load(f)"], "good": ["yaml.safe_load(f)"]},
  {"id": "py-tls-off", "severity": "high", "pattern": "verify\\s*=\\s*False", "message": "TLS 인증서 검증을 끕니다.", "fix": "사설 CA는 verify=\"ca.pem\"으로 지정하세요.", "bad": ["requests.get(u, verify=False)"], "good": ["requests.get(u, verify=True)"]},
  {"id": "py-mark-safe", "severity": "medium", "pattern": "\\bmark_safe\\s*\\(|\\bMarkup\\s*\\(", "message": "자동 이스케이프를 끕니다.", "fix": "format_html을 사용하세요.", "bad": ["mark_safe(x)"], "good": ["format_html(\"{}\", x)"]}
]
```
