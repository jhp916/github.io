---
id: S09
title: 정적 분석 규칙 — Ruby
kind: static
ext: rb, erb
---

```json rules
[
  {"id": "rb-sql-interp", "severity": "high", "pattern": "\\.(?:where|find_by_sql|execute|order|delete_all)\\s*\\(?\\s*\"[^\"]*#\\{", "message": "SQL에 값을 이어 붙입니다.", "fix": "where(\"id = ?\", id)를 사용하세요.", "bad": ["User.where(\"id = #{id}\")"], "good": ["User.where(\"id = ?\", id)"]},
  {"id": "rb-command", "severity": "high", "pattern": "(?<![\\w.])(?:system|exec|spawn)\\s*\\(?\\s*\"[^\"]*#\\{", "message": "셸 명령에 변수가 들어갑니다.", "fix": "system(\"cmd\", arg)처럼 인자를 나누세요.", "bad": ["system(\"ls #{d}\")"], "good": ["system(\"ls\", d)"]},
  {"id": "rb-deserialize", "severity": "high", "pattern": "\\bMarshal\\.load\\s*\\(|\\bYAML\\.unsafe_load\\s*\\(", "message": "역직렬화로 코드가 실행될 수 있습니다.", "fix": "JSON.parse 또는 YAML.safe_load를 사용하세요.", "bad": ["Marshal.load(x)"], "good": ["YAML.safe_load(x)"]},
  {"id": "rb-html-safe", "severity": "medium", "pattern": "\\.html_safe\\b|\\braw\\s*\\(", "message": "자동 이스케이프를 끕니다.", "fix": "sanitize 헬퍼를 사용하세요.", "bad": ["x.html_safe"], "good": ["sanitize(x)"]}
]
```
