---
id: S08
title: 정적 분석 규칙 — Go
kind: static
ext: go
---

```json rules
[
  {"id": "go-sql-sprintf", "severity": "high", "pattern": "\\.(?:Query|QueryRow|Exec)(?:Context)?\\s*\\([^;]*(?:fmt\\.Sprintf\\s*\\(|\"[^\"]*\"\\s*\\+)", "message": "SQL에 값을 이어 붙입니다.", "fix": "플레이스홀더와 인자를 사용하세요.", "bad": ["db.Query(fmt.Sprintf(\"SELECT %s\", x))"], "good": ["db.Query(\"SELECT ?\", x)"]},
  {"id": "go-command", "severity": "high", "pattern": "exec\\.Command(?:Context)?\\s*\\([^;]*\"(?:sh|bash|/bin/sh|/bin/bash|cmd)\"\\s*,\\s*\"[-/]c\"", "message": "셸을 거쳐 명령을 실행합니다.", "fix": "exec.Command(name, args...)로 직접 실행하세요.", "bad": ["exec.Command(\"sh\", \"-c\", x)"], "good": ["exec.Command(\"ls\", d)"]},
  {"id": "go-tls-off", "severity": "high", "pattern": "InsecureSkipVerify\\s*:\\s*true", "message": "TLS 인증서 검증을 끕니다.", "fix": "RootCAs에 사설 CA를 추가하세요.", "bad": ["InsecureSkipVerify: true"], "good": ["InsecureSkipVerify: false"]},
  {"id": "go-template-html", "severity": "medium", "pattern": "\\btemplate\\.(?:HTML|JS|URL)\\s*\\(", "message": "자동 이스케이프를 끕니다.", "fix": "html/template에 일반 문자열을 넘기세요.", "bad": ["template.HTML(x)"], "good": ["template.New(\"a\")"]}
]
```
