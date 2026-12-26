---
id: S07
title: 정적 분석 규칙 — C#
kind: static
ext: cs, cshtml
---

```json rules
[
  {"id": "cs-sql-concat", "severity": "high", "pattern": "(?:new\\s+SqlCommand|\\.(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?)|CommandText\\s*=)\\s*\\(?\\s*(?:\\$@?\"[^\"]*\\{|\"[^\"]*\"\\s*\\+)", "message": "SQL에 값을 이어 붙입니다.", "fix": "SqlParameter 또는 FromSqlInterpolated를 사용하세요.", "bad": ["new SqlCommand(\"SELECT * FROM u WHERE id=\" + id, c)"], "good": ["new SqlCommand(\"SELECT * FROM u WHERE id=@id\", c)"]},
  {"id": "cs-command", "severity": "high", "pattern": "Process\\.Start\\s*\\(\\s*\"(?:cmd|/bin/sh|bash|powershell)[^;]*(?:\\+|\\$\")", "message": "셸 명령에 변수가 들어갑니다.", "fix": "ProcessStartInfo.ArgumentList를 사용하세요.", "bad": ["Process.Start(\"cmd.exe\", \"/c \" + x);"], "good": ["Process.Start(\"notepad.exe\");"]},
  {"id": "cs-deserialize", "severity": "high", "pattern": "\\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter)\\b|TypeNameHandling\\.(?:All|Auto|Objects)", "message": "역직렬화로 코드가 실행될 수 있습니다.", "fix": "System.Text.Json을 사용하세요.", "bad": ["new BinaryFormatter()"], "good": ["JsonSerializer.Deserialize<User>(s)"]},
  {"id": "cs-tls-off", "severity": "high", "pattern": "DangerousAcceptAnyServerCertificateValidator|ServerCertificate(?:Custom)?ValidationCallback\\s*\\+?=\\s*\\([^)]*\\)\\s*=>\\s*true", "message": "TLS 인증서 검증을 끕니다.", "fix": "검증을 켜고 사설 CA를 신뢰 저장소에 등록하세요.", "bad": ["h.ServerCertificateCustomValidationCallback = (a,b,c,d) => true;"], "good": ["h.CheckCertificateRevocationList = true;"]},
  {"id": "cs-html-raw", "severity": "medium", "pattern": "\\bHtml\\.Raw\\s*\\(", "message": "자동 이스케이프를 끕니다.", "fix": "@value로 출력하세요.", "bad": ["@Html.Raw(x)"], "good": ["@Html.Encode(x)"]}
]
```
