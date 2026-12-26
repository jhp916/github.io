---
id: S03
title: 정적 분석 규칙 — 비밀값·HTML
kind: static
ext: js, mjs, cjs, ts, jsx, tsx, php, phtml, inc, html, htm, json, yml, yaml, env, ini, properties, xml, c, h, cc, cpp, cxx, hpp, java, jsp, kt, py, cs, cshtml, go, rb, erb
---
비밀값이 발견되면 파일에서 지우는 것으로 끝나지 않는다. Git 이력에 남으므로 **즉시 폐기·재발급**한다.

```json rules
[
  { "id": "secret-private-key", "severity": "high", "pattern": "-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "message": "개인 키가 포함되어 있습니다.", "fix": "키를 폐기하고 시크릿 저장소로 옮기세요.", "bad": ["-----BEGIN PRIVATE KEY-----"], "good": ["-----BEGIN PUBLIC KEY-----"] },
  { "id": "secret-cloud-token", "severity": "high", "pattern": "\\bAKIA[0-9A-Z]{16}\\b|\\bgh[pousr]_[A-Za-z0-9]{36}\\b|\\bAIza[0-9A-Za-z_-]{35}\\b", "message": "클라우드·GitHub 토큰으로 보이는 값입니다.", "fix": "토큰을 폐기하고 환경 변수로 주입하세요.", "bad": ["AKIAABCDEFGHIJKLMNOP"], "good": ["AKIA_EXAMPLE"] },
  { "id": "secret-hardcoded", "severity": "medium", "pattern": "(?:password|passwd|secret|api_?key)['\"]?\\s*(?:=>|=|:)\\s*(['\"])(?!(?:\\$|<|%))[^'\"\\s]{8,}\\1", "message": "비밀값이 하드코딩된 것으로 보입니다.", "fix": "환경 변수나 시크릿 저장소를 사용하세요.", "bad": ["$password = 'hunter2hunter2';"], "good": ["$password = getenv('DB_PASSWORD');"] },
  { "id": "html-insecure-script", "severity": "high", "pattern": "<script[^>]+src=['\"]http://", "message": "평문 HTTP로 스크립트를 불러옵니다.", "fix": "HTTPS를 사용하세요.", "bad": ["<script src=\"http://a.test/x.js\">"], "good": ["<script src=\"/x.js\">"] },
  { "id": "html-missing-sri", "severity": "medium", "pattern": "<script(?![^>]*\\bintegrity=)[^>]+src=['\"](?:https:)?//", "message": "외부 스크립트에 무결성(SRI) 검사가 없습니다.", "fix": "integrity와 crossorigin 속성을 추가하거나 직접 호스팅하세요.", "bad": ["<script src=\"https://cdn.test/x.js\">"], "good": ["<script src=\"https://cdn.test/x.js\" integrity=\"sha384-x\">"] }
]
```
