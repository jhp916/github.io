---
id: G06
title: 출력 인코딩
kind: guard
mode: enforce
owasp: A05
---
XSS의 **주 방어선**. 저장할 때가 아니라 출력할 때, 출력 위치에 맞게 인코딩한다.

| 위치 | JS | PHP |
|---|---|---|
| HTML 본문·따옴표로 감싼 속성 | ``html`<p>${v}</p>` `` / `escapeHtml(v)` | `Out::html($v)` |
| `<script>` 안의 데이터 | `jsonForScript(v)` | `Out::json($v)` |
| `href`/`src` | `safeUrl(v)` 후 HTML 인코딩 | `Out::url($v)` (HTML 인코딩 포함) |

```json guard
{ "urlSchemes": ["http", "https", "mailto"] }
```
