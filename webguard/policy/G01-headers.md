---
id: G01
title: 보안 응답 헤더 (CSP nonce)
kind: guard
mode: enforce
owasp: A02, A05
---
XSS·클릭재킹·MIME 스니핑의 피해를 브라우저 단에서 제한한다. `{nonce}`는 요청마다 새로 만든 128bit 난수로 치환된다.

- 인라인 스크립트는 `<script nonce="...">`일 때만 실행된다. `onclick="..."` 속성은 차단되므로 `addEventListener`로 옮긴다.
- 모든 하위 도메인이 HTTPS임을 확인한 뒤에만 HSTS에 `includeSubDomains`를 추가한다.

```json guard
{
  "headers": {
    "Content-Security-Policy": "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'self' 'nonce-{nonce}'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin"
  }
}
```
