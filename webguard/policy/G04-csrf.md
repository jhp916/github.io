---
id: G04
title: CSRF 방어
kind: guard
mode: enforce
owasp: A01
---
상태 변경 요청을 두 단계로 검증한다.

1. **출처**: `Origin`이 허용 목록에 있어야 한다. 없으면 `Sec-Fetch-Site`, 둘 다 없는데 쿠키가 있으면 거부한다. 쿠키 없는 서버 간 호출(웹훅 등)은 통과하므로 별도 인증이 필요하다.
2. **토큰**: 세션이 있으면 세션 ID에 묶인 HMAC 토큰을 헤더나 폼 필드로 요구한다. 형식은 JS·PHP가 같아 서로 발급·검증할 수 있다.

```json guard
{
  "safeMethods": ["GET", "HEAD", "OPTIONS"],
  "header": "x-csrf-token",
  "field": "_csrf",
  "ttlSec": 7200
}
```
