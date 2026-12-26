---
id: G02
title: 요청 속도 제한
kind: guard
mode: enforce
owasp: A07, A06
---
무차별 대입·크리덴셜 스터핑·자동 스캔을 늦춘다. 슬라이딩 윈도 카운터를 IP(IPv6는 /64) 단위로 적용한다.

- `rules`는 위에서부터 첫 번째로 일치하는 경로 접두사를 쓴다.
- `account`는 IP를 바꿔 가며 한 계정을 노리는 공격용이다. 로그인 처리 코드에서 `limitAccount()`를 호출해야 적용된다.
- 저장소 장애 시 요청을 거부한다(fail-closed, 503).
- 대역폭을 채우는 DDoS는 막지 못한다. CDN/L7 방어 계층이 맡는다.

```json guard
{
  "default": { "limit": 300, "windowSec": 60 },
  "rules": [
    { "name": "auth", "prefixes": ["/login", "/login.php", "/api/login", "/signup", "/password-reset"], "limit": 10, "windowSec": 60 }
  ],
  "account": { "limit": 10, "windowSec": 900 }
}
```
