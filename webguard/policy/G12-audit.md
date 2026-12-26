---
id: G12
title: 감사 로그
kind: guard
mode: enforce
owasp: A09
---
차단·탐지 이벤트를 HMAC 체인으로 연결된 JSON Lines로 남긴다. 중간 줄의 수정·삭제를 탐지한다(마지막 줄들이 통째로 잘린 것은 탐지하지 못하므로 외부 저장소로 실시간 전송한다). 입력값 자체는 기록하지 않는다.

IP는 개인정보에 해당할 수 있으므로 보존 기간과 접근 권한을 정한다.

```json guard
{ "redactKeys": ["password", "passwd", "token", "secret", "authorization", "cookie", "csrf"], "maxValueLength": 512 }
```
