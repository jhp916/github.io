---
id: G11
title: 비밀번호·세션
kind: guard
mode: enforce
owasp: A07, A04
---
비밀번호는 느린 해시로만 저장한다(JS: scrypt, PHP: Argon2id, 미지원 시 bcrypt). 세션 쿠키는 `__Host-` 접두사·`Secure`·`HttpOnly`·`SameSite=Lax`이며 로그인 시 ID를 재발급한다.

PHP는 bcrypt의 72바이트 절단을 피하려고 SHA-384로 사전 해시하므로, 기존 `password_hash()` 값과는 호환되지 않는다. 기존 회원은 로그인 때 재해시해 이관한다. MFA와 권한 검사(이 사용자가 이 레코드를 볼 수 있는가)는 앱이 구현한다.

```json guard
{
  "minLength": 12,
  "maxLength": 128,
  "scrypt": { "ln": 17, "r": 8, "p": 1 },
  "cookieName": "__Host-sid",
  "idleSec": 1800,
  "absoluteSec": 43200
}
```
