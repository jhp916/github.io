---
id: G09
title: 파일 경로 격리
kind: guard
mode: enforce
owasp: A01
---
사용자 입력이 섞인 경로를 기준 디렉터리 안으로 제한한다. `..`·절대 경로·역슬래시·제어 문자를 거부하고, 심볼릭 링크를 해석한 실제 경로도 확인한다.

```json guard
{ "maxLength": 1024 }
```
