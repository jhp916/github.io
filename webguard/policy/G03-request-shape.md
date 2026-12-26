---
id: G03
title: 요청 형태 검증
kind: guard
mode: enforce
owasp: A05, A10
---
애플리케이션 코드에 닿기 전에 비정상 요청을 버린다. Host 위조, 경로 탈출, 프로토타입 오염, NoSQL 연산자 주입, 과대·과심도 본문이 대상이다.

- `bannedKeys`는 쿼리·본문의 **키**에만 적용되며 값에는 적용되지 않는다.
- 허용 Host는 설정 `origins`에서 유도한다.

```json guard
{
  "methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  "contentTypes": ["application/json", "application/x-www-form-urlencoded", "multipart/form-data"],
  "maxUrlLength": 4096,
  "maxBodyBytes": 1048576,
  "maxMultipartBytes": 10485760,
  "maxDepth": 12,
  "maxFields": 1000,
  "bannedKeys": ["__proto__", "constructor", "prototype", "$ne", "$eq", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$or", "$and", "$not", "$nor", "$regex", "$where", "$expr", "$function"]
}
```
