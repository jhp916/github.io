---
id: G07
title: SQL 바인딩
kind: guard
mode: enforce
owasp: A05
---
SQL 인젝션의 **주 방어선**. 값은 항상 바인딩하고, 바인딩할 수 없는 식별자(정렬 컬럼 등)는 호출부가 준 허용 목록에서만 고른다. 스칼라가 아닌 값은 거부한다.

DB 계정은 앱에 필요한 DML 권한만 갖게 하고 DDL 권한은 마이그레이션 계정으로 분리한다.

```json guard
{ "scalarOnly": true }
```
