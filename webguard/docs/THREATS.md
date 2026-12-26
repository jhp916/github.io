<!-- 자동 생성 파일: policy/T01-threats.md를 고친 뒤 `npm run build`를 실행하세요. -->
# 위협 → 무력화 매트릭스

| 공격 기법 | 식별 신호 | 무력화 가드 | 코드 검사 규칙 | 남는 위험 |
|---|---|---|---|---|
| SQL 인젝션 | 따옴표·UNION·지연 함수가 담긴 입력 | G07, G05 | `js-sql-concat`, `php-sql-concat`, `java-sql-concat`, `py-sql-format`, `cs-sql-concat`, `go-sql-sprintf`, `rb-sql-interp` | 문자열로 조립하는 기존 쿼리는 직접 바인딩으로 바꿔야 한다 |
| XSS | 태그·이벤트 핸들러가 담긴 입력, CSP 위반 | G06, G01, G05 | `js-inner-html`, `js-document-write`, `php-xss`, `py-mark-safe`, `cs-html-raw`, `rb-html-safe`, `go-template-html` | DOM에서만 일어나는 XSS는 서버 가드가 볼 수 없다 |
| CSRF | Origin 불일치, 토큰 누락 | G04, G11 | — | GET으로 상태를 바꾸는 API는 보호되지 않는다 |
| 무차별 대입·크리덴셜 스터핑 | 로그인 경로의 요청 급증, 한 계정에 대한 반복 실패 | G02, G11, G13 | `php-weak-hash`, `js-weak-random`, `java-weak-random` | 이미 유출된 비밀번호로 한 번에 성공하는 경우는 MFA가 필요하다 |
| 웹셸·악성 파일 업로드 | 확장자와 매직 바이트 불일치 | G08, G09 | — | 폴리글랏·악성 문서는 재인코딩과 백신 검사가 필요하다 |
| 경로 탈출·파일 포함 | ../ 반복, php:// 래퍼 | G09, G03, G05 | `php-include` | safeJoin을 거치지 않는 파일 접근은 보호되지 않는다 |
| SSRF·클라우드 메타데이터 탈취 | 내부 IP로 해석되는 URL | G10 | `js-tls-off`, `php-tls-off`, `py-tls-off`, `go-tls-off`, `cs-tls-off` | safeFetch를 거치지 않는 호출은 네트워크 이그레스 정책으로 막는다 |
| 명령·코드 실행 | 셸 메타 문자, 직렬화 객체 | G05, G03 | `js-eval`, `js-command`, `php-eval`, `php-command`, `php-unserialize`, `c-command`, `java-command`, `py-eval`, `py-command`, `cs-command`, `go-command`, `rb-command` | 가드는 탐지만 한다. 근본 해결은 해당 함수 제거다 |
| 안전하지 않은 역직렬화·XXE | 직렬화 객체·외부 엔티티가 담긴 본문 | G03, G05 | `java-deserialize`, `java-xxe`, `py-deserialize`, `cs-deserialize`, `rb-deserialize` | G03은 허용하지 않은 본문 형식(XML 등)만 막는다. 근본 해결은 안전한 파서로 교체하는 것이다 |
| 메모리 오염(버퍼 오버플로·포맷 스트링) | 비정상적으로 긴 입력, %n·%x가 담긴 입력 | G03 | `c-gets`, `c-unbounded-copy`, `c-scanf`, `c-format-string` | G03은 입력 크기만 줄인다. 컴파일러 보호 옵션, ASan·퍼징, 경계 검사가 필요하다 |
| 프로토타입 오염·NoSQL 연산자 주입 | __proto__·$ne 같은 키 | G03 | — | 의존성의 취약점은 업데이트로 해결한다 |
| 자동 정찰·취약점 스캔 에이전트 | 함정 경로 접근, 도구 UA, 비정상 요청 누적 | G13, G02, G12 | — | IP를 계속 바꾸는 분산 에이전트는 CDN의 봇 관리가 필요하다 |
| 비밀값·오류 정보 유출 | 코드에 포함된 키, 상세 오류 출력 | G12, G01 | `secret-private-key`, `secret-cloud-token`, `secret-hardcoded`, `php-display-errors` | Git 이력에 남은 키는 재발급해야 한다 |
| 외부 스크립트·의존성 변조 | SRI 없는 외부 스크립트 | G01 | `html-missing-sri`, `html-insecure-script` | npm audit·composer audit과 lockfile 고정이 필요하다 |
