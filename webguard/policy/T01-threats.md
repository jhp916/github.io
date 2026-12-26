---
id: T01
title: 위협 카탈로그
kind: threat
---
공격 기법마다 **노출 조건 → 식별 신호 → 무력화 가드 → 남는 위험**을 정의한다. `detect`는 대상 코드에 그 기법의 표적이 되는 기능이 있는지 찾는 정규식이고, 비어 있으면 모든 웹 서비스에 해당한다.

```json threats
[
  { "id": "T-SQLI", "name": "SQL 인젝션", "detect": "\\bnew\\s+PDO\\b|mysqli|->\\s*(?:query|prepare)\\s*\\(|\\.(?:query|execute|executeQuery|executeUpdate|createQuery|QueryRow|Query|ExecuteReader|find_by_sql)\\s*\\(|mysql_query|PQexec|sqlite3_exec|SqlCommand", "signal": "따옴표·UNION·지연 함수가 담긴 입력", "guards": ["G07", "G05"], "rules": ["js-sql-concat", "php-sql-concat", "java-sql-concat", "py-sql-format", "cs-sql-concat", "go-sql-sprintf", "rb-sql-interp"], "residual": "문자열로 조립하는 기존 쿼리는 직접 바인딩으로 바꿔야 한다" },
  { "id": "T-XSS", "name": "XSS", "detect": "innerHTML|document\\.write|\\becho\\b|<\\?=|dangerouslySetInnerHTML|res\\.send\\s*\\(|mark_safe|Html\\.Raw|html_safe|template\\.HTML", "signal": "태그·이벤트 핸들러가 담긴 입력, CSP 위반", "guards": ["G06", "G01", "G05"], "rules": ["js-inner-html", "js-document-write", "php-xss", "py-mark-safe", "cs-html-raw", "rb-html-safe", "go-template-html"], "residual": "DOM에서만 일어나는 XSS는 서버 가드가 볼 수 없다" },
  { "id": "T-CSRF", "name": "CSRF", "detect": "<form\\b|session_start|setcookie|res\\.cookie|express-session", "signal": "Origin 불일치, 토큰 누락", "guards": ["G04", "G11"], "rules": [], "residual": "GET으로 상태를 바꾸는 API는 보호되지 않는다" },
  { "id": "T-BRUTE", "name": "무차별 대입·크리덴셜 스터핑", "detect": "password_verify|password_hash|type=['\"]password|/login\\b|passport", "signal": "로그인 경로의 요청 급증, 한 계정에 대한 반복 실패", "guards": ["G02", "G11", "G13"], "rules": ["php-weak-hash", "js-weak-random", "java-weak-random"], "residual": "이미 유출된 비밀번호로 한 번에 성공하는 경우는 MFA가 필요하다" },
  { "id": "T-UPLOAD", "name": "웹셸·악성 파일 업로드", "detect": "\\$_FILES|move_uploaded_file|multer|busboy|formidable|type=['\"]file", "signal": "확장자와 매직 바이트 불일치", "guards": ["G08", "G09"], "rules": [], "residual": "폴리글랏·악성 문서는 재인코딩과 백신 검사가 필요하다" },
  { "id": "T-LFI", "name": "경로 탈출·파일 포함", "detect": "\\b(?:include|require)(?:_once)?\\b[^;]*\\$|file_get_contents\\s*\\(\\s*\\$|readfile|sendFile|createReadStream", "signal": "../ 반복, php:// 래퍼", "guards": ["G09", "G03", "G05"], "rules": ["php-include"], "residual": "safeJoin을 거치지 않는 파일 접근은 보호되지 않는다" },
  { "id": "T-SSRF", "name": "SSRF·클라우드 메타데이터 탈취", "detect": "curl_init|curl_exec|file_get_contents\\s*\\(\\s*['\"]http|\\baxios\\b|\\bfetch\\s*\\(|https?\\.request|requests\\.(?:get|post)|urlopen|HttpClient|http\\.Get|RestTemplate|URI\\.open", "signal": "내부 IP로 해석되는 URL", "guards": ["G10"], "rules": ["js-tls-off", "php-tls-off", "py-tls-off", "go-tls-off", "cs-tls-off"], "residual": "safeFetch를 거치지 않는 호출은 네트워크 이그레스 정책으로 막는다" },
  { "id": "T-RCE", "name": "명령·코드 실행", "detect": "child_process|Runtime\\.getRuntime|ProcessBuilder|os\\.system|subprocess|exec\\.Command|Process\\.Start|popen|shell_exec|proc_open|passthru|(?<![\\w>:$.])(?:eval|system)\\s*\\(|unserialize\\s*\\(", "signal": "셸 메타 문자, 직렬화 객체", "guards": ["G05", "G03"], "rules": ["js-eval", "js-command", "php-eval", "php-command", "php-unserialize", "c-command", "java-command", "py-eval", "py-command", "cs-command", "go-command", "rb-command"], "residual": "가드는 탐지만 한다. 근본 해결은 해당 함수 제거다" },
  { "id": "T-DESERIAL", "name": "안전하지 않은 역직렬화·XXE", "detect": "ObjectInputStream|readObject|pickle|yaml\\.load|BinaryFormatter|Marshal\\.load|DocumentBuilderFactory|SAXParserFactory|unserialize", "signal": "직렬화 객체·외부 엔티티가 담긴 본문", "guards": ["G03", "G05"], "rules": ["java-deserialize", "java-xxe", "py-deserialize", "cs-deserialize", "rb-deserialize"], "residual": "G03은 허용하지 않은 본문 형식(XML 등)만 막는다. 근본 해결은 안전한 파서로 교체하는 것이다" },
  { "id": "T-MEMORY", "name": "메모리 오염(버퍼 오버플로·포맷 스트링)", "detect": "#include\\s*<|\\b(?:malloc|strcpy|memcpy|sprintf|gets)\\s*\\(", "signal": "비정상적으로 긴 입력, %n·%x가 담긴 입력", "guards": ["G03"], "rules": ["c-gets", "c-unbounded-copy", "c-scanf", "c-format-string"], "residual": "G03은 입력 크기만 줄인다. 컴파일러 보호 옵션, ASan·퍼징, 경계 검사가 필요하다" },
  { "id": "T-POLLUTE", "name": "프로토타입 오염·NoSQL 연산자 주입", "detect": "JSON\\.parse|express\\.json|mongoose|mongodb|lodash", "signal": "__proto__·$ne 같은 키", "guards": ["G03"], "rules": [], "residual": "의존성의 취약점은 업데이트로 해결한다" },
  { "id": "T-RECON", "name": "자동 정찰·취약점 스캔 에이전트", "detect": "", "signal": "함정 경로 접근, 도구 UA, 비정상 요청 누적", "guards": ["G13", "G02", "G12"], "rules": [], "residual": "IP를 계속 바꾸는 분산 에이전트는 CDN의 봇 관리가 필요하다" },
  { "id": "T-LEAK", "name": "비밀값·오류 정보 유출", "detect": "", "signal": "코드에 포함된 키, 상세 오류 출력", "guards": ["G12", "G01"], "rules": ["secret-private-key", "secret-cloud-token", "secret-hardcoded", "php-display-errors"], "residual": "Git 이력에 남은 키는 재발급해야 한다" },
  { "id": "T-SUPPLY", "name": "외부 스크립트·의존성 변조", "detect": "<script[^>]+src=|package\\.json|require\\s*\\(\\s*['\"][a-z@]", "signal": "SRI 없는 외부 스크립트", "guards": ["G01"], "rules": ["html-missing-sri", "html-insecure-script"], "residual": "npm audit·composer audit과 lockfile 고정이 필요하다" }
]
```
