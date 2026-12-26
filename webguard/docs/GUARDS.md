<!-- 자동 생성 파일: policy/*.md를 고친 뒤 `npm run build`를 실행하세요. -->
# 가드 목록

| ID | 가드 | 모드 | OWASP Top 10:2025 |
|---|---|---|---|
| G01 | [보안 응답 헤더 (CSP nonce)](../policy/G01-headers.md) | `enforce` | A02, A05 |
| G02 | [요청 속도 제한](../policy/G02-rate-limit.md) | `enforce` | A07, A06 |
| G03 | [요청 형태 검증](../policy/G03-request-shape.md) | `enforce` | A05, A10 |
| G04 | [CSRF 방어](../policy/G04-csrf.md) | `enforce` | A01 |
| G05 | [공격 시그니처 탐지 (경량 WAF)](../policy/G05-signatures.md) | `monitor` | A05 |
| G06 | [출력 인코딩](../policy/G06-output.md) | `enforce` | A05 |
| G07 | [SQL 바인딩](../policy/G07-sql.md) | `enforce` | A05 |
| G08 | [파일 업로드 검증](../policy/G08-upload.md) | `enforce` | A05, A08 |
| G09 | [파일 경로 격리](../policy/G09-path.md) | `enforce` | A01 |
| G10 | [SSRF 방어](../policy/G10-ssrf.md) | `enforce` | A01 |
| G11 | [비밀번호·세션](../policy/G11-auth.md) | `enforce` | A07, A04 |
| G12 | [감사 로그](../policy/G12-audit.md) | `enforce` | A09 |
| G13 | [공격 에이전트 식별·격리](../policy/G13-hostile-agent.md) | `enforce` | A06, A09 |

## 정적 분석 규칙

| ID | 심각도 | 내용 | 조치 |
|---|---|---|---|
| `js-eval` | high | 문자열을 코드로 실행합니다. | JSON.parse 또는 명시적 분기로 바꾸세요. |
| `js-inner-html` | medium | 동적 HTML 대입은 DOM XSS로 이어질 수 있습니다. | textContent를 쓰거나 값을 escapeHtml로 인코딩하세요. |
| `js-document-write` | medium | document.write는 XSS 위험이 있습니다. | DOM API를 사용하세요. |
| `js-command` | high | 셸 명령에 값을 이어 붙입니다. | execFile(cmd, [args])을 사용하세요. |
| `js-sql-concat` | high | SQL에 값을 이어 붙입니다. | 파라미터 바인딩(sql 태그)을 사용하세요. |
| `js-tls-off` | high | TLS 인증서 검증을 끕니다. | 사설 CA는 ca 옵션으로 추가하세요. |
| `js-weak-random` | medium | 예측 가능한 난수로 비밀값을 만듭니다. | crypto.randomBytes 또는 crypto.getRandomValues를 사용하세요. |
| `js-postmessage` | medium | 모든 출처로 메시지를 보냅니다. | 대상 origin을 지정하세요. |
| `php-eval` | high | 문자열을 코드로 실행합니다. | 명시적 분기나 콜백으로 바꾸세요. |
| `php-command` | high | 셸 명령에 변수가 들어갑니다. | proc_open([cmd, arg])처럼 배열 인자를 사용하세요. |
| `php-include` | high | 사용자 입력으로 파일을 포함합니다(LFI/RFI). | 허용 목록 배열로 매핑하세요. |
| `php-sql-concat` | high | SQL에 변수를 이어 붙입니다. | Db::run($sql, $params)로 바인딩하세요. |
| `php-xss` | high | 입력을 인코딩 없이 출력합니다. | Out::html()을 사용하세요. |
| `php-unserialize` | high | 객체 주입 위험이 있습니다. | json_decode를 사용하세요. |
| `php-weak-hash` | high | 비밀번호에 빠른 해시를 씁니다. | Password::hash()를 사용하세요. |
| `php-open-redirect` | high | 열린 리다이렉트입니다. | 허용 목록의 경로만 사용하세요. |
| `php-tls-off` | high | TLS 인증서 검증을 끕니다. | 검증을 켜고 CA 번들을 갱신하세요. |
| `php-extract` | high | 입력으로 변수를 덮어씁니다. | 필요한 키만 읽으세요. |
| `php-loose-compare` | medium | 비밀값을 느슨하게 비교합니다. | hash_equals()를 사용하세요. |
| `php-display-errors` | medium | 오류 내용을 사용자에게 노출합니다. | 운영에서는 끄고 로그로 남기세요. |
| `secret-private-key` | high | 개인 키가 포함되어 있습니다. | 키를 폐기하고 시크릿 저장소로 옮기세요. |
| `secret-cloud-token` | high | 클라우드·GitHub 토큰으로 보이는 값입니다. | 토큰을 폐기하고 환경 변수로 주입하세요. |
| `secret-hardcoded` | medium | 비밀값이 하드코딩된 것으로 보입니다. | 환경 변수나 시크릿 저장소를 사용하세요. |
| `html-insecure-script` | high | 평문 HTTP로 스크립트를 불러옵니다. | HTTPS를 사용하세요. |
| `html-missing-sri` | medium | 외부 스크립트에 무결성(SRI) 검사가 없습니다. | integrity와 crossorigin 속성을 추가하거나 직접 호스팅하세요. |
| `c-gets` | high | 입력 길이를 제한하지 않아 버퍼가 넘칩니다. | fgets(buf, sizeof buf, stdin)를 사용하세요. |
| `c-unbounded-copy` | medium | 대상 버퍼 크기를 확인하지 않는 복사입니다. | snprintf 등 크기를 받는 함수로 바꾸고 잘림을 확인하세요. |
| `c-scanf` | high | 길이 제한 없는 %s 입력입니다. | %63s처럼 최대 길이를 지정하세요. |
| `c-format-string` | high | 변수를 포맷 문자열로 사용합니다. | printf("%s", x)처럼 포맷을 고정하세요. |
| `c-command` | high | 변수를 셸 명령으로 실행합니다. | 셸 없이 execve/posix_spawn과 인자 배열을 사용하세요. |
| `java-sql-concat` | high | SQL에 값을 이어 붙입니다. | PreparedStatement의 ? 바인딩을 사용하세요. |
| `java-command` | high | 셸 명령에 변수가 들어갑니다. | ProcessBuilder에 고정 명령과 인자 목록을 넘기세요. |
| `java-deserialize` | high | 역직렬화로 코드가 실행될 수 있습니다. | JSON을 쓰거나 ObjectInputFilter로 허용 클래스를 제한하세요. |
| `java-xxe` | medium | 기본 설정의 XML 파서는 외부 엔티티를 읽을 수 있습니다. | disallow-doctype-decl을 켰는지 확인하고 예외 처리하세요. |
| `java-weak-random` | medium | 예측 가능한 난수로 비밀값을 만듭니다. | SecureRandom을 사용하세요. |
| `py-eval` | high | 문자열을 코드로 실행합니다. | ast.literal_eval 또는 명시적 분기로 바꾸세요. |
| `py-command` | high | 셸을 거쳐 명령을 실행합니다. | subprocess.run([cmd, arg])을 사용하세요. |
| `py-sql-format` | high | SQL에 값을 이어 붙입니다. | execute(sql, params)로 바인딩하세요. |
| `py-deserialize` | high | 역직렬화로 코드가 실행될 수 있습니다. | json 또는 yaml.safe_load를 사용하세요. |
| `py-tls-off` | high | TLS 인증서 검증을 끕니다. | 사설 CA는 verify="ca.pem"으로 지정하세요. |
| `py-mark-safe` | medium | 자동 이스케이프를 끕니다. | format_html을 사용하세요. |
| `cs-sql-concat` | high | SQL에 값을 이어 붙입니다. | SqlParameter 또는 FromSqlInterpolated를 사용하세요. |
| `cs-command` | high | 셸 명령에 변수가 들어갑니다. | ProcessStartInfo.ArgumentList를 사용하세요. |
| `cs-deserialize` | high | 역직렬화로 코드가 실행될 수 있습니다. | System.Text.Json을 사용하세요. |
| `cs-tls-off` | high | TLS 인증서 검증을 끕니다. | 검증을 켜고 사설 CA를 신뢰 저장소에 등록하세요. |
| `cs-html-raw` | medium | 자동 이스케이프를 끕니다. | @value로 출력하세요. |
| `go-sql-sprintf` | high | SQL에 값을 이어 붙입니다. | 플레이스홀더와 인자를 사용하세요. |
| `go-command` | high | 셸을 거쳐 명령을 실행합니다. | exec.Command(name, args...)로 직접 실행하세요. |
| `go-tls-off` | high | TLS 인증서 검증을 끕니다. | RootCAs에 사설 CA를 추가하세요. |
| `go-template-html` | medium | 자동 이스케이프를 끕니다. | html/template에 일반 문자열을 넘기세요. |
| `rb-sql-interp` | high | SQL에 값을 이어 붙입니다. | where("id = ?", id)를 사용하세요. |
| `rb-command` | high | 셸 명령에 변수가 들어갑니다. | system("cmd", arg)처럼 인자를 나누세요. |
| `rb-deserialize` | high | 역직렬화로 코드가 실행될 수 있습니다. | JSON.parse 또는 YAML.safe_load를 사용하세요. |
| `rb-html-safe` | medium | 자동 이스케이프를 끕니다. | sanitize 헬퍼를 사용하세요. |
