# WebGuard

공격 기법을 먼저 파악하고, 정상 요청과 가려내 무력화하는 웹 서비스 방어 솔루션. **모든 규칙은 Markdown(`policy/*.md`)이 원본**이다.

## 문서

1. [해킹의 기본 원리·방법·기술 스택·용어](docs/01-HACKING-BASICS.md) ← 처음이면 여기부터
2. [기술 스펙과 기술 스택](docs/02-SPEC.md)
3. [MD 파이프라인과 운영](docs/03-PIPELINE.md)
4. [해킹 기법·용어 백과](docs/04-ATTACK-ENCYCLOPEDIA.md): 웹·네트워크·악성코드·클라우드·AI 등 14개 분야
5. 자동 생성: [위협 → 무력화 매트릭스](docs/THREATS.md) · [가드 목록](docs/GUARDS.md)

## 어떤 방식으로 적용하나

| 서비스 언어 | 방식 |
|---|---|
| C, Java, Python, C#, Go, Ruby 등 HTTP 서비스 전부 | **게이트웨이**를 앞에 둔다. 앱 코드 수정 없음 |
| JavaScript(Node), PHP | 게이트웨이 또는 앱 안에 **라이브러리**로 넣는다. 라이브러리가 출력 인코딩·SQL·SSRF까지 다룬다 |
| 위 언어의 소스 코드 | **스캐너**로 취약한 코드를 찾는다 |

## 시작하기

Node 20.11+, PHP 8.2+가 필요하고 외부 패키지는 없다.

```bash
cd webguard
npm run pipeline                 # 정책 확인 → 테스트 → 저장소 스캔
node pipeline/scan.mjs /내/프로젝트   # 기술 스택·공격 표면·취약 코드 보고서 (reports/report.md)

# 8080으로 들어온 요청을 검사해 127.0.0.1:9000의 앱으로 전달
WEBGUARD_SECRET=$(openssl rand -hex 32) \
WEBGUARD_ORIGINS=https://example.com \
WEBGUARD_UPSTREAM=http://127.0.0.1:9000 \
node gateway/server.mjs
```

Windows PowerShell에서는 환경 변수를 이렇게 지정한다.

```powershell
$env:WEBGUARD_SECRET = node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
$env:WEBGUARD_ORIGINS = "https://example.com"
$env:WEBGUARD_UPSTREAM = "http://127.0.0.1:9000"
node gateway/server.mjs
```

PHP가 없으면 `npm test`는 PHP 검사만 건너뛰고 그 사실을 표시한다. PHP까지 검사하려면 `php.ini`에서 `mbstring`, `curl`, `pdo_sqlite`를 켠다.

라이브러리 사용 예: [Node](examples/node/server.mjs) · [PHP](examples/php/index.php)

## 막지 못하는 것

어떤 제품도 해킹을 100% 막지 못한다. 권한 검사 누락(남의 주문 조회), 피싱, 대규모 DDoS, 앱 내부의 메모리 오류, 새로운 우회 기법은 이 솔루션만으로 막을 수 없다. 운영 전에는 외부 모의 해킹을 받는다.
