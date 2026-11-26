# 회의실 음성보안 통합 관제 (v0.1)

OEM으로 공급받는 **도청탐지기(RF)** 와 **녹음방지기(초음파)** 를 여러 회의실에 걸쳐 한 화면에서 관리하는 웹 관제 소프트웨어입니다.

## 기능

- **회의실·장비 관리**: 회의실을 등록하고 장비를 배정합니다. 장비마다 API 키를 발급합니다.
- **실시간 모니터링**: 장비 온라인 상태와 녹음방지기 작동 여부를 WebSocket으로 즉시 반영합니다.
- **경보**: 의심 RF 신호, 함체 개방, 통신 두절(60초)이 생기면 경보를 띄웁니다. 운영자가 확인하면 확인자와 시각을 기록합니다.
- **원격 제어**: 녹음방지기 켜기·끄기와 출력 단계 조절, 도청탐지기 정밀 스캔.
- **회의 스케줄**: 요일·시간대를 정해 두면 그 시간에 녹음방지기를 자동으로 켜고 끕니다. 장비를 수동 고정하면 스케줄이 개입하지 않습니다.
- **권한**: 관리자(장비·회의실·스케줄 설정)와 운영자(모니터링·제어·경보 확인)로 나뉩니다.
- **이력**: 모든 이벤트와 명령을 누가 언제 했는지 남깁니다.

장비 연동 규격은 [docs/device-protocol.md](docs/device-protocol.md)에 있습니다. OEM 계약 기술 부속서로 쓰는 것을 전제로 썼습니다.

## 실행

```bash
pip install -r requirements.txt
CONSOLE_ADMIN_PASSWORD='초기비밀번호' uvicorn app.main:app --host 0.0.0.0 --port 8000
# 브라우저에서 http://localhost:8000 접속 → admin / 초기비밀번호
```

| 환경변수 | 기본값 | 설명 |
|---|---|---|
| `CONSOLE_DB` | `console.db` | SQLite 파일 경로 |
| `CONSOLE_ADMIN_PASSWORD` | (무작위 생성 후 로그 출력) | 최초 실행 시 admin 비밀번호 |
| `CONSOLE_TICK_SECONDS` | `15` | 통신 두절 감지와 스케줄 적용 주기 |

운영 환경에서는 HTTPS 리버스 프록시(nginx 등) 뒤에 두어야 합니다.

## 장비 없이 시험하기 (시뮬레이터)

1. 관제 화면에서 장비를 등록하고 발급된 API 키를 복사합니다.
2. 시뮬레이터를 실행합니다.
   ```bash
   python tools/simulator.py --server http://localhost:8000 --serial RF-001 --key <키> --kind rf_detector
   python tools/simulator.py --server http://localhost:8000 --serial JM-001 --key <키> --kind jammer
   ```

## 테스트

```bash
python -m pytest -q
```

## 구조

```
app/
  main.py      API, WebSocket, 인증, 주기 작업
  service.py   업무 로직 (장비, 이벤트, 명령, 스케줄)
  db.py        SQLite 스키마
  auth.py      비밀번호와 세션
static/        관제 대시보드 (HTML/JS, 빌드 불필요)
tools/         장비 시뮬레이터
docs/          OEM 장비 연동 규격
tests/         API 테스트
```

## 다음 단계 (v0.2 후보)

- OEM 장비 프로토콜을 받으면 게이트웨이 어댑터를 개발합니다 (장비가 HTTPS를 지원하지 않는 경우).
- 경보를 문자나 카카오 알림톡으로 보냅니다.
- 보고서 출력 (월간 탐지 이력, 회의별 보안 적용 증빙).
- 사용자 관리 화면과 감사 로그 화면.
- 펌웨어 원격 업데이트.
