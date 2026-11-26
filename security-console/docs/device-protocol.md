# OEM 장비 연동 규격 (v0.1 초안)

OEM 공급사가 납품하는 **도청탐지기(RF)** 와 **녹음방지기(초음파 재머)** 가 관제 서버와 통신할 때 따라야 하는 규격입니다.
OEM 계약서의 기술 부속서로 첨부하는 것을 전제로 작성했습니다.

## 1. 통신 방식

- **장비 → 서버 단방향 접속(pull 방식)**: 장비가 HTTPS로 서버에 접속하고, 서버는 장비로 먼저 접속하지 않습니다.
  공공기관·학교 내부망은 인바운드 포트 개방이 어렵기 때문입니다.
- 전송: HTTPS (TLS 1.2 이상), JSON (UTF-8)
- 인증: 모든 요청에 아래 헤더를 넣습니다. API 키는 관제 화면에서 장비를 등록할 때 1회 발급됩니다.
  ```
  X-Device-Serial: <장비 시리얼>
  X-Device-Key:    <API 키>
  ```
- 서버 주소, 시리얼, API 키는 장비 설정 화면(웹 또는 시리얼 콘솔)에서 입력할 수 있어야 합니다.

## 2. Heartbeat — `POST /api/agent/heartbeat`

- **10초 간격**으로 전송합니다. 서버는 **60초** 동안 수신이 없으면 "통신 두절" 경보를 냅니다.
- 요청:
  ```json
  { "state": { "fw": "1.2.0", "temp_c": 41.5, "jamming": true, "level": 3 } }
  ```
- 응답: 대기 중인 명령 목록. 장비는 받은 명령을 실행하고 결과를 보고합니다(4장).
  ```json
  { "commands": [ { "id": 17, "name": "jammer_on", "args": { "level": 4 } } ], "server_time": 1795700000.0 }
  ```
- 한 번 내려간 명령은 다시 내려오지 않습니다. 장비는 명령 ID 기준으로 중복 실행을 막아야 합니다.

### state 필드

| 장비 | 필수 필드 | 설명 |
|---|---|---|
| 공통 | `fw` | 펌웨어 버전 |
| 공통 | `temp_c` | 내부 온도 (선택) |
| 녹음방지기 | `jamming` (bool), `level` (1~5) | 현재 작동 여부와 출력 단계 |
| 도청탐지기 | `alarm` (bool), `sensitivity` (1~5) | 현재 경보 상태와 감도 |

## 3. 이벤트 보고 — `POST /api/agent/events`

이벤트가 발생하면 **즉시** 전송합니다. heartbeat 주기를 기다리지 않습니다.

```json
{ "type": "rf_detected", "message": "의심 신호 433.92 MHz",
  "data": { "freq_mhz": 433.92, "rssi_dbm": -42, "bandwidth_khz": 200 } }
```

| type | 기본 심각도 | 의미 |
|---|---|---|
| `rf_detected` | critical | 의심 무선 신호 탐지. `data` 에 `freq_mhz`, `rssi_dbm` 필수 |
| `rf_cleared` | info | 탐지 신호 소멸 |
| `tamper` | critical | 함체 개방 또는 설치 위치 이동 감지 |
| `jammer_fault` | warning | 초음파 출력 이상 (스피커 단선 등) |
| `power` | warning | 전원 이상 / 정전 후 복구 |
| `info` | info | 기타 |

`severity` 필드(`info` / `warning` / `critical`)로 기본 심각도를 바꿀 수 있습니다.

## 4. 명령 결과 — `POST /api/agent/commands/{id}/result`

```json
{ "ok": true, "result": { "state": { "jamming": true, "level": 4 } } }
```

- 성공하면 **반드시 변경된 `state` 를 함께 보냅니다.** 관제 화면에 바로 반영되고, 자동 스케줄이 같은 명령을 다시 보내지 않게 됩니다.
- 실패하면 `ok: false` 와 `result.error` 를 보냅니다.

### 명령 목록

| 장비 | name | args | 동작 |
|---|---|---|---|
| 녹음방지기 | `jammer_on` | `{ "level": 1~5 }` | 작동 시작 |
| 녹음방지기 | `jammer_off` | `{}` | 작동 정지 |
| 녹음방지기 | `set_level` | `{ "level": 1~5 }` | 출력 단계 변경 |
| 도청탐지기 | `start_sweep` | `{}` | 전 대역 정밀 스캔 |
| 도청탐지기 | `set_sensitivity` | `{ "level": 1~5 }` | 탐지 감도 변경 |
| 공통 | `reboot` | `{}` | 재부팅 |

## 5. OEM 공급사 확인 요청 사항

1. 위 HTTPS 클라이언트를 펌웨어에 넣을 수 있는지. 어렵다면 장비 자체 프로토콜(RS-485, TCP 소켓, SNMP 등) 문서를 받아 **게이트웨이 어댑터**를 저희가 개발합니다.
2. RF 탐지 주파수 범위와 탐지 이벤트에서 줄 수 있는 정보(주파수, 세기, 변조 방식).
3. 녹음방지기의 출력 단계 수와 단계별 음압. 인체 안전 기준 시험성적서가 있는지.
4. 함체 개방(tamper) 센서 유무.
5. 펌웨어 원격 업데이트(OTA) 가능 여부. 가능하면 v0.2 규격에 추가합니다.
6. KC 전자파적합성 인증 보유 여부. 국립전파연구원 적합성평가 대상인지.
