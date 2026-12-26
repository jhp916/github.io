# MD 파이프라인

```
policy/*.md ──build──▶ dist/policy.json ──▶ JS 가드 · PHP 가드 · 게이트웨이
 (사람이 고치는 원본)  ├▶ dist/rules.json  ──▶ 스캐너 ──▶ reports/report.md · report.sarif
                      └▶ docs/GUARDS.md · docs/THREATS.md
```

| 단계 | 명령 | 실패 조건 |
|---|---|---|
| 1. 빌드 | `npm run build` | 오타 난 키, 잘못된 모드, 예시를 못 잡거나 오탐하는 규칙, 존재하지 않는 가드를 가리키는 위협 |
| 2. 최신 확인 | `npm run check` | Markdown만 고치고 빌드하지 않음 |
| 3. 테스트 | `npm test` | JS·PHP 판정 불일치, 실제 서버 시험 실패 |
| 4. 스캔 | `npm run scan` | high 발견(`--fail-on`으로 조정) |

CI(`.github/workflows/webguard.yml`)가 push와 PR마다 2–4단계를 실행하고 보고서를 실행 요약에 붙인다.

## policy 파일 형식

````markdown
---
id: G05
title: 공격 시그니처 탐지
kind: guard        # guard | static | threat
mode: monitor
---
설명: 왜 필요한지, 한계는 무엇인지

```json guard
{ "threshold": 5 }
```
````

## 새 공격 기법에 대응하는 순서

1. `T01-threats.md`에 기법·식별 신호·가드·남는 위험을 적는다.
2. 탐지 규칙을 `G05` 또는 `S0x`에 추가한다. `bad`(잡아야 할 예)와 `good`(잡으면 안 되는 예)은 필수다.
3. 요청 수준 규칙이면 `tests/vectors.json`에 사례를 추가한다.
4. `npm run build && npm test` 후 Markdown과 산출물을 함께 커밋한다.

## 스캐너 예외

사유가 있어야 인정되며 보고서에 남는다.

```js
eval(x); // webguard-ignore js-eval -- 빌드 시점에만 실행, 외부 입력 없음
```

## 정적 페이지의 CSP

GitHub Pages는 응답 헤더를 설정할 수 없어 `<meta>` CSP를 쓴다. 인라인 스크립트는 해시가 맞아야만 실행되므로, **HTML의 `<script>`를 고치면 해시도 갱신해야 한다.** 갱신하지 않으면 스크립트가 멈춘다(CI가 잡는다).

```bash
npm run site        # 해시 갱신
npm run site:check  # 확인만
```

`<meta>`로는 `frame-ancestors`(클릭재킹 방어)를 적용할 수 없다. 필요하면 헤더를 지원하는 CDN을 앞에 둔다.

## 운영 도입 순서

1. **파악**: 대상 프로젝트를 스캔해 공격 표면과 high 항목을 정리한다.
2. **관찰**: 스테이징에서 `G02`–`G05`, `G13`을 `monitor`로 켜고 실제 트래픽의 오탐을 확인한다.
3. **적용**: G03 → G04 → G02 → G13 → G05 순서로 `enforce`로 바꾼다.
4. **대응**: `quarantine`·`deny` 급증에 알림을 건다. 침해가 의심되면 격리 → 로그 보존 → 키 재발급 → 복구 순서로 진행한다. 국내 서비스는 KISA 침해사고 신고(118)와 개인정보 유출 통지 의무를 확인한다.
