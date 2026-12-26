---
id: G13
title: 공격 에이전트 식별·격리
kind: guard
mode: enforce
owasp: A06, A09
---
스캐너·공격용 자동화 에이전트를 도구 이름이 아니라 **행동**으로 가려낸다. 신호마다 점수를 더하고, `windowSec` 안에 `quarantineScore`를 넘으면 해당 IP를 격리한다(점수는 시간이 지나며 줄어든다).

| 신호 | 의미 |
|---|---|
| `trap` | 이 사이트에 없는 함정 경로(`/.env` 등) 요청. 정상 사용자가 갈 이유가 없다 |
| `tool` | 공격 도구의 User-Agent. 쉽게 위조되므로 보조 신호다 |
| `shape` | G03이 막은 경로 탈출·금지 키 |
| `signature` | G05 탐지. G05가 `enforce`일 때만 더한다 |

- 다른 사이트가 방문자 브라우저를 시켜 보낸 요청(`Sec-Fetch-Site: cross-site`)에는 점수를 매기지 않는다. 피해자를 대신 격리시키는 악용을 막기 위해서다.
- 회사·학교처럼 IP를 공유하는 곳은 함께 격리될 수 있다.
- **WordPress·phpMyAdmin을 실제로 쓰는 사이트는 해당 경로를 `traps`에서 지운다.**

```json guard
{
  "windowSec": 600,
  "quarantineScore": 10,
  "scores": { "trap": 6, "tool": 10, "shape": 4, "signature": 4 },
  "traps": ["/.env", "/.git", "/.svn", "/.aws", "/.ssh", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/phpinfo.php", "/cgi-bin", "/actuator", "/server-status", "/vendor/phpunit"],
  "tools": ["sqlmap", "nikto", "nuclei", "acunetix", "nessus", "masscan", "zgrab", "wpscan", "dirbuster", "gobuster", "feroxbuster", "ffuf", "havij", "commix"]
}
```
