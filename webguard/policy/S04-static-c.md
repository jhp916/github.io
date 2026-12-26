---
id: S04
title: 정적 분석 규칙 — C/C++
kind: static
ext: c, h, cc, cpp, cxx, hpp
---

메모리 안전성은 정규식으로 충분히 검사할 수 없다. `-Wall -Wformat-security -D_FORTIFY_SOURCE=3 -fstack-protector-strong`으로 컴파일하고 AddressSanitizer·퍼징을 함께 쓴다.

```json rules
[
  {"id": "c-gets", "severity": "high", "pattern": "(?<!\\w)gets\\s*\\(", "message": "입력 길이를 제한하지 않아 버퍼가 넘칩니다.", "fix": "fgets(buf, sizeof buf, stdin)를 사용하세요.", "bad": ["gets(buf);"], "good": ["fgets(buf, sizeof buf, stdin);"]},
  {"id": "c-unbounded-copy", "severity": "medium", "pattern": "(?<![\\w:])(?:strcpy|strcat|sprintf|vsprintf)\\s*\\(", "message": "대상 버퍼 크기를 확인하지 않는 복사입니다.", "fix": "snprintf 등 크기를 받는 함수로 바꾸고 잘림을 확인하세요.", "bad": ["strcpy(dst, src);", "sprintf(b, \"%s\", x);"], "good": ["snprintf(b, sizeof b, \"%s\", x);"]},
  {"id": "c-scanf", "severity": "high", "pattern": "scanf\\s*\\([^;]*%s", "message": "길이 제한 없는 %s 입력입니다.", "fix": "%63s처럼 최대 길이를 지정하세요.", "bad": ["scanf(\"%s\", buf);"], "good": ["scanf(\"%63s\", buf);"]},
  {"id": "c-format-string", "severity": "high", "pattern": "(?<!\\w)(?:printf|syslog)\\s*\\(\\s*(?:\\w+\\s*,\\s*)?[a-z_]\\w*\\s*\\)|(?<!\\w)fprintf\\s*\\(\\s*\\w+\\s*,\\s*[a-z_]\\w*\\s*\\)", "message": "변수를 포맷 문자열로 사용합니다.", "fix": "printf(\"%s\", x)처럼 포맷을 고정하세요.", "bad": ["printf(msg);", "fprintf(stderr, msg);"], "good": ["printf(\"%s\", msg);"]},
  {"id": "c-command", "severity": "high", "pattern": "(?<![\\w.>])(?:system|popen)\\s*\\(\\s*(?!\")\\w", "message": "변수를 셸 명령으로 실행합니다.", "fix": "셸 없이 execve/posix_spawn과 인자 배열을 사용하세요.", "bad": ["system(cmd);"], "good": ["system(\"clear\");"]}
]
```
