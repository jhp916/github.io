---
id: G08
title: 파일 업로드 검증
kind: guard
mode: enforce
owasp: A05, A08
---
확장자 허용 목록과 매직 바이트가 모두 맞아야 하며, 저장 이름은 서버가 난수로 정한다. 스크립트를 담을 수 있는 SVG·HTML은 제외했다.

매직 바이트는 폴리글랏 파일을 걸러내지 못한다. 웹 루트 밖에 저장하고, 이미지는 재인코딩하며, 별도 도메인에서 `nosniff`로 제공한다.

```json guard
{
  "maxBytes": 10485760,
  "types": {
    "png": { "mime": "image/png", "magic": [[0, "89504e470d0a1a0a"]] },
    "jpg": { "mime": "image/jpeg", "magic": [[0, "ffd8ff"]] },
    "jpeg": { "mime": "image/jpeg", "magic": [[0, "ffd8ff"]] },
    "gif": { "mime": "image/gif", "magic": [[0, "47494638"]] },
    "webp": { "mime": "image/webp", "magic": [[0, "52494646"], [8, "57454250"]] },
    "pdf": { "mime": "application/pdf", "magic": [[0, "255044462d"]] }
  }
}
```
