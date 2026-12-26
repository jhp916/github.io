---
id: S05
title: 정적 분석 규칙 — Java·Kotlin
kind: static
ext: java, jsp, kt
---

```json rules
[
  {"id": "java-sql-concat", "severity": "high", "pattern": "\\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|prepareStatement|queryForObject|queryForList)\\s*\\(\\s*\"[^\"]*\"\\s*\\+", "message": "SQL에 값을 이어 붙입니다.", "fix": "PreparedStatement의 ? 바인딩을 사용하세요.", "bad": ["st.executeQuery(\"SELECT * FROM u WHERE id=\" + id);"], "good": ["c.prepareStatement(\"SELECT * FROM u WHERE id=?\");"]},
  {"id": "java-command", "severity": "high", "pattern": "Runtime\\.getRuntime\\(\\)\\.exec\\s*\\(\\s*(?:\"[^\"]*\"\\s*\\+|[a-z_]\\w*\\s*\\))", "message": "셸 명령에 변수가 들어갑니다.", "fix": "ProcessBuilder에 고정 명령과 인자 목록을 넘기세요.", "bad": ["Runtime.getRuntime().exec(\"ping \" + h);"], "good": ["new ProcessBuilder(\"ping\", h);"]},
  {"id": "java-deserialize", "severity": "high", "pattern": "new\\s+ObjectInputStream\\s*\\(|\\.readObject\\s*\\(\\s*\\)", "message": "역직렬화로 코드가 실행될 수 있습니다.", "fix": "JSON을 쓰거나 ObjectInputFilter로 허용 클래스를 제한하세요.", "bad": ["new ObjectInputStream(in)"], "good": ["mapper.readValue(in, User.class)"]},
  {"id": "java-xxe", "severity": "medium", "pattern": "(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\\.new(?:Instance|Factory)\\s*\\(", "message": "기본 설정의 XML 파서는 외부 엔티티를 읽을 수 있습니다.", "fix": "disallow-doctype-decl을 켰는지 확인하고 예외 처리하세요.", "bad": ["DocumentBuilderFactory.newInstance()"], "good": ["JsonFactory.builder()"]},
  {"id": "java-weak-random", "severity": "medium", "pattern": "(?:token|secret|session|otp|password)\\w*\\s*=[^;]*new\\s+Random\\s*\\(", "message": "예측 가능한 난수로 비밀값을 만듭니다.", "fix": "SecureRandom을 사용하세요.", "bad": ["String token = \"\" + new Random().nextInt();"], "good": ["int x = new Random().nextInt();"]}
]
```
