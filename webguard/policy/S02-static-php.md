---
id: S02
title: 정적 분석 규칙 — PHP
kind: static
ext: php, phtml, inc
---
```json rules
[
  { "id": "php-eval", "severity": "high", "pattern": "(?<![\\w>:$])(?:eval|create_function)\\s*\\(|(?<![\\w>:$])assert\\s*\\(\\s*\\$_", "message": "문자열을 코드로 실행합니다.", "fix": "명시적 분기나 콜백으로 바꾸세요.", "bad": ["eval($x);"], "good": ["$redis->eval($s);"] },
  { "id": "php-command", "severity": "high", "pattern": "(?<![\\w>:$])(?:system|exec|shell_exec|passthru|popen|proc_open)\\s*\\((?!\\s*\\[)[^;]*\\$(?![^;]*escapeshellarg)", "message": "셸 명령에 변수가 들어갑니다.", "fix": "proc_open([cmd, arg])처럼 배열 인자를 사용하세요.", "bad": ["system('ping ' . $h);", "exec(\"ls $d\");"], "good": ["$pdo->exec($x);", "proc_open(['ls', $d], $s, $p);"] },
  { "id": "php-include", "severity": "high", "pattern": "\\b(?:include|require)(?:_once)?\\b[^;]*\\$_(?:GET|POST|REQUEST|COOKIE)", "message": "사용자 입력으로 파일을 포함합니다(LFI/RFI).", "fix": "허용 목록 배열로 매핑하세요.", "bad": ["include $_GET['p'] . '.php';"], "good": ["require __DIR__ . '/a.php';"] },
  {"id": "php-sql-concat", "severity": "high", "pattern": "(?:->\\s*(?:query|exec|prepare)|\\bmysqli_(?:multi_)?query)\\s*\\([^;\"']*(?:\"[^\"]*\\b(?:select|insert|update|delete|where)\\b[^\"]*\\$\\w|\"[^\"]*\\{?\\$\\w[^\"]*\\b(?:select|insert|update|delete|where)\\b|([\"'])(?:(?!\\1).)*\\b(?:select|insert|update|delete|where)\\b(?:(?!\\1).)*\\1\\s*\\.\\s*(?![\"']))", "message": "SQL에 변수를 이어 붙입니다.", "fix": "Db::run($sql, $params)로 바인딩하세요.", "bad": ["$db->query(\"SELECT * FROM u WHERE id=$id\");", "mysqli_query($c, 'select * from u where id=' . $id);"], "good": ["$pdo->prepare('SELECT * FROM u WHERE id = ?');", "$pdo->prepare('DELETE FROM u WHERE id = ?')->execute([$id]);"]},
  { "id": "php-xss", "severity": "high", "pattern": "(?:\\becho\\b|\\bprint\\b|<\\?=)\\s*(?:[^;(]*\\.\\s*)?\\$_(?:GET|POST|REQUEST|COOKIE|SERVER)", "message": "입력을 인코딩 없이 출력합니다.", "fix": "Out::html()을 사용하세요.", "bad": ["echo $_GET['q'];", "<?= $_GET['q'] ?>", "echo 'hi ' . $_GET['q'];"], "good": ["echo Out::html($_GET['q']);"] },
  { "id": "php-unserialize", "severity": "high", "pattern": "(?<![\\w>:$])unserialize\\s*\\((?![^;]*allowed_classes)", "message": "객체 주입 위험이 있습니다.", "fix": "json_decode를 사용하세요.", "bad": ["unserialize($x);"], "good": ["unserialize($x, ['allowed_classes' => false]);"] },
  { "id": "php-weak-hash", "severity": "high", "pattern": "\\b(?:md5|sha1)\\s*\\([^)]*(?:pass|pw)", "message": "비밀번호에 빠른 해시를 씁니다.", "fix": "Password::hash()를 사용하세요.", "bad": ["md5($password)"], "good": ["md5($file)"] },
  { "id": "php-open-redirect", "severity": "high", "pattern": "header\\s*\\(\\s*['\"]location:[^;]*\\$_(?:GET|POST|REQUEST)", "message": "열린 리다이렉트입니다.", "fix": "허용 목록의 경로만 사용하세요.", "bad": ["header('Location: ' . $_GET['u']);"], "good": ["header('Location: /home');"] },
  { "id": "php-tls-off", "severity": "high", "pattern": "CURLOPT_SSL_VERIFY(?:PEER|HOST)\\s*(?:,|=>)\\s*(?:false|0)", "message": "TLS 인증서 검증을 끕니다.", "fix": "검증을 켜고 CA 번들을 갱신하세요.", "bad": ["curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);"], "good": ["curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);"] },
  { "id": "php-extract", "severity": "high", "pattern": "\\bextract\\s*\\(\\s*\\$_", "message": "입력으로 변수를 덮어씁니다.", "fix": "필요한 키만 읽으세요.", "bad": ["extract($_POST);"], "good": ["extract($data);"] },
  { "id": "php-loose-compare", "severity": "medium", "pattern": "\\$\\w*(?:token|hash|hmac|signature)\\w*\\s*[!=]=[^=]", "message": "비밀값을 느슨하게 비교합니다.", "fix": "hash_equals()를 사용하세요.", "bad": ["if ($token == $x)"], "good": ["if ($token === $x)", "hash_equals($token, $x)"] },
  { "id": "php-display-errors", "severity": "medium", "pattern": "ini_set\\s*\\(\\s*['\"]display_errors['\"]\\s*,\\s*['\"]?(?:1|on|true)", "message": "오류 내용을 사용자에게 노출합니다.", "fix": "운영에서는 끄고 로그로 남기세요.", "bad": ["ini_set('display_errors', 1);"], "good": ["ini_set('display_errors', '0');"] }
]
```
