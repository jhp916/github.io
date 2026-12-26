<?php
// PHP 가드 테스트: 같은 vectors.json으로 JS와 판정이 같은지 확인한다. 실행: php tests/run.php
declare(strict_types=1);
require __DIR__ . '/../php/autoload.php';

use WebGuard\{Db, Files, Guard, Input, Ip, Out, Password, Policy, SafeHttp, SqliteStore, Store, Waf};

$n = $failed = 0;
function check(string $name, bool $ok, string $info = ''): void
{
    global $n, $failed;
    $n++;
    if (!$ok) {
        $failed++;
        echo "실패: $name $info\n";
    }
}
function throws(callable $f): bool
{
    try {
        $f();
    } catch (Throwable) {
        return true;
    }
    return false;
}
$policy = Policy::load();
$cfg = static fn(string $id) => $policy['guards'][$id]['config'];
$V = json_decode(file_get_contents(__DIR__ . '/vectors.json'), true, 64, JSON_THROW_ON_ERROR);
$t = 1_800_000_000;
$clock = static function () use (&$t): int { return $t; };
$make = static fn(array $modes = [], ?Store $s = null) => new Guard($policy, str_repeat('x', 32), ['https://example.com'], $s ?? new SqliteStore(':memory:'), modes: $modes, clock: $clock);

foreach ($V['requests'] as $c) {
    $g = $make(['G05' => 'enforce']);
    $d = $g->evaluateRequest($c['req']);
    if ($d['action'] === 'allow' && array_key_exists('body', $c)) {
        $d = $g->evaluateBody($c['req'], $c['body'], $c['sessionId'] ?? null);
    }
    $got = $d['action'] === 'allow' ? 'allow' : "{$d['guard']}:{$d['reason']}";
    check("벡터 {$c['name']}", $got === $c['expect'], "기대 {$c['expect']}, 실제 $got");
}
foreach ($cfg('G05')['rules'] as $r) {
    foreach ($r['bad'] as $s) check("{$r['id']} bad", Waf::matchRules([$r], $s) !== [], $s);
    foreach ($r['good'] as $s) check("{$r['id']} good", Waf::matchRules([$r], $s) === [], $s);
}
foreach ($V['clientIp'] as [$r, $x, $tr, $w]) check('clientIp', Ip::client($r, $x, $tr) === $w, $w);
foreach ($V['ipKey'] as [$ip, $w]) check('ipKey', Ip::key($ip) === $w, $ip);
foreach ($V['blockedIp'] as [$ip, $w]) check('blockedIp', Ip::isBlocked($ip, $cfg('G10')['blockedCidrs']) === $w, $ip);

$req = static fn(string $u) => ['method' => 'GET', 'url' => $u, 'headers' => ['host' => 'example.com'], 'remoteAddr' => '198.51.100.7'];
$g = $make();
for ($i = 0; $i < 10; $i++) $d = $g->evaluateRequest($req('/login'));
check('한도 이내', $d['action'] === 'allow');
check('한도 초과 429', ($g->evaluateRequest($req('/login'))['status'] ?? 0) === 429);
$g = $make();
$g->evaluateRequest($req('/.env'));
$g->evaluateRequest($req('/.git/HEAD'));
check('격리', ($g->evaluateRequest($req('/'))['reason'] ?? '') === 'quarantined');
$t += 1200;
check('격리 해제', $g->evaluateRequest($req('/'))['action'] === 'allow');
for ($i = 0; $i < 11; $i++) $b = $g->limitAccount('kim@a.test');
check('계정 제한', $b);
$p = ['method' => 'POST', 'headers' => ['host' => 'example.com', 'origin' => 'https://example.com', 'x-csrf-token' => $g->csrfToken('s1')]] + $req('/');
check('CSRF 정상', $g->evaluateBody($p, [], 's1')['action'] === 'allow');
check('CSRF 다른 세션', $g->evaluateBody($p, [], 's2')['action'] === 'deny');

check('Out::html', Out::html('"\'<>&') === '&quot;&apos;&lt;&gt;&amp;');
check('Out::json', !str_contains(Out::json('</script>'), '<'));
foreach (['javascript:x', "java\nscript:x", '//evil.test', '/\\evil'] as $u) check('Out::url', Out::url($u) === '#', $u);
foreach ([['=1+1', '"\'=1+1"'], [' @x', '"\' @x"'], ['-5', '"-5"'], ['a"b', '"a""b"']] as [$in, $w]) check('csvCell', Out::csvCell($in) === $w, $in);
check('대량 할당', Input::pick(['name' => 'a', 'isAdmin' => 1], ['name']) === ['name' => 'a']);
check('대량 할당 중첩 거부', throws(fn() => Input::pick(['name' => ['x']], ['name'])));
$db = new Db(new PDO('sqlite::memory:'));
$db->run('CREATE TABLE u (id INTEGER, name TEXT)');
$db->run('INSERT INTO u VALUES (?, ?)', [1, 'kim']);
check('바인딩', $db->run('SELECT * FROM u WHERE name = ?', ["' OR '1'='1"])->fetchAll() === []);
check('배열 값 거부', throws(fn() => $db->run('SELECT ?', [[1]])));
check('식별자 거부', throws(fn() => Db::ident('id;--', ['id'])));

$dir = sys_get_temp_dir() . '/wg' . bin2hex(random_bytes(6));
mkdir($dir);
$outside = "$dir-outside";
mkdir($outside);
if (PHP_OS_FAMILY === 'Windows') { // 정션은 관리자 권한 없이 만들 수 있다
    exec('mklink /J ' . escapeshellarg(realpath($dir) . '\\link') . ' ' . escapeshellarg(realpath($outside)) . ' 2>&1', $out);
} else {
    symlink($outside, "$dir/link");
}
check('링크 준비', realpath("$dir/link") === realpath($outside), implode(' ', $out ?? []));
foreach (PHP_OS_FAMILY === 'Windows' ? ['.. /x', 'nul', 'a/CON.txt', 'x.'] : [] as $x) check('safeJoin Windows 이름 거부', throws(fn() => Files::safeJoin($dir, $x)), $x);
foreach (['../x', '/etc/passwd', 'link/passwd', "a\0b", 'a\\b', ''] as $x) check('safeJoin 거부', throws(fn() => Files::safeJoin($dir, $x)), $x);
check('safeJoin 허용', Files::safeJoin($dir, 'new/a.txt') === realpath($dir) . '/new/a.txt');
file_put_contents("$dir/f", hex2bin('89504e470d0a1a0a00'));
$up = static fn(string $name) => Files::inspectUpload($cfg('G08'), ['error' => UPLOAD_ERR_OK, 'name' => $name, 'tmp_name' => "$dir/f"]);
check('업로드 정상', $up('a.png')['ok']);
check('업로드 확장자', $up('a.png.php')['reason'] === 'extension');
check('업로드 내용', $up('a.gif')['reason'] === 'magic');

$pub = static fn() => ['8.8.8.8'];
foreach (['http://a.test/', 'https://127.0.0.1/', 'https://0x7f.1/', 'https://2130706433/', 'https://[::1]/', 'https://localhost/', 'https://u:p@a.test/', 'https://a.test:22/', "https://a.test\\@b.test/"] as $u) {
    check('SSRF 거부', throws(fn() => SafeHttp::resolve($cfg('G10'), $u, $pub)), $u);
}
check('SSRF 내부 해석 거부', throws(fn() => SafeHttp::resolve($cfg('G10'), 'https://a.test/', fn() => ['8.8.8.8', '10.0.0.1'])));
check('SSRF 정상', SafeHttp::resolve($cfg('G10'), 'https://a.test/', $pub)['ip'] === '8.8.8.8');

$long = str_repeat('가', 60);
$h = Password::hash($cfg('G11'), $long . 'A');
check('비밀번호 일치', Password::verify($long . 'A', $h));
check('긴 비밀번호 끝자리 구분', !Password::verify($long . 'B', $h));
check('짧은 비밀번호 거부', throws(fn() => Password::hash($cfg('G11'), 'short')));

echo $failed ? "PHP: {$n}개 중 {$failed}개 실패\n" : "PHP: {$n}개 통과\n";
exit($failed ? 1 : 0);
