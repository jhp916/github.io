<?php
// 실행: WEBGUARD_SECRET=$(openssl rand -hex 32) php -S 127.0.0.1:8000 examples/php/index.php
declare(strict_types=1);
require __DIR__ . '/../../php/autoload.php';

use WebGuard\{Guard, Out, Policy, SqliteStore};

$guard = new Guard(
    Policy::load(),
    (string) getenv('WEBGUARD_SECRET'),
    ['http://127.0.0.1:' . (getenv('PORT') ?: '8000')],
    new SqliteStore(getenv('WEBGUARD_DB') ?: sys_get_temp_dir() . '/webguard-demo.sqlite'), // 운영에서는 웹 루트 밖 전용 디렉터리
);
$guard->protect();
?>
<!doctype html><title>WebGuard</title>
<p>검색어: <?= Out::html($_GET['q'] ?? '') ?></p>
<script nonce="<?= Out::html($guard->nonce()) ?>">document.title += ' OK'</script>
