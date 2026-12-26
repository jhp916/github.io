<?php
declare(strict_types=1);
spl_autoload_register(static function (string $c): void {
    if (str_starts_with($c, 'WebGuard\\') && preg_match('/^WebGuard\\\\(\w+)$/', $c, $m) && is_file($f = __DIR__ . "/src/{$m[1]}.php")) {
        require $f;
    }
});
