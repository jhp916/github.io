<?php
declare(strict_types=1);

namespace WebGuard;

final class Session
{
    /** @return string 세션 ID. Guard::protect()에 넘긴다. */
    public static function start(array $cfg): string
    {
        session_name($cfg['cookieName']);
        session_start([
            'use_strict_mode' => 1, 'use_only_cookies' => 1, 'cookie_secure' => 1, 'cookie_httponly' => 1,
            'cookie_samesite' => 'Lax', 'cookie_path' => '/', 'cookie_domain' => '', 'gc_maxlifetime' => $cfg['absoluteSec'],
        ]);
        $now = time();
        $s = $_SESSION['_wg'] ?? null;
        if ($s && ($now - $s['seen'] > $cfg['idleSec'] || $now - $s['born'] > $cfg['absoluteSec'])) {
            $_SESSION = [];
            session_regenerate_id(true);
            $s = null;
        }
        $_SESSION['_wg'] = ['born' => $s['born'] ?? $now, 'seen' => $now];
        return (string) session_id();
    }

    /** 로그인 성공 직후 호출한다(세션 고정 방지). */
    public static function login(int|string $userId): void
    {
        session_regenerate_id(true);
        $_SESSION = ['_wg' => ['born' => time(), 'seen' => time()], 'user_id' => $userId];
    }

    public static function logout(): void
    {
        $_SESSION = [];
        session_regenerate_id(true);
    }
}
