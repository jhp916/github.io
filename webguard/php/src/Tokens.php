<?php
declare(strict_types=1);

namespace WebGuard;

final class Tokens
{
    public static function deriveKey(string $secret, string $purpose): string
    {
        return hash_hmac('sha256', "webguard/$purpose", $secret, true);
    }

    public static function b64(string $b): string
    {
        return rtrim(strtr(base64_encode($b), '+/', '-_'), '=');
    }

    private static function mac(string $key, string $sid, string $nonce, string $exp): string
    {
        return self::b64(hash_hmac('sha256', "$sid|$nonce|$exp", $key, true));
    }

    public static function issue(string $key, string $sid, int $ttl, int $now): string
    {
        $nonce = self::b64(random_bytes(16));
        $exp = (string) ($now + $ttl);
        return "$nonce.$exp." . self::mac($key, $sid, $nonce, $exp);
    }

    public static function verify(string $key, string $sid, mixed $token, int $now): bool
    {
        if (!is_string($token) || !preg_match('/^([\w-]{22})\.(\d{1,12})\.([\w-]{43})$/D', $token, $m) || (int) $m[2] < $now) {
            return false;
        }
        return hash_equals(self::mac($key, $sid, $m[1], $m[2]), $m[3]);
    }
}
