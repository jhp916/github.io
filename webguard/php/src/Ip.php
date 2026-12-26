<?php
declare(strict_types=1);

namespace WebGuard;

final class Ip
{
    /** 바이너리 IP(4 또는 16바이트). 유효하지 않으면 null. */
    public static function bytes(?string $ip): ?string
    {
        return $ip !== null && filter_var($ip, FILTER_VALIDATE_IP) !== false ? (inet_pton($ip) ?: null) : null;
    }

    private static function unmap(?string $b): ?string
    {
        return $b !== null && strlen($b) === 16 && str_starts_with($b, str_repeat("\0", 10) . "\xff\xff") ? substr($b, 12) : $b;
    }

    public static function inCidr(string $bytes, string $cidr): bool
    {
        [$net, $len] = explode('/', $cidr) + [1 => null];
        $n = self::bytes($net);
        if ($n === null || strlen($n) !== strlen($bytes)) {
            return false;
        }
        $bits = $len === null ? strlen($n) * 8 : (int) $len;
        for ($i = 0; $bits > 0; $i++, $bits -= 8) {
            $mask = $bits >= 8 ? 255 : (255 << (8 - $bits)) & 255;
            if ((ord($n[$i]) & $mask) !== (ord($bytes[$i]) & $mask)) {
                return false;
            }
        }
        return true;
    }

    private static function inAny(?string $b, array $cidrs): bool
    {
        return $b !== null && array_filter($cidrs, static fn($c) => self::inCidr($b, $c)) !== [];
    }

    public static function isBlocked(string $ip, array $cidrs): bool
    {
        $b = self::bytes($ip);
        return $b === null || self::inAny($b, $cidrs);
    }

    public static function client(string $remote, ?string $xff, array $trusted): string
    {
        $isTrusted = static fn(string $ip) => self::inAny(self::unmap(self::bytes($ip)), $trusted);
        if ($xff === null || $xff === '' || !$isTrusted($remote)) {
            return $remote;
        }
        $cur = $remote;
        foreach (array_reverse(array_map('trim', explode(',', $xff))) as $hop) {
            if (self::bytes($hop) === null) {
                return $cur;
            }
            $cur = $hop;
            if (!$isTrusted($hop)) {
                return $cur;
            }
        }
        return $cur;
    }

    public static function key(string $ip): string
    {
        $b = self::unmap(self::bytes($ip));
        return $b === null ? 'unknown' : (strlen($b) === 4 ? inet_ntop($b) : bin2hex(substr($b, 0, 8)));
    }
}
