<?php
declare(strict_types=1);

namespace WebGuard;

final class Password
{
    private static function algo(): string
    {
        return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    }

    /** bcrypt의 72바이트 절단을 피한다. */
    private static function pre(string $pw): string
    {
        return base64_encode(hash('sha384', $pw, true));
    }

    public static function hash(array $cfg, string $pw): string
    {
        $n = mb_strlen($pw);
        if ($n < $cfg['minLength'] || $n > $cfg['maxLength']) {
            throw new \InvalidArgumentException("비밀번호는 {$cfg['minLength']}~{$cfg['maxLength']}자여야 합니다");
        }
        return password_hash(self::pre($pw), self::algo());
    }

    /** 계정이 없을 때도 $stored=null로 호출하면 계정 존재 여부가 응답 시간으로 드러나지 않는다. */
    public static function verify(string $pw, ?string $stored): bool
    {
        if ($stored === null) {
            password_hash(self::pre($pw), self::algo());
            return false;
        }
        return password_verify(self::pre($pw), $stored);
    }

    public static function needsRehash(string $stored): bool
    {
        return password_needs_rehash($stored, self::algo());
    }
}
