<?php
declare(strict_types=1);

namespace WebGuard;

final class Input
{
    /** 대량 할당 방어: 허용한 필드의 스칼라 값만 꺼낸다. 나머지(isAdmin 등)는 버린다. */
    public static function pick(mixed $body, array $allowed): array
    {
        $out = is_array($body) ? array_intersect_key($body, array_flip($allowed)) : [];
        foreach ($out as $k => $v) {
            if ($v !== null && !is_scalar($v)) {
                throw new \InvalidArgumentException("$k: 단일 값이어야 합니다");
            }
        }
        return $out;
    }
}
