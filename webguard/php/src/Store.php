<?php
declare(strict_types=1);

namespace WebGuard;

/** 여러 서버라면 같은 인터페이스를 Redis 등으로 구현한다. */
interface Store
{
    /** 현재 창에 더하고 [현재, 직전] 창의 합을 돌려준다. 원자적이어야 한다. */
    public function add(string $key, int $amount, int $windowSec, int $now): array;
}
