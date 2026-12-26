<?php
declare(strict_types=1);

namespace WebGuard;

final class Policy
{
    public static function load(?string $file = null): array
    {
        return json_decode((string) file_get_contents($file ?? __DIR__ . '/../../dist/policy.json'), true, 32, JSON_THROW_ON_ERROR);
    }
}
