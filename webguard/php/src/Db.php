<?php
declare(strict_types=1);

namespace WebGuard;

final class Db
{
    public function __construct(private readonly \PDO $pdo)
    {
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        if ($pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) !== 'sqlite') {
            $pdo->setAttribute(\PDO::ATTR_EMULATE_PREPARES, false);
        }
    }

    public function run(string $sql, array $params = []): \PDOStatement
    {
        foreach ($params as $p) {
            if ($p !== null && !is_scalar($p)) {
                throw new \InvalidArgumentException('SQL 값은 스칼라여야 합니다');
            }
        }
        $s = $this->pdo->prepare($sql);
        $s->execute($params);
        return $s;
    }

    /** 테이블·컬럼 이름은 개발자가 준 허용 목록에서만 고른다. */
    public static function ident(mixed $name, array $allowed): string
    {
        if (!is_string($name) || !in_array($name, $allowed, true) || !preg_match('/^[A-Za-z_]\w{0,62}$/D', $name)) {
            throw new \InvalidArgumentException('허용되지 않은 식별자');
        }
        return $name;
    }
}
