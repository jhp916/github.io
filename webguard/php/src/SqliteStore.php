<?php
declare(strict_types=1);

namespace WebGuard;

/** PHP-FPM 프로세스들이 공유하는 저장소. 파일은 웹 루트 밖에 둔다. */
final class SqliteStore implements Store
{
    private \PDO $db;

    public function __construct(string $file)
    {
        $this->db = new \PDO("sqlite:$file", options: [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION, \PDO::ATTR_TIMEOUT => 2]);
        if ($file !== ':memory:') {
            @chmod($file, 0600);
            $this->db->exec('PRAGMA journal_mode=WAL');
        }
        $this->db->exec('CREATE TABLE IF NOT EXISTS hits (k TEXT, w INTEGER, n INTEGER NOT NULL, exp INTEGER NOT NULL, PRIMARY KEY (k, w)) WITHOUT ROWID');
    }

    public function add(string $key, int $amount, int $windowSec, int $now): array
    {
        $w = intdiv($now, $windowSec);
        $k = hash('sha256', $key);
        if ($amount > 0) {
            $this->db->prepare('INSERT INTO hits VALUES (?, ?, ?, ?) ON CONFLICT (k, w) DO UPDATE SET n = n + excluded.n')
                ->execute([$k, $w, $amount, ($w + 2) * $windowSec]);
            if (random_int(1, 200) === 1) {
                $this->db->prepare('DELETE FROM hits WHERE exp <= ?')->execute([$now]);
            }
        }
        $q = $this->db->prepare('SELECT w, n FROM hits WHERE k = ? AND w >= ?');
        $q->execute([$k, $w - 1]);
        $n = $q->fetchAll(\PDO::FETCH_KEY_PAIR);
        return [(int) ($n[$w] ?? 0), (int) ($n[$w - 1] ?? 0)];
    }
}
