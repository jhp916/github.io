<?php
declare(strict_types=1);

namespace WebGuard;

/** js/src/audit.mjs와 같은 형식의 HMAC 체인 로그. flock으로 여러 프로세스의 쓰기를 직렬화한다. */
final class Audit
{
    private string $key;

    public function __construct(private readonly array $cfg, private readonly string $file, string $secret)
    {
        $this->key = Tokens::deriveKey($secret, 'audit');
    }

    private function redact(mixed $v, int $depth = 0): mixed
    {
        if (is_string($v)) {
            return mb_strlen($v) > $this->cfg['maxValueLength'] ? mb_substr($v, 0, $this->cfg['maxValueLength']) . '…' : $v;
        }
        if (!is_array($v)) {
            return $v;
        }
        if ($depth > 5) {
            return '[depth]';
        }
        $out = [];
        foreach ($v as $k => $x) {
            $hide = array_filter($this->cfg['redactKeys'], static fn($r) => is_string($k) && str_contains(strtolower($k), $r));
            $out[$k] = $hide ? '[redacted]' : $this->redact($x, $depth + 1);
        }
        return $out;
    }

    public function __invoke(array $event): void
    {
        $json = json_encode($this->redact(['ts' => gmdate('Y-m-d\TH:i:s\Z')] + $event), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        $f = fopen($this->file, 'c+b') ?: throw new \RuntimeException('감사 로그를 열 수 없습니다');
        try {
            flock($f, LOCK_EX);
            chmod($this->file, 0600);
            fseek($f, 0, SEEK_END);
            $size = (int) ftell($f);
            fseek($f, max(0, $size - 65536));
            $lines = explode("\n", rtrim((string) stream_get_contents($f)));
            $prev = $size ? substr((string) end($lines), 0, 64) : str_repeat('0', 64);
            fseek($f, 0, SEEK_END);
            fwrite($f, hash_hmac('sha256', "$prev\n$json", $this->key) . " $json\n");
        } finally {
            fclose($f);
        }
    }
}
