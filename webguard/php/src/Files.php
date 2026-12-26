<?php
declare(strict_types=1);

namespace WebGuard;

final class Files
{
    /** @param array $file $_FILES의 항목 하나(단일 파일) */
    public static function inspectUpload(array $cfg, array $file): array
    {
        $no = static fn(string $r) => ['ok' => false, 'reason' => $r];
        if (($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_string($file['name'] ?? null)) {
            return $no('upload-error');
        }
        $ext = preg_match('/\.([a-z0-9]{1,8})$/iD', $file['name'], $m) ? strtolower($m[1]) : '';
        if (!isset($cfg['types'][$ext])) {
            return $no('extension');
        }
        $size = filesize($file['tmp_name']);
        if (!$size || $size > $cfg['maxBytes']) {
            return $no('size');
        }
        $head = (string) file_get_contents($file['tmp_name'], false, null, 0, 64);
        foreach ($cfg['types'][$ext]['magic'] as [$off, $hex]) {
            if (bin2hex(substr($head, $off, intdiv(strlen($hex), 2))) !== $hex) {
                return $no('magic');
            }
        }
        return ['ok' => true, 'mime' => $cfg['types'][$ext]['mime'], 'storedName' => bin2hex(random_bytes(16)) . ".$ext"];
    }

    /** 검증 후 웹 루트 밖 디렉터리로 옮긴다. */
    public static function store(array $cfg, array $file, string $dir): array
    {
        $r = self::inspectUpload($cfg, $file);
        if ($r['ok'] && !move_uploaded_file($file['tmp_name'], $dir . '/' . $r['storedName'])) {
            return ['ok' => false, 'reason' => 'move'];
        }
        return $r;
    }

    public static function safeJoin(string $base, mixed $user, int $max = 1024): string
    {
        $root = realpath($base);
        if ($root === false || !is_string($user) || $user === '' || strlen($user) > $max || preg_match('/[\x00-\x1f\x7f\\\\:]/', $user)
            || $user[0] === '/' || in_array('..', explode('/', $user), true)) {
            throw new \InvalidArgumentException('허용되지 않은 경로');
        }
        // Windows는 이름 끝의 점·공백을 무시하고(".. " → ".."), CON·NUL 등을 장치로 연다
        if (DIRECTORY_SEPARATOR === '\\' && preg_grep('/[. ]$|^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i', explode('/', $user))) {
            throw new \InvalidArgumentException('허용되지 않은 경로');
        }
        $p = $full = "$root/$user";
        while (!file_exists($p)) {
            $p = dirname($p);
        }
        $real = realpath($p);
        if ($real === false || ($real !== $root && !str_starts_with($real, rtrim($root, '/\\') . DIRECTORY_SEPARATOR))) {
            throw new \InvalidArgumentException('허용되지 않은 경로');
        }
        return $full;
    }
}
