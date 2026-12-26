<?php
declare(strict_types=1);

namespace WebGuard;

final class Waf
{
    private const NAMED = ['lt' => '<', 'gt' => '>', 'quot' => '"', 'apos' => "'", 'amp' => '&', 'colon' => ':', 'lpar' => '(', 'rpar' => ')', 'tab' => ' ', 'newline' => ' '];
    private const WIN = 8192;
    private const OVERLAP = 512;

    private static function chr(int $n): string
    {
        return $n > 0 && $n <= 0x10ffff && !($n >= 0xd800 && $n <= 0xdfff) ? mb_chr($n, 'UTF-8') : ' ';
    }

    /** js/src/waf.mjs의 normalize()와 결과가 같아야 한다(tests/vectors.json). */
    public static function normalize(string $s): string
    {
        $s = mb_scrub($s, 'UTF-8');
        for ($i = 0; $i < 3; $i++) {
            $n = mb_scrub(preg_replace_callback('/(?:%[0-9a-f]{2})+/i', static fn($m) => rawurldecode($m[0]), $s), 'UTF-8');
            $n = preg_replace_callback('/&#x([0-9a-f]{1,6});?/i', static fn($m) => self::chr((int) hexdec($m[1])), $n);
            $n = preg_replace_callback('/&#(\d{1,7});?/', static fn($m) => self::chr((int) $m[1]), $n);
            $n = preg_replace_callback('/&(lt|gt|quot|apos|amp|colon|lpar|rpar|tab|newline);/i', static fn($m) => self::NAMED[strtolower($m[1])], $n);
            if ($n === $s) {
                break;
            }
            $s = $n;
        }
        $s = preg_replace(['/\/\*!\d*/', '/\/\*.*?\*\//s'], ' ', str_replace("\0", '', $s)) ?? $s;
        $s = mb_strtolower(str_replace('*/', ' ', $s), 'UTF-8');
        return preg_replace('/[\s\x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+/u', ' ', $s) ?? $s;
    }

    public static function matchRules(array $rules, string $raw): array
    {
        $s = self::normalize($raw);
        $len = mb_strlen($s, 'UTF-8');
        $hits = [];
        for ($i = 0; $i === 0 || $i < $len; $i += self::WIN - self::OVERLAP) {
            $w = mb_substr($s, $i, self::WIN, 'UTF-8');
            foreach ($rules as $r) {
                // false는 PCRE 한도 초과다. 검사하지 못한 입력은 탐지로 처리한다
                if (!isset($hits[$r['id']]) && preg_match('~' . $r['pattern'] . '~iu', $w) !== 0) {
                    $hits[$r['id']] = $r;
                }
            }
        }
        return array_values($hits);
    }

    /** @param list<array{string,string}> $fields */
    public static function inspect(array $cfg, array $fields): array
    {
        $found = [];
        $field = null;
        foreach ($fields as [$name, $value]) {
            $parts = explode('.', $name);
            if (in_array(strtolower((string) end($parts)), $cfg['exemptFields'], true)) {
                continue;
            }
            foreach (self::matchRules($cfg['rules'], $value) as $r) {
                $found[$r['id']] = $r['score'];
                $field ??= $name;
            }
        }
        $score = array_sum($found);
        return ['score' => $score, 'hit' => $score >= $cfg['threshold'], 'rules' => array_keys($found), 'field' => $field];
    }
}
