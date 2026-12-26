<?php
declare(strict_types=1);

namespace WebGuard;

final class Out
{
    public static function html(mixed $v): string
    {
        return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }

    /** <script nonce> 안에 데이터를 넣을 때 쓴다. */
    public static function json(mixed $v): string
    {
        return json_encode($v, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    }

    /** href/src용. HTML 인코딩까지 마친 값을 돌려준다. */
    public static function url(mixed $v, array $schemes = ['http', 'https', 'mailto']): string
    {
        $s = trim((string) $v);
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $s)) {
            return '#';
        }
        if (preg_match('~^/(?!/)|^[?#]~', $s)) {
            return self::html($s);
        }
        return preg_match('/^([a-z][a-z0-9+.-]*):/i', $s, $m) && in_array(strtolower($m[1]), $schemes, true) ? self::html($s) : '#';
    }

    /** CSV 셀 하나. 스프레드시트가 수식으로 실행하지 않게 문자열로 만든다(숫자는 그대로). */
    public static function csvCell(mixed $v): string
    {
        $s = (string) $v;
        if (preg_match('/^\s*[=+\-@]|^[\t\r\n]/', $s) && !preg_match('/^-?\d+(?:\.\d+)?$/D', $s)) {
            $s = "'$s";
        }
        return '"' . str_replace('"', '""', $s) . '"';
    }
}
