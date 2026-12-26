<?php
declare(strict_types=1);

namespace WebGuard;

final class SafeHttp
{
    /** @return array{host:string,port:int,ip:string} */
    public static function resolve(array $cfg, string $url, ?\Closure $resolver = null): array
    {
        $deny = static fn(string $m) => throw new \RuntimeException("SSRF 차단: $m");
        $u = parse_url($url);
        if (!$u || preg_match('/[\x00-\x20\x7f\\\\]/', $url)) {
            $deny('url');
        }
        $scheme = strtolower($u['scheme'] ?? '');
        if (!in_array($scheme, $cfg['schemes'], true)) {
            $deny('scheme');
        }
        if (isset($u['user']) || isset($u['pass'])) {
            $deny('credentials');
        }
        $port = $u['port'] ?? ($scheme === 'https' ? 443 : 80);
        if (!in_array($port, $cfg['ports'], true)) {
            $deny('port');
        }
        $host = strtolower($u['host'] ?? '');
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ips = [$host];
        } elseif (preg_match('/^(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*$/D', $host)) {
            // 0x7f.1 같은 변형 IP 표기는 이 형식에 맞지 않아 걸러진다
            $ips = $resolver ? $resolver($host) : (gethostbynamel($host) ?: []);
        } else {
            $deny('host');
        }
        foreach ($ips as $ip) {
            if (Ip::isBlocked($ip, $cfg['blockedCidrs'])) {
                $deny('address');
            }
        }
        return $ips ? ['host' => $host, 'port' => $port, 'ip' => $ips[0]] : $deny('address');
    }

    /** 검증한 IP로만 접속한다. 리다이렉트는 따라가지 않는다. */
    public static function get(array $cfg, string $url, array $headers = []): array
    {
        $t = self::resolve($cfg, $url);
        $body = '';
        $c = curl_init($url);
        curl_setopt_array($c, [
            CURLOPT_RESOLVE => ["{$t['host']}:{$t['port']}:{$t['ip']}"],
            CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
            CURLOPT_PROXY => '',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT_MS => $cfg['timeoutMs'],
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_WRITEFUNCTION => static function ($_, string $chunk) use (&$body, $cfg): int {
                $body .= $chunk;
                return strlen($body) > $cfg['maxResponseBytes'] ? -1 : strlen($chunk);
            },
        ]);
        if (curl_exec($c) === false) {
            throw new \RuntimeException('외부 요청 실패: ' . curl_error($c));
        }
        return ['status' => curl_getinfo($c, CURLINFO_RESPONSE_CODE), 'body' => $body];
    }
}
