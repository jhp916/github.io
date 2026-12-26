<?php
declare(strict_types=1);

namespace WebGuard;

final class Guard
{
    private array $origins = [];
    private array $hosts = [];
    private string $csrfKey;
    private ?string $nonce = null;
    private mixed $json = null;
    private readonly \Closure $clock;

    /**
     * @param list<string> $origins 예: ['https://example.com']
     * @param array<string,string> $modes 예: ['G05' => 'enforce']
     * @param ?\Closure(array):void $onEvent
     */
    public function __construct(
        private readonly array $policy,
        private readonly string $secret,
        array $origins,
        private readonly Store $store,
        private readonly array $trustedProxies = [],
        private readonly array $modes = [],
        private readonly ?\Closure $onEvent = null,
        ?\Closure $clock = null,
    ) {
        if (strlen($secret) < 32) {
            throw new \InvalidArgumentException('secret은 32바이트 이상이어야 합니다');
        }
        foreach ($origins as $o) {
            $u = parse_url(strtolower($o));
            if (!isset($u['scheme'], $u['host'])) {
                throw new \InvalidArgumentException("origins 형식 오류: $o");
            }
            $port = isset($u['port']) && $u['port'] !== ['http' => 80, 'https' => 443][$u['scheme']] ? ":{$u['port']}" : '';
            $this->hosts[] = $u['host'] . $port;
            $this->origins[] = "{$u['scheme']}://{$u['host']}$port";
        }
        if (!$this->origins) {
            throw new \InvalidArgumentException('origins가 필요합니다');
        }
        foreach ($modes as $id => $m) {
            if (!preg_match('/^G(0[1-5]|13)$/D', $id) || !in_array($m, ['enforce', 'monitor', 'off'], true)) {
                throw new \InvalidArgumentException("modes 설정 오류: $id=$m");
            }
        }
        $this->csrfKey = Tokens::deriveKey($secret, 'csrf');
        $this->clock = $clock ?? time(...);
    }

    private function cfg(string $id): array
    {
        return $this->policy['guards'][$id]['config'];
    }

    private function mode(string $id): string
    {
        return $this->modes[$id] ?? $this->policy['guards'][$id]['mode'];
    }

    private function estimate(string $key, int $amount, int $win): float
    {
        $now = ($this->clock)();
        [$cur, $prev] = $this->store->add($key, $amount, $win, $now);
        return $prev * (1 - ($now % $win) / $win) + $cur;
    }

    private function suspicious(string $ipKey, int $amount): bool
    {
        $c = $this->cfg('G13');
        return $this->estimate("agent:$ipKey", $amount, $c['windowSec']) >= $c['quarantineScore'];
    }

    private static function under(string $path, array $prefixes): bool
    {
        foreach ($prefixes as $p) {
            if ($path === $p || str_starts_with($path, "$p/")) {
                return true;
            }
        }
        return false;
    }

    private function hasBanned(array $keys): bool
    {
        $banned = $this->cfg('G03')['bannedKeys'];
        foreach ($keys as $k) {
            if (array_intersect(preg_split('/[.\[\]]/', (string) $k), $banned)) {
                return true;
            }
        }
        return false;
    }

    private function run(array $req, array $checks): array
    {
        $h = $req['headers'];
        $ip = Ip::client($req['remoteAddr'], $h['x-forwarded-for'] ?? null, $this->trustedProxies);
        $key = Ip::key($ip);
        $cross = ($h['sec-fetch-site'] ?? '') === 'cross-site';
        $events = [];
        $emit = function (string $action, string $guard, string $reason, array $extra = []) use (&$events, $ip, $req): void {
            $e = ['action' => $action, 'guard' => $guard, 'reason' => $reason, 'ip' => $ip, 'method' => $req['method'],
                'path' => mb_strcut(mb_scrub(explode('?', $req['url'])[0]), 0, 256)] + $extra;
            $events[] = $e;
            if ($this->onEvent) {
                ($this->onEvent)($e);
            }
        };
        foreach ($checks as [$id, $fn]) {
            if ($this->mode($id) === 'off' || !($r = $fn($key, $cross))) {
                continue;
            }
            $enforce = $this->mode($id) === 'enforce';
            $emit($enforce ? 'deny' : 'monitor', $id, $r['reason'], array_diff_key($r, array_flip(['status', 'reason', 'signal', 'headers'])));
            if (!$enforce) {
                continue;
            }
            if (isset($r['signal']) && $this->mode('G13') !== 'off' && !$cross && $this->suspicious($key, $this->cfg('G13')['scores'][$r['signal']])) {
                $emit($this->mode('G13') === 'enforce' ? 'quarantine' : 'monitor', 'G13', "threshold:{$r['signal']}");
            }
            return ['action' => 'deny', 'status' => $r['status'], 'guard' => $id, 'reason' => $r['reason'], 'headers' => $r['headers'] ?? [], 'events' => $events];
        }
        return ['action' => 'allow', 'events' => $events];
    }

    /** @param array{method:string,url:string,headers:array<string,string>,remoteAddr:string} $req 헤더 키는 소문자 */
    public function evaluateRequest(array $req): array
    {
        $h = $req['headers'];
        [$rawPath, $rawQuery] = explode('?', $req['url'], 2) + [1 => ''];
        $path = preg_match('/%(?![0-9a-f]{2})/i', $rawPath) ? null : rawurldecode($rawPath);
        if ($path !== null && !mb_check_encoding($path, 'UTF-8')) {
            $path = null;
        }
        $canon = $path === null ? '' : preg_replace(['~/+~', '~(.)/$~'], ['/', '$1'], mb_strtolower($path));
        $query = [];
        foreach ($rawQuery === '' ? [] : array_filter(explode('&', $rawQuery), 'strlen') as $pair) {
            [$k, $v] = explode('=', $pair, 2) + [1 => ''];
            $query[] = [mb_scrub(urldecode($k)), mb_scrub(urldecode($v))];
        }
        return $this->run($req, [
            ['G13', function (string $key, bool $cross) use ($h, $canon): ?array {
                if ($this->suspicious($key, 0)) {
                    return ['status' => 403, 'reason' => 'quarantined'];
                }
                if ($cross) {
                    return null;
                }
                $c = $this->cfg('G13');
                if (self::under($canon, $c['traps'])) {
                    return ['status' => 404, 'reason' => 'trap', 'signal' => 'trap'];
                }
                $ua = strtolower($h['user-agent'] ?? '');
                foreach ($c['tools'] as $t) {
                    if (str_contains($ua, $t)) {
                        return ['status' => 403, 'reason' => 'tool', 'signal' => 'tool', 'tool' => $t];
                    }
                }
                return null;
            }],
            ['G02', function (string $key) use ($canon): ?array {
                $c = $this->cfg('G02');
                $rule = ['name' => 'default'] + $c['default'];
                foreach ($c['rules'] as $r) {
                    if (self::under($canon, $r['prefixes'])) {
                        $rule = $r;
                        break;
                    }
                }
                if ($this->estimate("rate:{$rule['name']}:$key", 1, $rule['windowSec']) <= $rule['limit']) {
                    return null;
                }
                $retry = $rule['windowSec'] - ($this->clock)() % $rule['windowSec'];
                return ['status' => 429, 'reason' => "rate:{$rule['name']}", 'headers' => ['Retry-After' => (string) $retry]];
            }],
            ['G03', fn(): ?array => $this->shape($req, $path, $query)],
            ['G04', function () use ($req, $h): ?array {
                if (in_array($req['method'], $this->cfg('G04')['safeMethods'], true)) {
                    return null;
                }
                $ok = match (true) {
                    isset($h['origin']) => in_array(strtolower($h['origin']), $this->origins, true),
                    isset($h['sec-fetch-site']) => in_array($h['sec-fetch-site'], ['same-origin', 'none'], true),
                    default => ($h['cookie'] ?? '') === '',
                };
                return $ok ? null : ['status' => 403, 'reason' => 'origin'];
            }],
            ['G05', function () use ($h, $path, $query): ?array {
                $c = $this->cfg('G05');
                $fields = [['path', $path ?? '']];
                foreach ($query as [$k, $v]) {
                    array_push($fields, [$k, $k], [$k, $v]);
                }
                foreach ($c['headers'] as $n) {
                    if (($h[$n] ?? '') !== '') {
                        $fields[] = [$n, $h[$n]];
                    }
                }
                return $this->signature($c, $fields);
            }],
        ]);
    }

    private function signature(array $c, array $fields): ?array
    {
        $r = Waf::inspect($c, $fields);
        return $r['hit'] ? ['status' => 403, 'reason' => 'signature', 'signal' => 'signature', 'rules' => $r['rules'], 'field' => $r['field']] : null;
    }

    private function shape(array $req, ?string $path, array $query): ?array
    {
        $c = $this->cfg('G03');
        $h = $req['headers'];
        $no = static fn(int $status, string $reason, array $x = []) => ['status' => $status, 'reason' => $reason] + $x;
        if (!in_array($req['method'], $c['methods'], true)) {
            return $no(405, 'method');
        }
        if (!in_array(strtolower($h['host'] ?? ''), $this->hosts, true)) {
            return $no(421, 'host');
        }
        if (!str_starts_with($req['url'], '/')) {
            return $no(400, 'url-form');
        }
        if (strlen($req['url']) > $c['maxUrlLength']) {
            return $no(414, 'url-length');
        }
        if ($path === null || preg_match('/[\x00-\x1f\x7f]/', $path)) {
            return $no(400, 'path-encoding');
        }
        if (in_array('..', preg_split('~[/\\\\]~', $path), true)) {
            return $no(400, 'path-traversal', ['signal' => 'shape']);
        }
        if (count($query) > $c['maxFields']) {
            return $no(400, 'too-many-fields');
        }
        if ($this->hasBanned(array_column($query, 0))) {
            return $no(400, 'banned-key', ['signal' => 'shape']);
        }
        $len = $h['content-length'] ?? null;
        $te = $h['transfer-encoding'] ?? null;
        if ($len !== null && $te !== null) {
            return $no(400, 'ambiguous-length');
        }
        if ($len !== null && !preg_match('/^\d{1,15}$/D', $len)) {
            return $no(400, 'content-length');
        }
        if ($te !== null || (int) $len > 0) {
            $type = strtolower(trim(explode(';', $h['content-type'] ?? '')[0]));
            if (!in_array($type, $c['contentTypes'], true)) {
                return $no(415, 'content-type');
            }
            if ((int) $len > ($type === 'multipart/form-data' ? $c['maxMultipartBytes'] : $c['maxBodyBytes'])) {
                return $no(413, 'body-size');
            }
        }
        return null;
    }

    public function evaluateBody(array $req, mixed $body, ?string $sessionId = null): array
    {
        $c3 = $this->cfg('G03');
        $fields = $keys = [];
        $ok = true;
        $stack = [[$body ?? [], '', 0]];
        while ($stack && $ok) {
            [$v, $name, $depth] = array_pop($stack);
            if ($depth > $c3['maxDepth']) {
                $ok = false;
            } elseif (is_array($v)) {
                foreach ($v as $k => $x) {
                    $keys[] = (string) $k;
                    if (count($keys) > $c3['maxFields']) {
                        $ok = false;
                        break;
                    }
                    $stack[] = [$x, $name === '' ? (string) $k : "$name.$k", $depth + 1];
                }
            } elseif ($v !== null) {
                $fields[] = [$name, is_bool($v) ? ($v ? 'true' : 'false') : (string) $v];
            }
        }
        return $this->run($req, [
            ['G03', fn(): ?array => !$ok ? ['status' => 400, 'reason' => 'body-structure']
                : ($this->hasBanned($keys) ? ['status' => 400, 'reason' => 'banned-key', 'signal' => 'shape'] : null)],
            ['G04', function () use ($req, $body, $sessionId): ?array {
                $c = $this->cfg('G04');
                if ($sessionId === null || $sessionId === '' || in_array($req['method'], $c['safeMethods'], true)) {
                    return null;
                }
                $token = $req['headers'][$c['header']] ?? (is_array($body) ? $body[$c['field']] ?? null : null);
                return Tokens::verify($this->csrfKey, $sessionId, $token, ($this->clock)()) ? null : ['status' => 403, 'reason' => 'csrf-token'];
            }],
            ['G05', function () use ($fields): ?array {
                $all = [];
                foreach ($fields as [$k, $v]) {
                    array_push($all, [$k, $k], [$k, $v]);
                }
                return $this->signature($this->cfg('G05'), $all);
            }],
        ]);
    }

    /** 모든 진입점의 맨 앞에서 호출한다. 거부하면 응답을 보내고 종료한다. */
    public function protect(?string $sessionId = null): void
    {
        try {
            $this->sendHeaders();
            $req = self::fromGlobals();
            $d = $this->evaluateRequest($req);
            if ($d['action'] === 'allow') {
                $body = $_POST;
                if (str_starts_with(strtolower($req['headers']['content-type'] ?? ''), 'application/json')) {
                    $max = $this->cfg('G03')['maxBodyBytes'];
                    $raw = (string) file_get_contents('php://input', false, null, 0, $max + 1);
                    if (strlen($raw) > $max) {
                        $this->reject(['status' => 413]);
                    }
                    $body = $raw === '' ? [] : json_decode($raw, true, 64);
                    if ($raw !== '' && json_last_error() !== JSON_ERROR_NONE) {
                        $this->reject(['status' => 400]);
                    }
                    $this->json = $body;
                }
                $d = $this->evaluateBody($req, $body, $sessionId);
            }
        } catch (\Throwable $e) {
            error_log('[webguard] ' . get_class($e) . ': ' . $e->getMessage());
            $d = ['action' => 'deny', 'status' => 503];
        }
        if ($d['action'] === 'deny') {
            $this->reject($d);
        }
    }

    private function reject(array $d): never
    {
        http_response_code($d['status']);
        foreach ($d['headers'] ?? [] as $k => $v) {
            header("$k: $v");
        }
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => 'request_rejected', 'id' => bin2hex(random_bytes(8))]);
        exit;
    }

    private function sendHeaders(): void
    {
        header_remove('X-Powered-By');
        if ($this->mode('G01') === 'off') {
            return;
        }
        foreach ($this->cfg('G01')['headers'] as $k => $v) {
            $name = $this->mode('G01') === 'monitor' && $k === 'Content-Security-Policy' ? "$k-Report-Only" : $k;
            header("$name: " . str_replace('{nonce}', $this->nonce(), $v));
        }
    }

    private static function fromGlobals(): array
    {
        $h = [];
        foreach ($_SERVER as $k => $v) {
            if (str_starts_with($k, 'HTTP_')) {
                $h[strtolower(strtr(substr($k, 5), '_', '-'))] = (string) $v;
            }
        }
        foreach (['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length'] as $k => $n) {
            if (($_SERVER[$k] ?? '') !== '') {
                $h[$n] = (string) $_SERVER[$k];
            }
        }
        return ['method' => $_SERVER['REQUEST_METHOD'], 'url' => $_SERVER['REQUEST_URI'], 'headers' => $h, 'remoteAddr' => $_SERVER['REMOTE_ADDR']];
    }

    public function nonce(): string
    {
        return $this->nonce ??= base64_encode(random_bytes(16));
    }

    /** protect()가 검증한 JSON 본문 */
    public function json(): mixed
    {
        return $this->json;
    }

    public function csrfToken(string $sessionId): string
    {
        return Tokens::issue($this->csrfKey, $sessionId, $this->cfg('G04')['ttlSec'], ($this->clock)());
    }

    /** 계정 단위 제한. 막아야 하면 true. */
    public function limitAccount(string $account): bool
    {
        $c = $this->cfg('G02')['account'];
        $id = bin2hex(Tokens::deriveKey($this->secret, 'account:' . mb_strtolower(trim($account))));
        return $this->estimate("account:$id", 1, $c['windowSec']) > $c['limit'];
    }
}
