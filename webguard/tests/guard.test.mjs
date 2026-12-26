import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as wg from '../js/src/index.mjs';
import { clientIp, ipKey, isBlockedIp } from '../js/src/ip.mjs';
import { normalize } from '../js/src/waf.mjs';
import { deriveKey, issueCsrf, verifyCsrf } from '../js/src/tokens.mjs';
import { createGateway } from '../gateway/server.mjs';
import { build, parsePolicy } from '../pipeline/build.mjs';
import { scan, scanText, toMarkdown } from '../pipeline/scan.mjs';

const ROOT = fileURLToPath(new URL('../', import.meta.url)).replaceAll('\\', '/');
const V = JSON.parse(readFileSync(new URL('vectors.json', import.meta.url), 'utf8'));
const policy = wg.loadPolicy(), cfg = (id) => policy.guards[id].config;
const secret = 'x'.repeat(32), T0 = 1_800_000_000;
const make = (o = {}) => wg.createGuard({ policy, secret, origins: ['https://example.com'], clock: () => T0, ...o });
const verdict = (d) => (d.action === 'allow' ? 'allow' : `${d.guard}:${d.reason}`);
// 코드를 표준 입력으로 넘겨 운영체제별 따옴표·문자 인코딩 차이를 피한다
const php = (code) => execFileSync('php', [], { input: `<?php require '${ROOT}php/autoload.php'; ${code}`, encoding: 'utf8' });
const EXT = ['mbstring', 'curl', 'pdo_sqlite'];
const probe = spawnSync('php', [], { input: `<?php echo PHP_VERSION_ID >= 80200 ? implode(',', array_diff(['${EXT.join("','")}'], get_loaded_extensions())) : 'PHP 8.2+';`, encoding: 'utf8' });
const noPhp = probe.error ? 'PHP가 설치되어 있지 않음' : probe.stdout.trim() ? `PHP에 필요한 항목 없음: ${probe.stdout.trim()}` : false;
// CI에서는 PHP 검사를 조용히 건너뛰지 않는다
if (noPhp && process.env.WEBGUARD_REQUIRE_PHP) throw new Error(noPhp);
const needsPhp = { skip: noPhp };
test('PHP 가드 전체 검사', needsPhp, () => {
  const r = spawnSync('php', [`${ROOT}tests/run.php`], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr); assert.match(r.stdout, /^PHP: \d+개 통과/m);
});

for (const c of V.requests) test(`벡터: ${c.name}`, async () => {
  const g = make({ modes: { G05: 'enforce' } });
  let d = await g.evaluateRequest(c.req);
  if (d.action === 'allow' && 'body' in c) d = await g.evaluateBody(c.req, c.body, c.sessionId);
  assert.equal(verdict(d), c.expect);
});

test('정규화 결과가 PHP와 같다', needsPhp, () => {
  const out = JSON.parse(php(`$v=json_decode(file_get_contents('${ROOT}tests/vectors.json'),true)['normalize']; echo json_encode(array_map(fn($s)=>str_replace('?','\u{fffd}',WebGuard\\Waf::normalize($s)),$v));`));
  assert.deepEqual(V.normalize.map(normalize), out);
});
test('IP 처리', () => {
  for (const [r, x, t, want] of V.clientIp) assert.equal(clientIp(r, x, t), want);
  for (const [ip, want] of V.ipKey) assert.equal(ipKey(ip), want);
  for (const [ip, want] of V.blockedIp) assert.equal(isBlockedIp(ip, cfg('G10').blockedCidrs), want, ip);
});

const req = (url = '/', o = {}) => ({ method: 'GET', url, headers: { host: 'example.com', ...o }, remoteAddr: '198.51.100.7' });
test('속도 제한: 한도 초과 시 429, 창이 지나면 해제', async () => {
  let t = T0; const g = make({ clock: () => t });
  for (let i = 0; i < 10; i++) assert.equal((await g.evaluateRequest(req('/login'))).action, 'allow');
  const d = await g.evaluateRequest(req('/LOGIN/'));
  assert.equal(d.status, 429); assert.ok(Number(d.headers['Retry-After']) > 0);
  assert.equal((await g.evaluateRequest(req('/'))).action, 'allow');
  t += 120; assert.equal((await g.evaluateRequest(req('/login'))).action, 'allow');
});
test('공격 에이전트: 행동 누적으로 격리되고 시간이 지나면 풀린다', async () => {
  let t = T0; const seen = [], g = make({ clock: () => t, onEvent: (e) => seen.push(e.action) });
  await g.evaluateRequest(req('/.env'));
  assert.equal((await g.evaluateRequest(req('/'))).action, 'allow', '한 번으로는 격리하지 않는다');
  await g.evaluateRequest(req('/.git/config'));
  assert.ok(seen.includes('quarantine'));
  assert.equal((await g.evaluateRequest(req('/'))).reason, 'quarantined');
  assert.equal((await g.evaluateRequest({ ...req('/'), remoteAddr: '198.51.100.8' })).action, 'allow');
  t += 1200; assert.equal((await g.evaluateRequest(req('/'))).action, 'allow');
});
test('cross-site 요청으로 피해자를 격리시킬 수 없다', async () => {
  const g = make();
  for (let i = 0; i < 9; i++) await g.evaluateRequest(req('/x/%2e%2e/%2e%2e/y', { 'sec-fetch-site': 'cross-site' }));
  assert.equal((await g.evaluateRequest(req('/'))).action, 'allow');
});
test('monitor는 기록만 하고 격리 점수도 더하지 않는다', async () => {
  const g = make();
  for (let i = 0; i < 9; i++) {
    const d = await g.evaluateRequest(req('/?q=%3Cscript%3E'));
    assert.equal(d.action, 'allow'); assert.equal(d.events[0].action, 'monitor');
    assert.ok(!JSON.stringify(d.events).includes('<script'), '입력값은 기록하지 않는다');
  }
});
test('계정 단위 제한', async () => {
  const g = make(); let blocked;
  for (let i = 0; i < 11; i++) blocked = await g.limitAccount(i % 2 ? 'Kim@a.test ' : 'kim@a.test');
  assert.equal(blocked, true); assert.equal(await g.limitAccount('lee@a.test'), false);
});
test('저장소 장애 시 거부한다', async () => {
  const g = make({ store: { add() { throw new Error('down'); } } });
  const res = { h: {}, setHeader(k, v) { this.h[k] = v; }, removeHeader() {}, end(b) { this.b = b; } };
  let passed = false;
  await g.request()({ method: 'GET', url: '/', headers: { host: 'example.com' }, socket: { remoteAddress: '1.1.1.1' } }, res, () => { passed = true; });
  assert.equal(passed, false); assert.equal(res.statusCode, 503); assert.ok(!res.b.includes('down'));
});
test('잘못된 설정은 시작할 때 실패한다', () => {
  assert.throws(() => make({ secret: 'short' })); assert.throws(() => make({ origins: [] })); assert.throws(() => make({ modes: { G05: 'on' } }));
});

test('CSRF 토큰: 세션·만료·언어 간 호환', needsPhp, () => {
  const k = deriveKey(secret, 'csrf'), tok = issueCsrf(k, 's1', 60, T0);
  assert.ok(verifyCsrf(k, 's1', tok, T0)); assert.ok(!verifyCsrf(k, 's2', tok, T0)); assert.ok(!verifyCsrf(k, 's1', tok, T0 + 61));
  assert.ok(!verifyCsrf(k, 's1', tok.slice(0, -2) + 'AA', T0)); assert.ok(!verifyCsrf(k, 's1', [tok], T0));
  assert.equal(php(`var_export(WebGuard\\Tokens::verify(WebGuard\\Tokens::deriveKey('${secret}','csrf'),'s1','${tok}',${T0}));`).trim(), 'true');
  const p = php(`echo WebGuard\\Tokens::issue(WebGuard\\Tokens::deriveKey('${secret}','csrf'),'s1',60,${T0});`);
  assert.ok(verifyCsrf(k, 's1', p, T0));
});
test('출력 인코딩', () => {
  assert.equal(String(wg.html`<a title="${'"><script>'}">${['<b>', wg.html`<i>${'&'}</i>`]}</a>`), '<a title="&quot;&gt;&lt;script&gt;">&lt;b&gt;<i>&amp;</i></a>');
  assert.ok(!String(wg.jsonForScript({ a: '</script>\u2028' })).match(/[<\u2028]/));
  for (const bad of ['javascript:alert(1)', 'java\nscript:x', '//evil.test', '/\\evil.test', 'data:text/html,x']) assert.equal(wg.safeUrl(bad), '#', bad);
  assert.equal(wg.safeUrl('/a?b=1'), '/a?b=1');
});
test('CSV 수식 무력화와 대량 할당 방어', () => {
  for (const [i, w] of [['=1+1', `"'=1+1"`], [' @x', `"' @x"`], ['-5', '"-5"'], ['a"b', '"a""b"']]) assert.equal(wg.csvCell(i), w);
  assert.deepEqual(wg.pickFields({ name: 'a', isAdmin: 1 }, ['name']), { name: 'a' });
  assert.throws(() => wg.pickFields({ name: { $ne: 1 } }, ['name'])); assert.deepEqual(wg.pickFields(null, ['name']), {});
});
test('SQL 바인딩', () => {
  const q = wg.sql`SELECT * FROM u WHERE id = ${"1' OR 1=1"} ORDER BY ${wg.ident('name', ['name', 'id'])} LIMIT ${5}`;
  assert.equal(q.text, 'SELECT * FROM u WHERE id = $1 ORDER BY name LIMIT $2'); assert.equal(q.sql, 'SELECT * FROM u WHERE id = ? ORDER BY name LIMIT ?');
  assert.deepEqual(q.values, ["1' OR 1=1", 5]);
  assert.throws(() => wg.sql`SELECT ${{ password: 1 }}`); assert.throws(() => wg.ident('id;--', ['id']));
});
test('업로드', () => {
  const png = Buffer.from('89504e470d0a1a0a0000000000000000', 'hex'), f = (name, head = png, size = 100) => wg.inspectUpload(cfg('G08'), { name, size, head });
  assert.match(f('../../a.PNG').storedName, /^[0-9a-f]{32}\.png$/);
  assert.equal(f('a.php').reason, 'extension'); assert.equal(f('a.png.php').reason, 'extension'); assert.equal(f('a.constructor').reason, 'extension');
  assert.equal(f('a.png', Buffer.from('<?php echo 1;    ')).reason, 'magic'); assert.equal(f('a.png', png, 1e9).reason, 'size');
});
test('경로 격리(심볼릭 링크 포함)', () => {
  const d = mkdtempSync(join(tmpdir(), 'wg-')); mkdirSync(join(d, 'base')); mkdirSync(join(d, 'outside')); symlinkSync(join(d, 'outside'), join(d, 'base', 'link'), 'junction'); writeFileSync(join(d, 'base', 'ok.txt'), '');
  const b = join(d, 'base');
  assert.ok(wg.safeJoin(b, 'ok.txt').endsWith(join('base', 'ok.txt'))); assert.ok(wg.safeJoin(b, 'new/dir/f.txt'));
  for (const bad of ['../x', '/etc/passwd', 'a/../../x', 'link/passwd', 'a\\..\\x', 'a\0b', '', 'C:x']) assert.throws(() => wg.safeJoin(b, bad), undefined, bad);
  if (process.platform === 'win32') for (const bad of ['.. /x', 'nul', 'a/CON.txt', 'x.']) assert.throws(() => wg.safeJoin(b, bad), undefined, bad);
});
test('SSRF: 내부 주소와 변형 표기 차단, 공인 주소 고정', async () => {
  const c = cfg('G10'), r = (u, ips = ['8.8.8.8']) => wg.resolvePublic(c, u, async () => ips.map((address) => ({ address, family: 4 })));
  for (const u of ['http://a.test/', 'https://127.0.0.1/', 'https://0x7f.1/', 'https://2130706433/', 'https://[::1]/', 'https://[::ffff:169.254.169.254]/', 'https://u:p@a.test/', 'https://a.test:22/', 'file:///etc/passwd']) await assert.rejects(r(u), undefined, u);
  await assert.rejects(r('https://a.test/', ['8.8.8.8', '10.0.0.1'])); assert.equal((await r('https://a.test/')).address, '8.8.8.8');
});
test('비밀번호와 쿠키', async () => {
  const c = cfg('G11'), h = await wg.hashPassword(c, 'correct horse battery');
  assert.ok(await wg.verifyPassword(c, 'correct horse battery', h)); assert.ok(!(await wg.verifyPassword(c, 'wrong', h))); assert.ok(!(await wg.verifyPassword(c, 'x', null)));
  await assert.rejects(wg.hashPassword(c, 'short'));
  assert.match(wg.sessionCookie(c, wg.newSessionId()), /^__Host-sid=.*Secure; HttpOnly; SameSite=Lax/);
});
test('감사 로그: 변조 탐지, 비밀값 가림, PHP와 이어 쓰기', needsPhp, () => {
  const file = join(mkdtempSync(join(tmpdir(), 'wg-')), 'a.log').replaceAll('\\', '/');
  wg.createAudit(cfg('G12'), { file, secret })({ action: 'deny', reason: 'a\nb', user: { password: 'p@ss' } });
  php(`(new WebGuard\\Audit(WebGuard\\Policy::load()['guards']['G12']['config'],'${file}','${secret}'))(['action'=>'한글','csrfToken'=>'zzz']);`);
  wg.createAudit(cfg('G12'), { file, secret })({ action: 'third' });
  const t = readFileSync(file, 'utf8');
  assert.equal(t.trim().split('\n').length, 3); assert.ok(!/p@ss|zzz/.test(t)); assert.equal(wg.verifyAudit(t, secret), 0);
  assert.equal(wg.verifyAudit(t.replace('한글', '변조'), secret), 2);
  assert.equal(wg.verifyAudit(t.split('\n').filter((_, i) => i !== 1).join('\n'), secret), 2);
});

test('파이프라인: 정책 산출물이 최신이다', () => { for (const [f, c] of Object.entries(build())) assert.equal(readFileSync(ROOT + f, 'utf8'), c, f); });
test('파이프라인: 잘못된 정책을 거부한다', () => {
  const src = readFileSync(`${ROOT}policy/G05-signatures.md`, 'utf8');
  assert.throws(() => parsePolicy('x', src.replace('mode: monitor', 'mode: montior')), /mode/);
  assert.throws(() => parsePolicy('x', src.replace('"threshold"', '"treshold"')), /알 수 없는 키/);
  assert.throws(() => parsePolicy('x', src.replace('student union elections', 'union select')), /오탐/);
});
test('스캐너: 언어별 탐지, 예외 처리에는 사유가 필요하다', () => {
  const rules = (t, e) => scanText(t, e).findings.map((f) => f.rule);
  assert.deepEqual(rules('gets(b);', 'c'), ['c-gets']);
  assert.deepEqual(rules('st.executeQuery("SELECT " + x);', 'java'), ['java-sql-concat']);
  assert.deepEqual(rules('pickle.loads(b)', 'py'), ['py-deserialize']);
  assert.deepEqual(rules('eval(x); // webguard-ignore js-eval', 'js'), ['js-eval']);
  assert.deepEqual(rules('eval(x); // webguard-ignore js-eval -- 빌드 전용', 'js'), []);
  const d = mkdtempSync(join(tmpdir(), 'wg-')); writeFileSync(join(d, 'b.c'), 'gets(b);');
  const r = scan(d); assert.ok(toMarkdown(r, true).includes('메모리 오염')); r.findings[0].file = 'a|b.c'; assert.ok(toMarkdown(r, true).includes('a\\|b.c:1'));
  assert.equal(spawnSync(process.execPath, [`${ROOT}pipeline/scan.mjs`, d, '--out', join(d, 'reports')]).status, 1);
});

const freePort = () => new Promise((ok) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => ok(port)); }); });
const listen = (s) => new Promise((ok) => s.listen(0, '127.0.0.1', () => ok(s.address().port)));
function send(port, { path = '/', method = 'GET', headers = {}, body } = {}) {
  return new Promise((ok, no) => {
    const r = http.request({ host: '127.0.0.1', port, path, method, headers }, (res) => { let b = ''; res.on('data', (c) => (b += c)).on('end', () => ok({ status: res.statusCode, headers: res.headers, body: b })); });
    r.on('error', no); r.end(body);
  });
}
async function e2e(t, cmd, args, env, port) {
  const p = spawn(cmd, args, { env: { ...process.env, ...env, WEBGUARD_SECRET: secret, PORT: String(port) }, stdio: 'ignore' }); t.after(() => p.kill());
  for (let i = 0; ; i++) { try { await send(port); break; } catch (e) { if (i > 50) throw e; await new Promise((r) => setTimeout(r, 100)); } }
  const ok = await send(port, { path: '/?q=' + encodeURIComponent('<script>alert(1)</script>') });
  assert.equal(ok.status, 200); assert.ok(ok.body.includes('&lt;script&gt;alert(1)')); assert.ok(!ok.headers['x-powered-by']);
  const nonce = /'nonce-([^']+)'/.exec(ok.headers['content-security-policy'])[1]; assert.ok(ok.body.includes(`nonce="${nonce}"`));
  const post = (origin, body) => send(port, { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body });
  assert.equal((await post('https://evil.test', '{}')).status, 403);
  assert.equal((await post(`http://127.0.0.1:${port}`, '{"a":1}')).status, 200);
  assert.equal((await post(`http://127.0.0.1:${port}`, '{"a":{"__proto__":1}}')).status, 400);
  assert.equal((await post(`http://127.0.0.1:${port}`, '{bad')).status, 400);
  assert.equal((await send(port, { path: '/.env' })).status, 404); await send(port, { path: '/.git/HEAD' });
  assert.equal((await send(port)).status, 403, '격리됨');
}
test('E2E: Node 서버', async (t) => e2e(t, process.execPath, [`${ROOT}examples/node/server.mjs`], {}, await freePort()));
test('E2E: PHP 서버', needsPhp, async (t) => { const port = await freePort(); await e2e(t, 'php', ['-S', `127.0.0.1:${port}`, `${ROOT}examples/php/index.php`], { WEBGUARD_DB: join(mkdtempSync(join(tmpdir(), 'wg-')), 'r.sqlite') }, port); });

test('E2E: 게이트웨이가 임의 언어 백엔드를 보호한다', async (t) => {
  const seen = [];
  const back = http.createServer((q, s) => { let b = ''; q.on('data', (c) => (b += c)).on('end', () => { seen.push({ url: q.url, headers: q.headers, body: b }); s.setHeader('X-Powered-By', 'Legacy/1.0'); s.end('backend'); }); });
  const events = [], bp = await listen(back);
  const gw = createGateway({ upstream: `http://127.0.0.1:${bp}`, secret, origins: ['https://example.com'], modes: { G05: 'enforce', G13: 'off' }, onEvent: (e) => events.push(e) });
  const port = await listen(gw); t.after(() => { gw.close(); gw.closeAllConnections(); back.close(); back.closeAllConnections(); });
  const h = { host: 'example.com', origin: 'https://example.com' };
  const ok = await send(port, { path: '/a?b=1', headers: { ...h, 'x-forwarded-for': '9.9.9.9', 'x-webguard-nonce': 'fake', x_forwarded_for: '9.9.9.9' } });
  assert.equal(ok.body, 'backend'); assert.ok(!ok.headers['x-powered-by']); assert.equal(ok.headers['x-content-type-options'], 'nosniff'); assert.ok(ok.headers['content-security-policy-report-only']);
  assert.equal(seen[0].headers['x-forwarded-for'], '127.0.0.1'); assert.notEqual(seen[0].headers['x-webguard-nonce'], 'fake'); assert.ok(!seen[0].headers.x_forwarded_for);
  const post = (type, body) => send(port, { method: 'POST', headers: { ...h, 'content-type': type }, body });
  assert.equal((await post('application/json', '{"a": 1}')).status, 200); assert.equal(seen[1].body, '{"a": 1}', '원본 바이트 전달');
  assert.equal((await post('application/x-www-form-urlencoded', 'id=1+union+select+2')).status, 403);
  assert.equal((await post('application/x-www-form-urlencoded', 'a=1&a=1+union+select+2&a=3')).status, 403, '중복 파라미터');
  assert.equal((await post('text/xml', '<x/>')).status, 415);
  const mp = (name, data) => post('multipart/form-data; boundary=B', Buffer.concat([Buffer.from(`--B\r\nContent-Disposition: form-data; name="f"; filename="${name}"\r\nContent-Type: image/png\r\n\r\n`), data, Buffer.from('\r\n--B--\r\n')]));
  const png = Buffer.from('89504e470d0a1a0a00', 'hex');
  assert.equal((await mp('a.png', png)).status, 200); assert.equal((await mp('a.php', png)).status, 415); assert.equal((await mp('a.png', Buffer.from('<?php'))).status, 415);
  assert.equal((await send(port, { method: 'POST', headers: { ...h, 'content-type': 'application/json', 'transfer-encoding': 'chunked' }, body: '"' + 'a'.repeat(1100000) + '"' })).status, 413);
  assert.ok(events.some((e) => e.reason === 'body-size'));
  assert.equal(seen.length, 3, '차단한 요청은 백엔드에 닿지 않는다');
  back.close(); back.closeAllConnections();
  assert.equal((await send(port, { headers: h })).status, 502);
});

test('E2E: 게이트웨이가 헤더를 천천히 보내는 연결을 제때 끊는다', async (t) => {
  const gw = createGateway({ upstream: 'http://127.0.0.1:9', secret, origins: ['https://example.com'], headersTimeoutMs: 500 });
  const port = await listen(gw); t.after(() => { gw.close(); gw.closeAllConnections(); });
  const started = Date.now();
  const reply = await new Promise((ok) => {
    let b = ''; const c = net.connect(port, '127.0.0.1', () => c.write('GET / HTTP/1.1\r\nHost: example.com\r\nX-a: '));
    const timer = setTimeout(() => c.destroy(), 5000);
    c.on('data', (d) => (b += d)).on('error', () => {}).on('close', () => { clearTimeout(timer); ok(b); });
  });
  assert.match(reply, /^HTTP\/1\.1 408 /); assert.ok(Date.now() - started < 4000);
});
