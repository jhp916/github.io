// 실행: WEBGUARD_SECRET=$(openssl rand -hex 32) node examples/node/server.mjs
import http from 'node:http';
import { createGuard, html, loadPolicy, readBody } from '../../js/src/index.mjs';

const port = Number(process.env.PORT ?? 3000);
const guard = createGuard({
  policy: loadPolicy(), secret: process.env.WEBGUARD_SECRET, origins: [`http://127.0.0.1:${port}`],
  modes: { G05: process.env.G05 ?? 'monitor' }, onEvent: (e) => console.log(JSON.stringify(e)),
});
const before = guard.request(), after = guard.body();

http.createServer((req, res) => before(req, res, async () => {
  try { req.body = await readBody(req, 1048576); } catch (e) { res.writeHead(e.status ?? 400).end(); return; }
  after(req, res, () => {
    const q = new URL(req.url, 'http://x').searchParams.get('q') ?? '';
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(String(html`<!doctype html><title>WebGuard</title><p>검색어: ${q}</p><script nonce="${req.guardNonce}">document.title += ' OK'</script>`));
  });
})).listen(port, '127.0.0.1');
