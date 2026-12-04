// Real pinned client, disposable local HTTP endpoint; no provider credentials.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { observeLinuxTunnelHealth } from '../../dist/platform/linux/tunnel-lifecycle.js';

test('official tunnel health exit 2 preserves observed degradation and exit 0 preserves readiness', { timeout: 30000 }, async () => {
  const binary = process.env.JDC_T011_OFFICIAL_TUNNEL_BIN;
  assert.ok(binary && path.isAbsolute(binary), 'verified pinned official client required');
  assert.match(execFileSync(binary, ['--version'], { encoding: 'utf8', timeout: 5000 }),
    /^0\.0\.21\+714f2d67844b660af25754f1d19b0360b346b13b/);
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-official-health-'));
  let poll = 0;
  const requests = [];
  const server = createServer((req, res) => {
    requests.push(req.url);
    if (req.url === '/healthz' || req.url === '/readyz') {
      res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok');
    } else if (req.url === '/metrics') {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
        .end('commands_poll_last_successful_timestamp_seconds ' + poll + '\n');
    } else {
      res.writeHead(404).end();
    }
  });
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const urlFile = path.join(dir, 'health.url');
    await writeFile(urlFile, 'http://127.0.0.1:' + server.address().port + '/\n', { mode: 0o600 });
    assert.deepEqual(await observeLinuxTunnelHealth(binary, urlFile), { healthy: false, controlPlanePoll: false });
    assert.deepEqual(new Set(requests), new Set(['/healthz', '/readyz', '/metrics']));
    requests.length = 0;
    poll = Math.floor(Date.now() / 1000);
    assert.deepEqual(await observeLinuxTunnelHealth(binary, urlFile), { healthy: true, controlPlanePoll: true });
    assert.deepEqual(new Set(requests), new Set(['/healthz', '/readyz', '/metrics']));
  } finally {
    if (server.listening) {
      const closed = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await closed;
    }
    await rm(dir, { recursive: true, force: true });
  }
});
