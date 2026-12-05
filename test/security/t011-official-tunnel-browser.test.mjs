import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { connect } from 'node:net';
import { startScopedInteractionMcpHttpsEndpoint } from '../../dist/server.js';
import { withOfficialTunnelSdk } from './support/t011-official-tunnel-read.mjs';

test('official tunnel owns the browser session and terminal revocation closes its endpoint', { timeout: 90000 }, async () => {
  const host = createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>RDC fixture</title><label for="input">Fixture input</label><input id="input"><button onclick="document.querySelector(\'#out\').textContent=document.querySelector(\'#input\').value">Fixture submit</button><output id="out">initial</output>');
  });
  host.listen(0, '127.0.0.1');
  await once(host, 'listening');
  const origin = 'http://127.0.0.1:' + host.address().port;
  const grant = new AbortController();
  let owner;
  try {
    const channel = process.env.JDC_BROWSER_ACCEPTANCE_CHANNEL;
    assert.ok(channel === undefined || channel === 'chrome' || channel === 'msedge');
    await withOfficialTunnelSdk(process.env.JDC_T011_OFFICIAL_TUNNEL_BIN, async pki => {
      owner = await startScopedInteractionMcpHttpsEndpoint(pki, {
        browser: { origin, channel },
      }, 0, grant.signal);
      return owner;
    }, () => {}, async sdk => {
      assert.deepEqual((await sdk.listTools()).tools.map(tool => tool.name).sort(),
        ['browser_inspect', 'browser_interact', 'browser_navigate']);
      const call = (name, args) => sdk.callTool({ name, arguments: args });
      assert.equal((await call('browser_navigate', { url: origin })).structuredContent.status, 'applied');
      async function act(name, kind, value) {
        const snapshot = (await call('browser_inspect', {})).structuredContent;
        const element = snapshot.elements.find(e => e.name === name);
        assert.ok(element);
        const args = { snapshotId: snapshot.snapshotId, elementId: element.id, kind, ...(value === undefined ? {} : { value }) };
        assert.equal((await call('browser_interact', args)).structuredContent.status, 'applied');
      }
      await act('Fixture input', 'fill', 'official tunnel');
      await act('Fixture submit', 'click');
      assert.match((await call('browser_inspect', {})).structuredContent.text, /official tunnel/);
      assert.equal((await call('start_process', { command: 'echo fixture' })).isError, true);
      grant.abort();
      await owner.closed;
      assert.equal(owner.close(), owner.closed);
      const socket = connect({ host: '127.0.0.1', port: owner.port });
      try {
        await assert.rejects(once(socket, 'connect', { signal: AbortSignal.timeout(2000) }), { code: 'ECONNREFUSED' });
      } finally { socket.destroy(); }
    });
  } finally {
    grant.abort();
    await owner?.close();
    await new Promise(resolve => host.close(resolve));
  }
});
