// Full-stack acceptance for a disposable foreground window only.
// This uses the test parent's private channel, not an installed issuer.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect } from 'node:net';
import { createIssuedScopedComputerOperation } from '../../dist/handlers/scoped-computer.js';
import { startScopedInteractionMcpHttpsEndpoint } from '../../dist/server.js';
import { withOfficialTunnelSdk } from '../security/support/t011-official-tunnel-read.mjs';

const grant = new AbortController();
const operation = createIssuedScopedComputerOperation(process.stdin, process.stdout, () => {});
let endpoint;
try {
  await withOfficialTunnelSdk(process.env.JDC_T011_OFFICIAL_TUNNEL_BIN, async pki => {
    endpoint = await startScopedInteractionMcpHttpsEndpoint(pki, {
      computer: { execute: operation, close: () => { process.stdin.destroy(); process.stdout.end(); } },
    }, 0, grant.signal);
    return endpoint;
  }, () => {}, async sdk => {
    assert.deepEqual((await sdk.listTools()).tools.map(t => t.name).sort(),
      ['computer_inspect', 'computer_interact']);
    const call = (name, args) => sdk.callTool({ name, arguments: args });
    async function act(name, kind, value, denied = false) {
      const reply = await call('computer_inspect', { action: 'snapshot', includeScreenshot: false });
      assert.ok(!reply.isError);
      const snapshot = reply.structuredContent;
      assert.equal(snapshot.screenshot, null);
      assert.ok(!snapshot.elements.some(e => e.name === 'Foreign fixture button'));
      const element = snapshot.elements.find(e => e.name === name);
      assert.ok(element, name);
      const args = { snapshotId: snapshot.snapshotId, elementId: element.id, kind,
        ...(value === undefined ? {} : { value }) };
      const verdict = await call('computer_interact', args);
      if (denied) assert.equal(verdict.structuredContent.error.code, 'E_COMPUTER_DENIED');
      else {
        assert.equal(verdict.structuredContent.status, 'applied');
        assert.equal((await call('computer_interact', args)).structuredContent.error.code, 'E_COMPUTER_STALE_SNAPSHOT');
      }
    }
    await act('Fixture protected', 'setValue', 'fixture', true);
    await act('Fixture action', 'invoke');
    await act('Fixture text', 'setValue', 'RDC fixture text');
    await act('Fixture toggle', 'toggle');
    await act('Fixture option B', 'select');
    assert.equal((await call('start_process', { command: 'echo fixture' })).isError, true);
    grant.abort();
    await endpoint.closed;
    const socket = connect({ host: '127.0.0.1', port: endpoint.port });
    try {
      await assert.rejects(once(socket, 'connect', { signal: AbortSignal.timeout(2000) }),
        { code: 'ECONNREFUSED' });
    } finally { socket.destroy(); }
  });
  process.exitCode = 0;
} catch (error) {
  process.stderr.write(String(error?.stack ?? error) + '\n');
  process.exitCode = 1;
} finally {
  grant.abort();
  await endpoint?.close().catch(() => {});
  process.stdin.destroy();
  process.stdout.end();
}
