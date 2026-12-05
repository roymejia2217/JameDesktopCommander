// Nonrelease acceptance of the production inherited duplex host adapter.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { connect } from 'node:net';
import { once } from 'node:events';
import { Agent, fetch } from 'undici';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { startInheritedInteractionHost } from '../../dist/security/inherited-interaction-host.js';
import { makeFixturePki, requestFixtureEndpoint } from '../security/support/t011-pinned-mcp-https.mjs';

const root = process.env.JDC_T011_RELAY_PKI;
assert.ok(root);
if (process.argv[2] === '--prepare') {
  await makeFixturePki(root);
  process.exit(0);
}
const read = name => readFile(join(root, name));
const pki = {
  ca: await read('ca.pem'),
  server: { cert: await read('server.pem'), key: await read('server.key') },
  host: { cert: await read('host.pem'), key: await read('host.key') },
};
const grant = new AbortController();
const agent = new Agent({ connect: { ca: pki.ca, ...pki.host } });
const client = new Client({ name: 'rdc-native-relay-acceptance', version: '1' });
let owner;
let verdict = 1;
try {
  const positive = process.argv[2] === '--connect-positive';
  const external = positive || process.argv[2] === '--connect';
  const port = external ? Number(process.argv[3]) : 0;
  if (external) assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
  else owner = await startInheritedInteractionHost(pki, 0, grant.signal);
  const boundPort = owner?.port ?? port;
  // Reject both a valid CA-signed but unpinned client and absent credentials.
  assert.equal(await requestFixtureEndpoint(boundPort, pki.ca, {
    cert: await read('wrong.pem'), key: await read('wrong.key'),
  }), 403);
  await assert.rejects(requestFixtureEndpoint(boundPort, pki.ca));
  await client.connect(new StreamableHTTPClientTransport(
    new URL('https://127.0.0.1:' + boundPort + '/mcp'),
    { fetch: (url, options) => fetch(url, { ...options, dispatcher: agent }) },
  ));
  const tools = await client.listTools();
  assert.deepEqual(tools.tools.map(tool => tool.name).sort(), ['computer_inspect', 'computer_interact']);
  const result = await client.callTool({ name: 'computer_inspect', arguments: { action: 'snapshot' } });
  if (positive) {
    const snapshot = result.structuredContent;
    assert.ok(!result.isError);
    assert.equal(snapshot.foregroundProcessId, Number(process.argv[4]));
    assert.equal(snapshot.screenshot, null);
    const buttons = snapshot.elements.filter(element => element.name === 'RDC SCM acceptance button');
    assert.equal(buttons.length, 1);
    const applied = await client.callTool({ name: 'computer_interact', arguments: {
      snapshotId: snapshot.snapshotId, elementId: buttons[0].id, kind: 'invoke',
    } });
    assert.ok(!applied.isError);
    assert.deepEqual(applied.structuredContent, { status: 'applied' });
    console.log('COMPOSED_SDK_ACTUAL_EFFECT_APPLIED');
  } else {
  assert.equal(result.structuredContent.error.code, 'E_COMPUTER_DENIED');
  const terminal = client.callTool({ name: 'computer_interact',
    arguments: { snapshotId: 'a'.repeat(32), elementId: 'e1', kind: 'invoke' } });
  // The native terminal verdict may close HTTPS before its response arrives.
  await terminal.catch(() => {});
  }
  if (owner) {
    await owner.closed;
    assert.equal(grant.signal.aborted, false);
    const socket = connect({ host: '127.0.0.1', port: owner.port });
    try {
      await assert.rejects(once(socket, 'connect', { signal: AbortSignal.timeout(2000) }),
        { code: 'ECONNREFUSED' });
    } finally { socket.destroy(); }
  }
  verdict = 0;
} catch (error) {
  process.stderr.write(String(error?.stack ?? error) + '\n');
} finally {
  grant.abort();
  await owner?.close();
  await client.close().catch(() => {});
  await agent.destroy();
}
process.exitCode = verdict;
