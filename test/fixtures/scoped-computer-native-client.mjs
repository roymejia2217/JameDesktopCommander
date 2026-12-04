// Native acceptance fixture: stdin/stdout are a parent-issued private test
// channel, not the MCP transport or an independently protected runtime.
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createIssuedScopedComputerOperation } from '../../dist/handlers/scoped-computer.js';
import { createManagedJdcServerFactory } from '../../dist/server.js';

const operation = createIssuedScopedComputerOperation(process.stdin, process.stdout, () => {});
const server = createManagedJdcServerFactory({ managedComputer: operation })();
const [a, b] = InMemoryTransport.createLinkedPair();
const client = new Client({ name: 'rdc-native-computer-acceptance', version: '1' });
try {
  await server.connect(a);
  await client.connect(b);
  const tools = (await client.listTools()).tools;
  assert.ok(tools.some(tool => tool.name === 'computer_interact'));
  const call = (name, args) => client.callTool({ name, arguments: args });
  async function action(name, kind, value, denied = false) {
    const result = await call('computer_inspect', { action: 'snapshot', includeScreenshot: false });
    assert.ok(!result.isError);
    const snapshot = result.structuredContent;
    assert.equal(snapshot.screenshot, null);
    assert.ok(!snapshot.elements.some(element => element.name === 'Foreign fixture button'));
    const element = snapshot.elements.find(element => element.name === name);
    assert.ok(element, 'expected fixture element');
    const request = { snapshotId: snapshot.snapshotId, elementId: element.id, kind, ...(value === undefined ? {} : { value }) };
    const reply = await call('computer_interact', request);
    if (denied) assert.equal(reply.structuredContent.error.code, 'E_COMPUTER_DENIED');
    else {
      assert.equal(reply.structuredContent.status, 'applied');
      const repeated = await call('computer_interact', request);
      assert.equal(repeated.structuredContent.error.code, 'E_COMPUTER_STALE_SNAPSHOT');
    }
  }
  await action('Fixture protected', 'setValue', 'fixture', true);
  await action('Fixture action', 'invoke');
  await action('Fixture text', 'setValue', 'RDC fixture text');
  await action('Fixture toggle', 'toggle');
  await action('Fixture option B', 'select');
  assert.ok((await call('start_process', { command: 'echo fixture' })).isError);
  await client.close();
  await server.close();
  process.exit(0);
} catch {
  process.exit(1);
}
