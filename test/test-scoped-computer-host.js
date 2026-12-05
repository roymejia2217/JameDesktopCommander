import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createScopedComputerServerFactory } from '../dist/security/scoped-computer-host.js';

test('isolated computer host exposes precisely two tools and no ambient capabilities', async () => {
  let calls = 0;
  const factory = createScopedComputerServerFactory(async () => { calls++; return { status: 'denied' }; });
  const server = factory();
  const client = new Client({ name: 'rdc-isolated-host-test', version: '1' });
  const [a, b] = InMemoryTransport.createLinkedPair();
  try {
    await server.connect(a);
    await client.connect(b);
    assert.deepEqual((await client.listTools()).tools.map(t => t.name).sort(), ['computer_inspect', 'computer_interact']);
    assert.deepEqual(Object.keys(client.getServerCapabilities()).sort(), ['tools']);
    await assert.rejects(client.callTool({ name: 'start_process', arguments: { command: 'echo fixture' } }));
    assert.equal(calls, 0);
    const result = await client.callTool({ name: 'computer_inspect', arguments: { action: 'snapshot' } });
    assert.equal(result.structuredContent.error.code, 'E_COMPUTER_DENIED');
    assert.equal(calls, 1);
  } finally { await client.close(); await server.close(); }
});

test('an uncertain operation is retired across isolated and general managed server factories', async () => {
  const { createManagedJdcServerFactory } = await import('../dist/server.js');
  let calls = 0;
  const operation = async () => { calls++; return { status: 'outcomeUnknown' }; };
  for (const server of [createScopedComputerServerFactory(operation)(), createManagedJdcServerFactory({ managedComputer: operation })()]) {
    const [a, b] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'rdc-shared-gate-test', version: '1' });
    try {
      await server.connect(a);
      await client.connect(b);
      const result = await client.callTool({ name: 'computer_interact', arguments: { snapshotId: 'a'.repeat(32), elementId: 'e1', kind: 'invoke' } });
      assert.equal(result.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    } finally { await client.close(); await server.close(); }
  }
  assert.equal(calls, 1);
});
