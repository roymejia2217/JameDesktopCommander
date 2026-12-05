import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createJdcServer, createManagedJdcServerFactory } from '../dist/server.js';

const id = 'a'.repeat(32);
const inspection = {
  snapshotId: id, capturedAt: '2026-12-04T12:00:00.000Z', sessionId: 1,
  foregroundProcessId: 42, foregroundProcessName: 'fixture', foregroundTitle: 'Fixture',
  foregroundBounds: { x: 0, y: 0, width: 100, height: 100 }, truncated: false,
  elements: [{ id: 'e1', name: 'Fixture button', automationId: null, controlType: 'Button',
    className: null, enabled: true, offscreen: false, keyboardFocusable: true,
    hasKeyboardFocus: false, bounds: {x: 0, y: 0, width: 10, height: 10},
    patterns: ['Invoke'], depth: 0, parentId: null }], screenshot: null,
};
const call = (client, name, args) => client.callTool({ name, arguments: args });
const act = { snapshotId: id, elementId: 'e1', kind: 'invoke' };
async function withClient(server, run) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'rdc-scoped-computer-test', version: '1' });
  try {
    await server.connect(a);
    await client.connect(b);
    await run(client);
  } finally { await client.close(); await server.close(); }
}

test('only startup composition exposes scoped actions, and never ambient filesystem or shell access', async () => {
  await withClient(createJdcServer(), async client => {
    assert.ok(!(await client.listTools()).tools.some(tool => tool.name === 'computer_interact'));
    const result = await call(client, 'computer_inspect', { action: 'click' });
    assert.equal(result.isError, true);
  });
  const received = [];
  const operation = async (request) => {
    received.push(request);
    return request.method === 'inspect' ? { status: 'snapshot', snapshot: inspection } : { status: 'applied' };
  };
  const factory = createManagedJdcServerFactory({ managedComputer: operation });
  await withClient(factory(), async client => {
    const tools = (await client.listTools()).tools;
    assert.ok(tools.some(tool => tool.name === 'computer_interact' && tool.annotations?.readOnlyHint === false));
    assert.deepEqual(tools.map(tool => tool.name).sort(), ['computer_inspect', 'computer_interact']);
    const snapshot = await call(client, 'computer_inspect', { action: 'snapshot', includeScreenshot: false });
    assert.equal(snapshot.isError, undefined);
    assert.equal(snapshot.structuredContent.snapshotId, id);
    const wrong = await call(client, 'computer_interact', { ...act, x: 10 });
    assert.equal(wrong.isError, true);
    const valid = await call(client, 'computer_interact', act);
    assert.equal(valid.structuredContent.status, 'applied');
    const shell = await call(client, 'start_process', { command: 'echo fixture' });
    assert.equal(shell.isError, true);
    assert.deepEqual(received.map(r => r.method), ['inspect', 'act']);
  });
});

test('uncertain action retires authority across new SDK sessions and denies retry', async () => {
  let submitted = 0;
  const operation = async request => {
    if (request.method === 'inspect') return { status: 'snapshot', snapshot: inspection };
    submitted++;
    throw Error('private fixture provider details');
  };
  const factory = createManagedJdcServerFactory({ managedComputer: operation });
  await withClient(factory(), async client => {
    await call(client, 'computer_inspect', { action: 'snapshot', includeScreenshot: false });
    const result = await call(client, 'computer_interact', act);
    assert.equal(result.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.ok(!JSON.stringify(result).includes('private fixture'));
  });
  await withClient(factory(), async client => {
    const result = await call(client, 'computer_interact', act);
    assert.equal(result.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.equal((await call(client, 'computer_inspect', { action: 'snapshot' })).isError, true);
    assert.equal(submitted, 1);
  });
});

import { PassThrough } from 'node:stream';
import { createIssuedScopedComputerOperation } from '../dist/handlers/scoped-computer.js';

test('issued native session retires idle EOF, unsolicited data and closed output without a tool call', { timeout: 3000 }, async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  for (const disconnect of [
    (input, _output) => input.end(),
    (input, _output) => input.write(Buffer.from([1])),
    (_input, output) => output.destroy(),
    (_input, output) => output.end(),
  ]) {
    const input = new PassThrough();
    const output = new PassThrough();
    let releases = 0;
    const session = createIssuedScopedComputerSession(input, output, () => { releases++; });
    const revoked = new Promise(resolve => session.signal.addEventListener('abort', resolve, { once: true }));
    disconnect(input, output);
    await revoked;
    assert.equal(session.signal.aborted, true);
    await assert.rejects(session.execute({ method: 'act', ...act }, new AbortController().signal));
    session.close();
    assert.equal(releases, 1);
    assert.equal(input.destroyed, true);
    assert.equal(output.destroyed, true);
  }
});

test('native outcomeUnknown retires the channel rather than keeping an idle grant', async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  const input = new PassThrough();
  const output = new PassThrough();
  let releases = 0;
  const session = createIssuedScopedComputerSession(input, output, () => { releases++; });
  output.on('data', () => {
    const payload = Buffer.from(JSON.stringify({ status: 'outcomeUnknown' }));
    const header = Buffer.alloc(4);
    header.writeUInt32BE(payload.length);
    input.write(Buffer.concat([header, payload]));
  });
  try {
    const reply = await session.execute({ method: 'act', ...act }, new AbortController().signal);
    assert.deepEqual(reply, { status: 'outcomeUnknown' });
    assert.equal(session.signal.aborted, true);
    await assert.rejects(session.execute({ method: 'act', ...act }, new AbortController().signal));
    assert.equal(releases, 1);
  } finally { session.close(); }
});

test('issued channel accepts fragmented framed replies and closes permanently on malformed reply', async () => {
  const fromNative = new PassThrough();
  const toNative = new PassThrough();
  let closed = 0;
  let submitted = 0;
  const operation = createIssuedScopedComputerOperation(fromNative, toNative, () => {
    closed++;
    fromNative.destroy();
    toNative.destroy();
  });
  toNative.on('data', frame => {
    assert.equal(frame.readUInt32BE(0), frame.length - 4);
    const request = JSON.parse(frame.subarray(4).toString('utf8'));
    assert.equal(request.method, 'act');
    submitted++;
    if (submitted === 1) {
      const payload = Buffer.from(JSON.stringify({ status: 'applied' }));
      const header = Buffer.alloc(4);
      header.writeUInt32BE(payload.length);
      fromNative.write(header.subarray(0, 2));
      fromNative.write(header.subarray(2));
      fromNative.write(payload.subarray(0, 3));
      fromNative.write(payload.subarray(3));
    } else {
      fromNative.write(Buffer.alloc(4)); // invalid zero length
    }
  });
  const signal = new AbortController().signal;
  const request = { method: 'act', ...act };
  assert.deepEqual(await operation(request, signal), { status: 'applied' });
  await assert.rejects(operation(request, signal));
  await assert.rejects(operation(request, signal));
  assert.equal(submitted, 2);
  assert.equal(closed, 1);
});

test('concurrent requests are denied before submission and cancellation retires an entered action', async () => {
  const { createScopedComputerDispatcher } = await import('../dist/handlers/scoped-computer.js');
  let entered, release;
  const started = new Promise(resolve => { entered = resolve; });
  const pending = new Promise(resolve => { release = resolve; });
  let submissions = 0;
  const dispatch = createScopedComputerDispatcher(async () => {
    submissions++;
    entered();
    return pending;
  });
  const controller = new AbortController();
  const active = dispatch('computer_interact', act, controller.signal);
  try {
    await started;
    const independent = new AbortController().signal;
    const busy = await dispatch('computer_inspect', { action: 'snapshot' }, independent);
    assert.equal(busy.structuredContent.error.code, 'E_COMPUTER_BUSY');
    controller.abort();
    assert.equal((await active).structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    release({ status: 'applied' });
    assert.equal((await dispatch('computer_interact', act, independent)).structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.equal(submissions, 1);
  } finally { release({ status: 'applied' }); }
});
