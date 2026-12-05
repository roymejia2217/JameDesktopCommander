import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { request } from 'node:https';
import { once } from 'node:events';
import { connect } from 'node:net';
import { PassThrough } from 'node:stream';
import { createIssuedScopedComputerSession } from '../../dist/handlers/scoped-computer.js';
import { startScopedInteractionMcpHttpsEndpoint } from '../../dist/server.js';
import { makeFixturePki } from './support/t011-pinned-mcp-https.mjs';

test('cancelled startup retires the already issued native resource without starting the listener', async () => {
  const grant = new AbortController();
  grant.abort();
  let closed = 0;
  let calls = 0;
  const computer = { signal: new AbortController().signal, execute: async () => { calls++; }, close: () => { closed++; } };
  await assert.rejects(startScopedInteractionMcpHttpsEndpoint({}, { computer }, 0, grant.signal), { name: 'AbortError' });
  assert.equal(closed, 1);
  assert.equal(calls, 0);
});

test('native idle disconnect retires the authenticated MCP listener without another tool call', { timeout: 20000 }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'rdc-interaction-idle-'));
  const grant = new AbortController();
  const input = new PassThrough();
  const output = new PassThrough();
  let releases = 0;
  const computer = createIssuedScopedComputerSession(input, output, () => { releases++; });
  let owner;
  try {
    const pki = await makeFixturePki(dir);
    owner = await startScopedInteractionMcpHttpsEndpoint(pki, { computer }, 0, grant.signal);
    const tools = await new Promise((resolve, reject) => {
      const req = request({ hostname: '127.0.0.1', port: owner.port, path: '/mcp', method: 'POST',
        ca: pki.ca, ...pki.host, agent: false,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' } }, res => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', value => { body += value; });
        res.on('error', reject);
        res.on('end', () => {
          try {
            assert.equal(res.statusCode, 200);
            resolve(JSON.parse(body).result.tools.map(tool => tool.name).sort());
          } catch (error) { reject(error); }
        });
      });
      req.on('error', reject);
      req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }));
    });
    assert.deepEqual(tools, ['computer_inspect', 'computer_interact']);
    input.end();
    await owner.closed;
    assert.equal(computer.signal.aborted, true);
    assert.equal(grant.signal.aborted, false);
    assert.equal(releases, 1);
    const socket = connect({ host: '127.0.0.1', port: owner.port });
    try {
      await assert.rejects(once(socket, 'connect', { signal: AbortSignal.timeout(2000) }), { code: 'ECONNREFUSED' });
    } finally { socket.destroy(); }
    await owner.close();
    assert.equal(releases, 1);
  } finally {
    computer.close();
    await owner?.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('interaction shutdown cancels an admitted in-flight operation and closes native resource once', { timeout: 20000 }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'rdc-interaction-lifecycle-'));
  const grant = new AbortController();
  let owner, req;
  let closed = 0, calls = 0;
  let entered, cancelled, actionSignal;
  const active = new Promise(resolve => { entered = resolve; });
  const aborted = new Promise(resolve => { cancelled = resolve; });
  try {
    const pki = await makeFixturePki(dir);
    const computer = {
      signal: new AbortController().signal,
      execute: async (_request, signal) => {
        calls++;
        actionSignal = signal;
        return new Promise(resolve => {
          signal.addEventListener('abort', () => {
            cancelled();
            resolve({ status: 'outcomeUnknown' });
          }, { once: true });
          entered();
        });
      },
      close: () => { closed++; },
    };
    owner = await startScopedInteractionMcpHttpsEndpoint(pki, { computer }, 0, grant.signal);
    req = request({ hostname: '127.0.0.1', port: owner.port, path: '/mcp', method: 'POST',
      ca: pki.ca, ...pki.host, agent: false,
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' } });
    req.on('error', () => {});
    req.on('response', res => { res.on('error', () => {}); res.resume(); });
    req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'computer_interact',
      arguments: { snapshotId: 'a'.repeat(32), elementId: 'e1', kind: 'invoke' } } }));
    await Promise.race([active, once(req, 'close').then(() => { throw Error('premature close'); })]);
    const closing = owner.close();
    assert.equal(actionSignal.aborted, true, 'explicit stop must cancel before waiting for network shutdown');
    assert.equal(closing, owner.close());
    await aborted;
    await closing;
    assert.equal(closed, 1);
    assert.equal(calls, 1);
    assert.equal(grant.signal.aborted, false);
    grant.abort();
    await owner.closed;
    assert.equal(closed, 1);
  } finally {
    req?.destroy();
    await owner?.close();
    await rm(dir, { recursive: true, force: true });
  }
});
