// Nonshipping transport acceptance using the real pinned client, JDC MCP
// server and a synthetic native IPC endpoint. No host-authentication claim.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer, connect } from 'node:net';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { mkdir, mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import { watch } from 'node:fs';
import { spawn } from 'node:child_process';
import { request } from 'node:https';
import * as runtime from '../../dist/server.js';
import { makeFixturePki, requestFixtureEndpoint, closePinnedFixtureServer } from './support/t011-pinned-mcp-https.mjs';
import * as transportFixture from './support/t011-official-tunnel-read.mjs';
import * as issuedFixture from './support/t011-issued-sdk-native-read.mjs';
import { PassThrough } from 'node:stream';

test('issuer release tolerates delayed input without accepting EOF or wrong bytes', async () => {
  assert.equal(typeof issuedFixture.awaitIssuerRelease, 'function');
  const input = new PassThrough();
  let released = false;
  const pending = issuedFixture.awaitIssuerRelease(input).then(() => { released = true; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(released, false);
  input.write(Buffer.from('A'));
  await pending;
  assert.equal(released, true);
  for (const bytes of ['', 'D', 'AA']) {
    const rejected = new PassThrough();
    rejected.end(Buffer.from(bytes));
    await assert.rejects(issuedFixture.awaitIssuerRelease(rejected), /E_T011_SDK_STARTUP_PROTOCOL/);
  }
});

test('pinned endpoint terminates even with an authenticated active event stream', { timeout: 15000 }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-tls-close-'));
  let server, client, deadline;
  try {
    const pki = await makeFixturePki(dir);
    server = runtime.createPinnedMcpHttpsServer(pki, (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('data: ready\n\n');
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    client = request({ hostname: '127.0.0.1', port: server.address().port,
      method: 'GET', path: '/mcp', ca: pki.ca, ...pki.host, agent: false });
    const response = once(client, 'response');
    client.end();
    const [res] = await response;
    assert.equal(res.statusCode, 200);
    const [chunk] = await once(res, 'data');
    assert.equal(chunk.toString(), 'data: ready\n\n');
    assert.equal(res.complete, false, 'stream must still be active at shutdown');
    res.on('error', () => {});
    const closed = new Promise(resolve => res.once('close', resolve));
    await Promise.race([
      closePinnedFixtureServer(server),
      new Promise((_, reject) => { deadline = setTimeout(() => reject(Error('E_ACTIVE_STREAM_SHUTDOWN_TIMEOUT')), 1000); }),
    ]);
    await closed;
    assert.equal(server.listening, false);
  } finally {
    clearTimeout(deadline);
    client?.destroy();
    if (server?.listening) server.close();
    server?.closeAllConnections();
    await rm(dir, { recursive: true, force: true });
  }
});

test('runtime owns loopback listener readiness, port conflicts and complete shutdown', { timeout: 20000 }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-runtime-lifecycle-'));
  let owner, blocked, client;
  try {
    const pki = await makeFixturePki(dir);
    assert.equal(typeof runtime.startManagedMcpListener, 'function');
    let dispatch = 0;
    const create = () => runtime.createPinnedMcpHttpsServer(pki, (_req, res) => {
      dispatch++;
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('data: active\n\n');
    });
    const aborted = new AbortController();
    aborted.abort();
    const cancelled = create();
    await assert.rejects(runtime.startManagedMcpListener(cancelled, 0, aborted.signal));
    assert.equal(cancelled.listening, false);
    const invalid = create();
    await assert.rejects(runtime.startManagedMcpListener(invalid, -1));
    assert.equal(invalid.listening, false);
    const during = new AbortController();
    const starting = create();
    const pending = runtime.startManagedMcpListener(starting, 0, during.signal);
    during.abort();
    await assert.rejects(pending);
    assert.equal(starting.listening, false);
    const listener = create();
    owner = await runtime.startManagedMcpListener(listener, 0);
    assert.equal(listener.address().address, '127.0.0.1');
    assert.equal(owner.port, listener.address().port);
    blocked = create();
    await assert.rejects(runtime.startManagedMcpListener(blocked, owner.port));
    assert.equal(blocked.listening, false);
    await assert.rejects(requestFixtureEndpoint(owner.port, pki.ca));
    assert.equal(await requestFixtureEndpoint(owner.port, pki.ca, pki.wrong), 403);
    assert.equal(dispatch, 0);
    // Hold a raw TCP connection during the TLS handshake and a genuine
    // authenticated active response. Stop must close both, not just HTTP.
    client = connect({ host: '127.0.0.1', port: owner.port });
    await once(client, 'connect');
    client.on('error', error => assert.equal(error.code, 'ECONNRESET'));
    const rawClosed = new Promise(resolve => client.once('close', resolve));
    const req = request({ hostname: '127.0.0.1', port: owner.port, path: '/mcp',
      ca: pki.ca, ...pki.host, agent: false });
    const response = once(req, 'response');
    req.end();
    const [res] = await response;
    const [chunk] = await once(res, 'data');
    assert.equal(chunk.toString(), 'data: active\n\n');
    assert.equal(dispatch, 1);
    res.on('error', error => assert.equal(error.code, 'ECONNRESET'));
    const closed = new Promise(resolve => res.once('close', resolve));
    const first = owner.close();
    assert.equal(owner.close(), first);
    await first;
    await Promise.all([rawClosed, closed]);
    assert.equal(listener.listening, false);
    await assert.rejects(runtime.startManagedMcpListener(listener, 0));
    await assert.rejects(requestFixtureEndpoint(owner.port, pki.ca, pki.host));
  } finally {
    client?.destroy();
    await owner?.close();
    await closePinnedFixtureServer(blocked);
    await rm(dir, { recursive: true, force: true });
  }
});
test('managed listener shutdown cancels an active issued mutation without another submission', { timeout: 20000 }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-runtime-stop-native-'));
  const socketPath = process.platform === 'win32'
    ? '\\\\.\\pipe\\jdc-stop-native-' + randomUUID()
    : path.join(dir, 'native.sock');
  let owner, req, peerSocket;
  let submitted = 0;
  let received, nativeClosed;
  const entered = new Promise(resolve => { received = resolve; });
  const disconnected = new Promise(resolve => { nativeClosed = resolve; });
  const native = createServer(conn => {
    peerSocket = conn;
    submitted++;
    conn.on('error', error => assert.equal(error.code, 'ECONNRESET'));
    conn.once('close', nativeClosed);
    let frame = Buffer.alloc(0);
    conn.write('C');
    const onData = chunk => {
      frame = Buffer.concat([frame, chunk]);
      if (frame.length < 4 || frame.length < 4 + frame.readUInt32BE(0)) return;
      conn.off('data', onData);
      assert.equal(frame.length, 4 + frame.readUInt32BE(0));
      assert.equal(frame[4], 4);
      // The native peer deliberately does not acknowledge the mutation.
      received();
    };
    conn.on('data', onData);
  });
  try {
    const pki = await makeFixturePki(dir);
    native.listen(socketPath);
    await once(native, 'listening');
    owner = await runtime.startIssuedManagedMcpHttpsEndpoint(pki, {
      mutation: { open: signal => connect({ path: socketPath, signal }), acknowledge: false },
    }, 0);
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'write_file', arguments: { path: '/managed/stop.txt', content: 'pending' } } });
    const terminal = new Promise((resolve, reject) => {
      req = request({ hostname: '127.0.0.1', port: owner.port, path: '/mcp', method: 'POST',
        ca: pki.ca, ...pki.host, rejectUnauthorized: true, agent: false,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
          'Content-Length': Buffer.byteLength(body) } });
      req.once('response', res => { res.resume(); reject(Error('E_UNEXPECTED_MUTATION_ACK')); });
      req.once('error', error => error.code === 'ECONNRESET' ? resolve() : reject(error));
      req.end(body);
    });
    // Propagate an early HTTP failure instead of waiting for an impossible frame.
    await Promise.race([entered, terminal.then(() => { throw Error('E_EARLY_HTTP_CLOSE'); })]);
    assert.equal(submitted, 1);
    await owner.close();
    await Promise.all([terminal, disconnected]);
    assert.equal(submitted, 1);
    await assert.rejects(requestFixtureEndpoint(owner.port, pki.ca, pki.host));
  } finally {
    req?.destroy();
    await owner?.close();
    peerSocket?.destroy();
    if (native.listening) await new Promise(resolve => native.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});
test('pinned MCP HTTPS endpoint rejects missing and wrong certificates before dispatch', { timeout: 20000 }, async () => {
  assert.equal(typeof transportFixture.verifyPinnedMcpChannel, 'function',
    'authenticated channel must be exercised before native read');
  await transportFixture.verifyPinnedMcpChannel(runtime);
  assert.equal(typeof transportFixture.createManagedFixtureEndpoint, 'function',
    'protected issued client must be able to listen without launching the official host');
});


test('official tunnel mTLS transport returns exact managed bytes and rejects unauthorized paths', { timeout: 60000 }, async () => {
  const binary = process.env.JDC_T011_OFFICIAL_TUNNEL_BIN;
  const socket = process.platform === 'win32'
    ? '\\\\.\\pipe\\jdc-tunnel-read-' + randomUUID()
    : path.join(tmpdir(), 'jdc-tunnel-read-' + randomUUID() + '.sock');
  const bytes = Buffer.from('JDC_DISPOSABLE_TUNNEL_NATIVE_BYTES');
  let connections = 0;
  const native = createServer(conn => {
    connections++;
    conn.write('C');
    conn.once('data', request => {
      assert.deepEqual(request, Buffer.from('R'));
      const length = Buffer.alloc(4);
      length.writeUInt32BE(bytes.length);
      conn.end(Buffer.concat([Buffer.from('A'), length, bytes]));
    });
  });
  try {
    native.listen(socket);
    await once(native, 'listening');
    assert.deepEqual(await transportFixture.exerciseOfficialTunnelRead(binary, socket, runtime), bytes);
    assert.equal(connections, 1);
  } finally {
    if (native.listening) {
      const closed = once(native, 'close');
      native.close();
      await closed;
    }
    if (process.platform !== 'win32') await unlink(socket).catch(error => {
      if (error.code !== 'ENOENT') throw error;
    });
  }
});

test('issued Windows SDK publishes readiness only for a live pinned TLS listener', {
  skip: process.platform !== 'win32', timeout: 30000,
}, async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'jdc-managed-sdk-'));
  const state = path.join(root, 'sdk-managed-state');
  const pkiDir = path.join(root, 'sdk-pki');
  const socket = '\\\\.\\pipe\\JDC-T011-SCM-SDK-' + randomUUID().replaceAll('-', '');
  const reserve = createServer();
  let nativeConnections = 0;
  const native = createServer(conn => {
    nativeConnections++;
    conn.write('C');
    conn.once('data', value => {
      assert.deepEqual(value, Buffer.from('R'));
      const data = Buffer.from('SERVICE_DOMAIN_BYTES');
      const length = Buffer.alloc(4);
      length.writeUInt32BE(data.length);
      conn.end(Buffer.concat([Buffer.from('A'), length, data]));
    });
  });
  let child, exited, watcher, timer;
  try {
    await mkdir(state);
    await mkdir(pkiDir);
    const pki = await makeFixturePki(pkiDir);
    reserve.listen(0, '127.0.0.1');
    await once(reserve, 'listening');
    const port = reserve.address().port;
    await new Promise(resolve => reserve.close(resolve));
    await writeFile(path.join(pkiDir, 'host-plan.txt'), (port === 1024 ? 1025 : 1024) + '\n' + port);
    native.listen(socket);
    await once(native, 'listening');
    const ready = new Promise((resolve, reject) => {
      watcher = watch(state, (_, name) => {
        if (name === 'host-ready') resolve();
      });
      watcher.once('error', reject);
      timer = setTimeout(() => reject(Error('E_LOCAL_SDK_READY_TIMEOUT')), 8000);
    });
    child = spawn(process.execPath, [
      path.resolve(import.meta.dirname, 'support/t011-windows-scm-managed-client.mjs'), socket,
    ], { windowsHide: true, stdio: 'ignore', env: {
      ...process.env, DESKTOP_COMMANDER_CONFIG_DIR: state,
      DESKTOP_COMMANDER_DISABLE_TELEMETRY: '1', DC_FLAG_URL: 'http://127.0.0.1:9/',
    } });
    exited = once(child, 'exit');
    await Promise.race([ready, exited.then(() => { throw Error('E_LOCAL_SDK_EXIT_BEFORE_READY'); })]);
    clearTimeout(timer);
    assert.equal(await readFile(path.join(state, 'host-ready'), 'utf8'), 'JDC_MANAGED_SDK_READY');
    await assert.rejects(requestFixtureEndpoint(port, pki.ca));
    assert.equal(await requestFixtureEndpoint(port, pki.ca, pki.wrong), 403);
    assert.equal(nativeConnections, 0);
    const rpc = (method, params, id) => new Promise((resolve, reject) => {
      const body = JSON.stringify({ jsonrpc: '2.0', id, method, params });
      const req = request({
        hostname: '127.0.0.1', port, path: '/mcp', method: 'POST',
        ca: pki.ca, ...pki.host, rejectUnauthorized: true, agent: false,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
          'Content-Length': Buffer.byteLength(body) },
        timeout: 5000,
      }, res => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', chunk => { text += chunk; });
        res.on('error', reject);
        res.on('end', () => {
          try { assert.equal(res.statusCode, 200); resolve(JSON.parse(text)); }
          catch (error) { reject(error); }
        });
      });
      req.on('error', reject);
      req.on('timeout', () => req.destroy(Error('E_LOCAL_SDK_RPC_TIMEOUT')));
      req.end(body);
    });
    const init = await rpc('initialize', { protocolVersion: '2025-11-25',
      capabilities: {}, clientInfo: { name: 'fixture', version: '1' } }, 1);
    assert.equal(init.id, 1);
    assert.ok(init.result);
    const reply = await rpc('tools/call', { name: 'read_file', arguments: { path: '/managed/service.bin' } }, 2);
    assert.equal(reply.result?.isError ?? false, false);
    assert.equal(reply.result?.content[0]?.text, 'SERVICE_DOMAIN_BYTES');
    assert.equal(nativeConnections, 1);
    assert.deepEqual(await exited, [21, null]);
  } finally {
    clearTimeout(timer);
    watcher?.close();
    if (child && child.exitCode === null && child.signalCode === null) child.kill();
    if (exited) await exited.catch(() => {});
    if (native.listening) await new Promise(resolve => native.close(resolve));
    if (reserve.listening) await new Promise(resolve => reserve.close(resolve));
    await rm(root, { recursive: true, force: true });
  }
});

for (const domainRead of [false, true]) test('runtime managed HTTPS endpoint pins the host and retains recovery across HTTP requests (' + (domainRead ? 'domain read' : 'fixed read') + ')', { timeout: 30000 }, async () => {
  const { createIssuedManagedMcpHttpsEndpoint, startIssuedManagedMcpHttpsEndpoint } = await import('../../dist/server.js');
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-managed-runtime-'));
  const socketName = suffix => process.platform === 'win32'
    ? '\\\\.\\pipe\\rdc-runtime-' + randomUUID() + suffix
    : path.join(dir, suffix + '.sock');
  const readSocket = socketName('read');
  const mutationSocket = socketName('mutation');
  let endpoint;
  let mutations = 0;
  let reads = 0;
  const readPeer = createServer(socket => {
    reads++;
    socket.write('C');
    const expected = domainRead
      ? Buffer.concat([Buffer.from([0, 0, 0, 25, 5, 1, 0, 0, 0, 19]), Buffer.from('/managed/report.txt')])
      : Buffer.from('R');
    let request = Buffer.alloc(0);
    const receive = chunk => {
      request = Buffer.concat([request, chunk]);
      if (request.length < expected.length) return;
      socket.off('data', receive);
      assert.deepEqual(request, expected);
      const bytes = Buffer.from('MANAGED_RUNTIME_BYTES');
      const header = Buffer.alloc(5);
      header[0] = 0x41;
      header.writeUInt32BE(bytes.length, 1);
      socket.end(Buffer.concat([header, bytes]));
    };
    socket.on('data', receive);
  });
  const mutationPeer = createServer(socket => {
    mutations++;
    socket.write('C');
    let frame = Buffer.alloc(0);
    socket.on('data', chunk => {
      frame = Buffer.concat([frame, chunk]);
      if (frame.length < 4 || frame.length < 4 + frame.readUInt32BE(0)) return;
      const pathBytes = Buffer.from('/managed/report.txt');
      const expected = Buffer.alloc(4 + 1 + 4 + pathBytes.length + 4 + 3);
      expected.writeUInt32BE(expected.length - 4);
      expected[4] = mutations === 1 ? 4 : 2;
      expected.writeUInt32BE(pathBytes.length, 5);
      pathBytes.copy(expected, 9);
      expected.writeUInt32BE(3, 9 + pathBytes.length);
      expected.write('new', 13 + pathBytes.length);
      assert.deepEqual(frame, expected);
      socket.end(mutations === 1 ? 'A' : '');
    });
  });
  try {
    const pki = await makeFixturePki(dir);
    assert.throws(() => createIssuedManagedMcpHttpsEndpoint(pki, {}), /E_NATIVE_AUTHORITY_UNAVAILABLE/);
    readPeer.listen(readSocket);
    await once(readPeer, 'listening');
    mutationPeer.listen(mutationSocket);
    await once(mutationPeer, 'listening');
    endpoint = await startIssuedManagedMcpHttpsEndpoint(pki, {
      read: domainRead
        ? { kind: 'domain-v1', open: signal => connect({ path: readSocket, signal }), acknowledge: false }
        : { approvedPath: '/managed/report.txt', open: signal => connect({ path: readSocket, signal }) },
      mutation: { open: signal => connect({ path: mutationSocket, signal }), acknowledge: false },
    }, 0);
    const port = endpoint.port;
    const rpc = (method, params, id, pair = pki.host, url = '/mcp') => new Promise((resolve, reject) => {
      const body = JSON.stringify({ jsonrpc: '2.0', id, method, params });
      const req = request({
        hostname: '127.0.0.1', port, path: url, method: 'POST', ca: pki.ca, ...pair,
        rejectUnauthorized: true, agent: false, timeout: 5000,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
          'Content-Length': Buffer.byteLength(body) },
      }, res => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', chunk => { text += chunk; });
        res.on('error', reject);
        res.on('end', () => {
          try { resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null }); }
          catch (error) { reject(error); }
        });
      });
      req.on('error', reject);
      req.on('timeout', () => req.destroy(Error('E_RUNTIME_RPC_TIMEOUT')));
      req.end(body);
    });
    const write = { name: 'write_file', arguments: { path: '/managed/report.txt', content: 'new' } };
    await assert.rejects(rpc('tools/call', write, 1, {}));
    assert.equal((await rpc('tools/call', write, 2, pki.wrong)).status, 403);
    assert.equal((await rpc('tools/call', write, 3, pki.host, '/other')).status, 404);
    assert.equal(mutations, 0);
    const committed = await rpc('tools/call', write, 8);
    assert.equal(committed.status, 200);
    assert.equal(committed.body.result.isError, false);
    assert.equal(committed.body.result.content[0].text, 'NATIVE_MUTATION_COMMITTED');
    const append = { ...write, arguments: { ...write.arguments, mode: 'append' } };
    for (const id of [4, 5]) {
      const result = await rpc('tools/call', append, id);
      assert.equal(result.status, 200);
      assert.equal(result.body.id, id);
      assert.equal(result.body.result.isError, true);
      assert.equal(result.body.result.content[0].text, 'E_NATIVE_MUTATION_OUTCOME_UNKNOWN');
    }
    assert.equal(mutations, 2);
    const read = await rpc('tools/call', { name: 'read_file', arguments: { path: '/managed/report.txt' } }, 6);
    assert.equal(read.body.result.content[0].text, 'MANAGED_RUNTIME_BYTES');
    assert.equal(reads, 1);
    const outside = await rpc('tools/call', { name: 'read_file', arguments: { path: '/outside.txt' } }, 9);
    assert.equal(outside.body.result.content[0].text, 'E_NATIVE_READ_DENIED');
    assert.equal(reads, 1);
    const denied = await rpc('tools/call', { name: 'start_process', arguments: { command: 'must not execute' } }, 7);
    assert.equal(denied.body.result.isError, true);
    assert.match(denied.body.result.content[0].text, /E_NATIVE_AUTHORITY_UNAVAILABLE/);
  } finally {
    await endpoint?.close();
    for (const peer of [readPeer, mutationPeer]) {
      if (peer.listening) await new Promise(resolve => peer.close(resolve));
    }
    await rm(dir, { recursive: true, force: true });
  }
});
