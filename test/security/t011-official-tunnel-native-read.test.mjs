// Nonshipping transport acceptance: real pinned tunnel-client and real JDC
// MCP server, synthetic native IPC only. Loopback is not an authorization boundary.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNativeServer } from 'node:net';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { mkdtemp, rm, unlink } from 'node:fs/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createJdcServer } from '../../dist/server.js';
import * as fixture from './support/t011-issued-sdk-native-read.mjs';

async function listen(server, ...args) {
  server.listen(...args);
  await once(server, 'listening');
}
async function close(server) {
  if (!server.listening) return;
  const closed = once(server, 'close');
  server.close();
  server.closeAllConnections?.();
  await closed;
}
async function proxyURL(child) {
  return new Promise((resolve, reject) => {
    let output = '';
    const timeout = setTimeout(() => finish(Error('E_TUNNEL_READINESS_TIMEOUT')), 20000);
    const onExit = () => finish(Error('E_TUNNEL_EXIT_BEFORE_READY'));
    const onData = data => {
      output += data.toString('utf8');
      if (output.length > 65536) return finish(Error('E_TUNNEL_READINESS_OVERSIZE'));
      let value;
      try { value = JSON.parse(output); } catch { return; }
      try {
        const url = new URL(value.mcp_url);
        assert.equal(url.protocol, 'http:');
        assert.equal(url.hostname, '127.0.0.1');
        assert.equal(value.mcp_transport, 'tcp');
        finish(null, url);
      } catch { finish(Error('E_TUNNEL_READINESS_INVALID')); }
    };
    function finish(error, value) {
      clearTimeout(timeout);
      child.stdout.off('data', onData);
      child.off('exit', onExit);
      child.off('error', finish);
      if (error) reject(error); else resolve(value);
    }
    child.once('exit', onExit);
    child.once('error', finish);
    child.stdout.on('data', onData);
  });
}
test('official tunnel HTTP transport returns exact managed bytes and rejects unauthorized paths', { timeout: 60000 }, async () => {
  const binary = process.env.JDC_T011_OFFICIAL_TUNNEL_BIN;
  assert.ok(binary && path.isAbsolute(binary), 'verified pinned tunnel-client binary required');
  assert.match(execFileSync(binary, ['--version'], { encoding: 'utf8' }),
    /^0\.0\.19\+01d67bb4da0d8359b808b4761f8db171ab682cd7/);
  const socket = process.platform === 'win32'
    ? '\\\\.\\pipe\\jdc-tunnel-read-' + randomUUID()
    : path.join(tmpdir(), 'jdc-tunnel-read-' + randomUUID() + '.sock');
  const bytes = Buffer.from('JDC_DISPOSABLE_TUNNEL_NATIVE_BYTES');
  let connections = 0;
  const native = createNativeServer(conn => {
    connections++;
    conn.write('C');
    conn.once('data', request => {
      assert.deepEqual(request, Buffer.from('R'));
      const length = Buffer.alloc(4);
      length.writeUInt32BE(bytes.length);
      conn.end(Buffer.concat([Buffer.from('A'), length, bytes]));
    });
  });
  assert.equal(typeof fixture.createIssuedJdcReadFixture, 'function',
    'managed native adapter must be reusable with official MCP transports');
  const binding = fixture.createIssuedJdcReadFixture(socket);
  let child, childClosed, sdk, isolated;
  const http = createHttpServer(async (req, res) => {
    if (req.url !== '/mcp') { res.writeHead(404).end(); return; }
    const server = createJdcServer({ managedRead: binding.managedRead });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.once('close', () => { void server.close().catch(() => {}); });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res);
    } catch {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    }
  });
  try {
    isolated = await mkdtemp(path.join(tmpdir(), 'jdc-tunnel-dev-'));
    await listen(native, socket);
    await listen(http, 0, '127.0.0.1');
    child = spawn(binary, ['dev', 'proxy', '--backend', 'go', '--listen', '127.0.0.1:0',
      '--mcp-server-url', 'channel=main,url=http://127.0.0.1:' + http.address().port + '/mcp',
      '--print-json', '--duration', '45s', '--readiness-timeout', '15s', '--response-timeout', '10s'],
      { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, cwd: isolated,
        env: { ...getDefaultEnvironment(), HOME: isolated, USERPROFILE: isolated,
          APPDATA: isolated, LOCALAPPDATA: isolated, XDG_CONFIG_HOME: isolated } });
    childClosed = new Promise(resolve => child.once('close', resolve));
    const url = await proxyURL(child);
    sdk = new Client({ name: 'desktop-commander-app', version: '1.0.0' });
    await sdk.connect(new StreamableHTTPClientTransport(url));
    assert.ok((await sdk.listTools()).tools.some(tool => tool.name === 'read_file'));
    for (const [name, args] of [
      ['read_file', { path: '/outside.bin' }],
      ['read_file', { path: '/managed/service.bin', length: 1 }],
      ['start_process', { command: 'echo forbidden' }],
      ['write_file', { path: '/managed/service.bin', content: 'forbidden' }],
    ]) {
      assert.equal((await sdk.callTool({ name, arguments: args })).isError, true, name);
    }
    assert.equal(connections, 0);
    const reply = await sdk.callTool({ name: 'read_file', arguments: { path: '/managed/service.bin' } });
    assert.notEqual(reply.isError, true, JSON.stringify(reply));
    assert.deepEqual(Buffer.from(reply.content[0].text, 'utf8'), bytes);
    assert.equal(connections, 1);
    assert.equal(binding.operations, 1);
  } finally {
    try { await sdk?.close(); }
    finally {
      if (child?.pid && child.exitCode === null && child.signalCode === null) child.kill();
      await childClosed;
      await close(http);
      await close(native);
      if (process.platform !== 'win32') await unlink(socket).catch(error => {
        if (error.code !== 'ENOENT') throw error;
      });
      if (isolated) await rm(isolated, { recursive: true, force: true });
    }
  }
});
