// Disposable transport fixture only. Never serve real user files through this
// loopback listener: it does not authenticate the original MCP host.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { makeFixturePki, createPinnedFixtureServer, requestFixtureEndpoint } from './t011-pinned-mcp-https.mjs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createIssuedJdcReadFixture } from './t011-issued-sdk-native-read.mjs';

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

export async function verifyPinnedMcpChannel() {
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-mtls-'));
  let server;
  try {
    const pki = await makeFixturePki(dir);
    let dispatched = 0;
    server = createPinnedFixtureServer(pki, (_req, res) => { dispatched++; res.writeHead(200).end(); });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = server.address().port;
    await assert.rejects(requestFixtureEndpoint(port, pki.ca));
    assert.equal(await requestFixtureEndpoint(port, pki.ca, pki.wrong), 403);
    assert.equal(dispatched, 0);
    assert.equal(await requestFixtureEndpoint(port, pki.ca, pki.host), 200);
    assert.equal(dispatched, 1);
  } finally {
    if (server?.listening) {
      const closed = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await closed;
    }
    await rm(dir, { recursive: true, force: true });
  }
}

// Independent listener: the root-issued Node process must not launch or
// own the official host. A read result is observed only after HTTP finish.
export function createManagedFixtureEndpoint(pki, socket, createJdcServer, onRead = () => {}) {
  const binding = createIssuedJdcReadFixture(socket, 7000);
  let dispatched = 0;
  const server = createPinnedFixtureServer(pki, async (req, res) => {
    dispatched++;
    if (req.url !== '/mcp') { res.writeHead(404).end(); return; }
    let read;
    const mcp = createJdcServer({ managedRead: async (request, signal) => {
      const result = await binding.managedRead(request, signal);
      if (result.status === 'read') read = result.text;
      return result;
    } });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.once('finish', () => { if (read !== undefined) onRead(read); });
    res.once('close', () => { void mcp.close().catch(() => {}); });
    try {
      await mcp.connect(transport);
      await transport.handleRequest(req, res);
    } catch {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    }
  });
  return { server, binding, get dispatched() { return dispatched; } };
}

export async function exerciseOfficialTunnelRead(binary, socket, createJdcServer) {
  assert.ok(binary && path.isAbsolute(binary), 'verified pinned tunnel-client binary required');
  assert.match(execFileSync(binary, ['--version'], { encoding: 'utf8', timeout: 5000 }),
    /^0\.0\.19\+01d67bb4da0d8359b808b4761f8db171ab682cd7/);
  let child, childClosed, sdk, isolated;
  let http;
  try {
    isolated = await mkdtemp(path.join(tmpdir(), 'jdc-tunnel-dev-'));
    const pki = await makeFixturePki(isolated);
    const endpoint = createManagedFixtureEndpoint(pki, socket, createJdcServer);
    const { binding } = endpoint;
    http = endpoint.server;
    http.listen(0, '127.0.0.1');
    await once(http, 'listening');
    await assert.rejects(requestFixtureEndpoint(http.address().port, pki.ca));
    assert.equal(await requestFixtureEndpoint(http.address().port, pki.ca, pki.wrong), 403);
    assert.equal(endpoint.dispatched, 0);
    assert.equal(binding.operations, 0);
    child = spawn(binary, ['dev', 'proxy', '--backend', 'go', '--listen', '127.0.0.1:0',
      '--mcp-server-url', 'channel=main,url=https://127.0.0.1:' + http.address().port + '/mcp,client-cert=' + pki.hostCert + ',client-key=' + pki.hostKey,
      '--print-json', '--duration', '45s', '--readiness-timeout', '15s', '--response-timeout', '10s'],
      { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, cwd: isolated,
        env: { ...getDefaultEnvironment(), HOME: isolated, USERPROFILE: isolated,
          APPDATA: isolated, LOCALAPPDATA: isolated, XDG_CONFIG_HOME: isolated, CA_BUNDLE: pki.caFile } });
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
    assert.equal(binding.operations, 0);
    const reply = await sdk.callTool({ name: 'read_file', arguments: { path: '/managed/service.bin' } });
    assert.equal(binding.operations, 1);
    if (reply.isError || reply.content?.length !== 1 || reply.content[0]?.type !== 'text') {
      throw Error('E_TUNNEL_NATIVE_READ_DENIED');
    }
    return Buffer.from(reply.content[0].text, 'utf8');
  } finally {
    try { await sdk?.close(); }
    finally {
      if (child?.pid && child.exitCode === null && child.signalCode === null) child.kill();
      await childClosed;
      if (http?.listening) {
        const closed = once(http, 'close');
        http.close();
        http.closeAllConnections();
        await closed;
      }
      if (isolated) await rm(isolated, { recursive: true, force: true });
    }
  }
}
