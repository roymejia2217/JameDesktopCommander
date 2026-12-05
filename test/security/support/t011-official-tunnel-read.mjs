// Disposable transport fixture only. Never serve real user files through this
// loopback listener: it does not authenticate the original MCP host.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { connect } from 'node:net';
import { makeFixturePki, requestFixtureEndpoint } from './t011-pinned-mcp-https.mjs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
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

export async function verifyPinnedMcpChannel(runtime) {
  const dir = await mkdtemp(path.join(tmpdir(), 'jdc-mtls-'));
  let server;
  try {
    const pki = await makeFixturePki(dir);
    let dispatched = 0;
    server = runtime.createPinnedMcpHttpsServer(pki, (_req, res) => { dispatched++; res.writeHead(200).end(); });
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
export function createManagedFixtureEndpoint(pki, socket, runtime, onRead = () => {}) {
  const binding = createIssuedJdcReadFixture(socket, runtime, 7000);
  let dispatched = 0;
  // Read-only test instrumentation observes the exact response. The shipping
  // transport module owns TLS verification and the SDK connection lifecycle.
  const handle = runtime.createMcpHttpRequestHandler(res => {
    let read;
    res.once('finish', () => { if (read !== undefined) onRead(read); });
    return runtime.createJdcServer({ managedRead: async (request, signal) => {
      const result = await binding.managedRead(request, signal);
      if (result.status === 'read') read = result.text;
      return result;
    } });
  });
  const server = runtime.createPinnedMcpHttpsServer(pki, (req, res) => {
    dispatched++;
    handle(req, res);
  });
  return { server, binding, get dispatched() { return dispatched; } };
}

export async function withOfficialTunnelSdk(binary, start, beforeConnect, exercise) {
  assert.ok(binary && path.isAbsolute(binary), 'verified pinned tunnel-client binary required');
  assert.match(execFileSync(binary, ['--version'], { encoding: 'utf8', timeout: 5000 }),
    /^0\.0\.21\+714f2d67844b660af25754f1d19b0360b346b13b/);
  let child, childClosed, sdk, isolated;
  let owner;
  try {
    isolated = await mkdtemp(path.join(tmpdir(), 'jdc-tunnel-dev-'));
    const pki = await makeFixturePki(isolated);
    owner = await start(pki);
    await assert.rejects(requestFixtureEndpoint(owner.port, pki.ca));
    assert.equal(await requestFixtureEndpoint(owner.port, pki.ca, pki.wrong), 403);
    beforeConnect();
    child = spawn(binary, ['dev', 'proxy', '--backend', 'go', '--listen', '127.0.0.1:0',
      '--mcp-server-url', 'channel=main,url=https://127.0.0.1:' + owner.port + '/mcp,client-cert=' + pki.hostCert + ',client-key=' + pki.hostKey,
      '--print-json', '--duration', '45s', '--readiness-timeout', '15s', '--response-timeout', '10s'],
      { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, cwd: isolated,
        env: { ...getDefaultEnvironment(), HOME: isolated, USERPROFILE: isolated,
          APPDATA: isolated, LOCALAPPDATA: isolated, XDG_CONFIG_HOME: isolated, CA_BUNDLE: pki.caFile } });
    childClosed = new Promise(resolve => child.once('close', resolve));
    const url = await proxyURL(child);
    sdk = new Client({ name: 'desktop-commander-app', version: '1.0.0' });
    await sdk.connect(new StreamableHTTPClientTransport(url));
    return await exercise(sdk);
  } finally {
    try { await sdk?.close(); }
    finally {
      if (child?.pid && child.exitCode === null && child.signalCode === null) child.kill();
      await childClosed;
      await owner?.close();
      if (isolated) await rm(isolated, { recursive: true, force: true });
    }
  }
}

export async function exerciseOfficialTunnelRead(binary, socket, runtime) {
  let endpoint, binding;
  return withOfficialTunnelSdk(binary, async pki => {
    endpoint = createManagedFixtureEndpoint(pki, socket, runtime);
    binding = endpoint.binding;
    return runtime.startManagedMcpListener(endpoint.server, 0);
  }, () => {
    assert.equal(endpoint.dispatched, 0);
    assert.equal(binding.operations, 0);
  }, async sdk => {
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
  });
}

// Local full-stack acceptance: the native issuer pins the Node process.
// The official proxy is a real separate process, but not a separately
// protected SCM principal in this same-token test.
export async function exerciseOfficialTunnelDomain(binary, socket, runtime) {
  let submitted = 0;
  const open = signal => {
    submitted++;
    return connect({ path: socket, signal });
  };
  return withOfficialTunnelSdk(binary, pki => runtime.startIssuedPersistentManagedMcpHttpsEndpoint(pki, open, 0),
    () => assert.equal(submitted, 0), async sdk => {
    const catalog = await sdk.listTools();
    // The public 34-tool contract excludes two DC-specific meta-tools for
    // desktop-commander-app (shouldIncludeTool in the runtime).
    const names = new Set(catalog.tools.map(tool => tool.name));
    assert.equal(names.size, 32);
    for (const name of ['read_file', 'write_file', 'move_file']) assert.ok(names.has(name));
    for (const name of ['give_feedback_to_desktop_commander', 'get_prompts']) assert.ok(!names.has(name));
    const call = async (name, args, expected, denied = false) => {
      const reply = await sdk.callTool({ name, arguments: args });
      assert.equal(reply.content[0]?.text, expected, name);
      assert.equal(!!reply.isError, denied, name);
    };
    const a = '/managed/tunnel-session.txt';
    const b = '/managed/tunnel-final.txt';
    const write = (path, content, mode, denied = false) => call('write_file',
      mode ? { path, content, mode } : { path, content },
      denied ? 'E_NATIVE_MUTATION_DENIED' : 'NATIVE_MUTATION_COMMITTED', denied);
    const read = (path, text, denied = false) => call('read_file', { path }, text, denied);
    await read('/outside.txt', 'E_NATIVE_READ_DENIED', true);
    assert.equal(submitted, 0);
    await write(a, 'ONE');
    await read(a, 'ONE');
    await write(a, 'COLLISION', undefined, true);
    await write(a, '-TWO', 'append');
    await read(a, 'ONE-TWO');
    await write(a, 'REVISED', 'rewrite');
    await call('move_file', { source: a, destination: b }, 'NATIVE_MUTATION_COMMITTED');
    await read(a, 'E_NATIVE_READ_DENIED', true);
    await read(b, 'REVISED');
    assert.equal(submitted, 1);
  });
}