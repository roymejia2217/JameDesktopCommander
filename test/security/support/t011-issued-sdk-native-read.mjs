// Non-shipping SDK/native integration. Identity is attested by the Rust
// kernel-peer fixture, never by this JavaScript module or its MCP input.
import { connect } from 'node:net';
import { constants, readSync, writeSync, writeFileSync } from 'node:fs';
import { access, lstat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

const LIMIT = 1024 * 1024;

// The root issuer releases one byte only after checking the live SDK.
// Use the standard stream API: fd 0 may be nonblocking after Node startup.
export async function awaitIssuerRelease(input) {
  for await (const chunk of input) {
    if (Buffer.isBuffer(chunk) && chunk.equals(Buffer.from('A'))) return;
    throw Error('E_T011_SDK_STARTUP_PROTOCOL');
  }
  throw Error('E_T011_SDK_STARTUP_PROTOCOL');
}
// Fixed diagnostic labels for the disposable hosted fixture only. Never
// propagate a native exception message, path, stack, or response bytes.
function nativeReadFailure(error) {
  if (error?.message === 'E_NATIVE_READ_DENIED') return 'E_NATIVE_READ_PROTOCOL';
  if (error?.code === 'EACCES' && error?.syscall === 'connect') return 'E_NATIVE_READ_CONNECT_EACCES';
  if (['EACCES', 'EPERM', 'ENOENT', 'ECONNREFUSED', 'ECONNRESET', 'EPIPE', 'ENOTCONN', 'ETIMEDOUT', 'ABORT_ERR'].includes(error?.code)) {
    return `E_NATIVE_READ_TRANSPORT_${error.code}`;
  }
  if (error?.code === 'ERR_ENCODING_INVALID_ENCODED_DATA') return 'E_NATIVE_READ_ENCODING';
  return 'E_NATIVE_READ_UNCLASSIFIED';
}
// Diagnostic only, after a failed hosted connect. These are observations,
// not a DAC/LSM attribution, authorization check, retry, or policy change.
export async function diagnoseNativeSocketAccess(socketPath) {
  if (process.platform !== 'linux' || typeof socketPath !== 'string' || !path.isAbsolute(socketPath) || path.normalize(socketPath) !== socketPath) return 'E_NATIVE_SOCKET_DIAGNOSTIC_UNAVAILABLE';
  const ancestors = [];
  let directory = path.dirname(socketPath);
  while (true) {
    ancestors.push(directory);
    if (ancestors.length > 16) return 'E_NATIVE_SOCKET_DIAGNOSTIC_UNAVAILABLE';
    const parent = path.dirname(directory);
    if (parent === directory) break;
    directory = parent;
  }
  for (const ancestor of ancestors.reverse()) {
    try { await access(ancestor, constants.X_OK); }
    catch (error) {
      if (error?.code === 'EACCES' || error?.code === 'EPERM') return 'E_NATIVE_SOCKET_ANCESTOR_ACCESS_DENIED';
      if (error?.code === 'ENOENT') return 'E_NATIVE_SOCKET_NOT_FOUND';
      return 'E_NATIVE_SOCKET_DIAGNOSTIC_UNAVAILABLE';
    }
  }
  try {
    if (!(await lstat(socketPath)).isSocket()) return 'E_NATIVE_SOCKET_WRONG_TYPE';
  } catch (error) {
    if (error?.code === 'ENOENT') return 'E_NATIVE_SOCKET_NOT_FOUND';
    if (error?.code === 'EACCES' || error?.code === 'EPERM') return 'E_NATIVE_SOCKET_METADATA_ACCESS_DENIED';
    return 'E_NATIVE_SOCKET_DIAGNOSTIC_UNAVAILABLE';
  }
  try { await access(socketPath, constants.W_OK); }
  catch (error) {
    if (error?.code === 'EACCES' || error?.code === 'EPERM') return 'E_NATIVE_SOCKET_WRITE_ACCESS_DENIED';
    if (error?.code === 'ENOENT') return 'E_NATIVE_SOCKET_NOT_FOUND';
    return 'E_NATIVE_SOCKET_DIAGNOSTIC_UNAVAILABLE';
  }
  return 'E_NATIVE_SOCKET_PATH_ACCESS_OK';
}

async function readAttestedNative(socketPath, timeoutMs, signal) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 10000) {
    throw Error('E_NATIVE_INVALID_TIMEOUT');
  }
  const deadline = AbortSignal.timeout(timeoutMs);
  const bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
  bounded.throwIfAborted();
  const channel = connect({ path: socketPath, signal: bounded });
  let frame = Buffer.alloc(0);
  let stage = 'challenge';
  let expected = null;
  try {
    for await (const chunk of channel) {
      frame = Buffer.concat([frame, chunk]);
      if (frame.length > LIMIT + 6) throw Error('E_NATIVE_READ_DENIED');
      if (stage === 'challenge' && frame.length > 0) {
        if (frame[0] !== 0x43) throw Error('E_NATIVE_READ_DENIED');
        frame = frame.subarray(1);
        stage = 'header';
        channel.write('R');
      }
      if (stage === 'header' && frame.length >= 5) {
        if (frame[0] !== 0x41) throw Error('E_NATIVE_READ_DENIED');
        expected = frame.readUInt32BE(1);
        if (expected > LIMIT) throw Error('E_NATIVE_READ_DENIED');
        frame = frame.subarray(5);
        stage = 'payload';
      }
    }
    if (stage !== 'payload' || expected === null || frame.length !== expected) {
      throw Error('E_NATIVE_READ_DENIED');
    }
    return frame;
  } finally {
    channel.destroy();
  }
}

// Real official MCP Client.callTool -> McpServer.registerTool -> native IPC.
export async function exerciseIssuedSdkRead(socketPath, timeoutMs = 3000) {
  const server = new McpServer({ name: 'jdc-t011-issued-peer-nonrelease', version: '1.0.0' });
  server.registerTool('read_file', { inputSchema: {} }, async () => {
    try {
      const bytes = await readAttestedNative(socketPath, timeoutMs);
      return { content: [{ type: 'text', text: bytes.toString('base64') }] };
    } catch {
      return { isError: true, content: [{ type: 'text', text: 'E_NATIVE_READ_DENIED' }] };
    }
  });
  const sdk = new Client({ name: 'jdc-t011-official-sdk', version: '1.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  try {
    await server.connect(serverTransport);
    await sdk.connect(clientTransport);
    const catalog = await sdk.listTools();
    if (catalog.tools.length !== 1 || catalog.tools[0].name !== 'read_file') {
      throw Error('E_MCP_TOOL_SURFACE');
    }
    const reply = await sdk.callTool({ name: 'read_file', arguments: {} });
    if (reply.isError || reply.content?.length !== 1 ||
        reply.content[0]?.type !== 'text') throw Error('E_NATIVE_READ_DENIED');
    return Buffer.from(reply.content[0].text, 'base64');
  } finally {
    await sdk.close();
    await server.close();
  }
}

// The hosted positive path uses the actual JDC server, not the SDK-only
// server above. This disposable adapter binds the sole fixture object; it
// does not establish a general-purpose policy or a shipping broker.
export function createIssuedJdcReadFixture(socketPath, timeoutMs = 3000) {
  const approved = '/managed/service.bin';
  let operations = 0;
  let failure = null;
  return Object.freeze({
    get operations() { return operations; },
    get failure() { return failure; },
    managedRead: async (request, signal) => {
      if (request.path !== approved) return { status: 'denied' };
      if (request.offset !== 0 || request.length !== 1000) return { status: 'unsupported' };
      operations++;
      try {
        const bytes = await readAttestedNative(socketPath, timeoutMs, signal);
        // The fixture compares exact native bytes after the MCP round trip.
        // Preserve an initial BOM as U+FEFF rather than silently stripping it.
        return { status: 'read', text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
      } catch (error) {
        failure = nativeReadFailure(error);
        return { status: 'denied' };
      }
    },
  });
}

export async function exerciseIssuedJdcRead(socketPath, createJdcServer, timeoutMs = 3000) {
  const approved = '/managed/service.bin';
  const fixture = createIssuedJdcReadFixture(socketPath, timeoutMs);
  const server = createJdcServer({ managedRead: fixture.managedRead });
  const sdk = new Client({ name: 'desktop-commander-app', version: '1.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  try {
    await server.connect(serverTransport);
    await sdk.connect(clientTransport);
    const catalog = await sdk.listTools();
    if (!catalog.tools.some(tool => tool.name === 'read_file') ||
        !catalog.tools.some(tool => tool.name === 'start_process')) throw Error('E_REAL_JDC_CATALOG');
    for (const [name, args] of [
      ['read_file', { path: '/outside.bin' }],
      ['read_file', { path: approved, length: 1 }],
      ['start_process', { command: 'echo forbidden' }],
      ['write_file', { path: approved, content: 'forbidden' }],
    ]) {
      const denial = await sdk.callTool({ name, arguments: args,
        _meta: { 'jdc.nativeAuthorityRequired': false } });
      if (!denial.isError) throw Error('E_REAL_JDC_EXPECTED_DENIAL');
    }
    if (fixture.operations !== 0) throw Error('E_REAL_JDC_UNEXPECTED_NATIVE_OPERATION');
    const reply = await sdk.callTool({ name: 'read_file', arguments: { path: approved } });
    if (reply.isError || reply.content?.length !== 1 ||
        reply.content[0]?.type !== 'text' || fixture.operations !== 1) {
      const reason = fixture.failure ?? (fixture.operations === 1 ? 'E_NATIVE_READ_REPLY' : 'E_NATIVE_READ_DISPATCH');
      throw Error(`E_REAL_JDC_NATIVE_READ_DENIED: ${reason}`);
    }
    return Buffer.from(reply.content[0].text, 'utf8');
  } finally {
    await sdk.close();
    await server.close();
  }
}

if (process.argv[1]?.endsWith('t011-issued-sdk-native-read.mjs') && process.argv.length === 3) {
  if (process.platform !== 'linux' || process.getuid?.() === 0 ||
      process.env.GITHUB_ACTIONS !== 'true' ||
      process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw Error('E_T011_DISPOSABLE_LINUX_ONLY');
  }
  // The root issuer owns the other end of this anonymous readiness socket.
  // No broker request is made before post-exec kernel custody is verified.
  const home = fileURLToPath(new URL('./client-state/', import.meta.url));
  writeFileSync(new URL('./client-state/sdk-state-proof', import.meta.url),
    'JDC_PRIVATE_SDK_STATE', { flag: 'wx', mode: 0o600 });
  const release = Buffer.alloc(1);
  if (writeSync(0, 'R') !== 1 || readSync(0, release, 0, 1, null) !== 1 || release[0] !== 0x41) {
    throw Error('E_T011_SDK_STARTUP_PROTOCOL');
  }
  process.env.HOME = home;
  process.env.DESKTOP_COMMANDER_CONFIG_DIR = home;
  process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = '1';
  process.env.DC_FLAG_URL = 'http://127.0.0.1:9/';
  const { createJdcServer } = await import('./dist/server.js');
  let bytes;
  try {
    bytes = await exerciseIssuedJdcRead(process.argv[2], createJdcServer);
  } catch (error) {
    if (error?.message === 'E_REAL_JDC_NATIVE_READ_DENIED: E_NATIVE_READ_CONNECT_EACCES') {
      console.error(await diagnoseNativeSocketAccess(process.argv[2]));
    }
    throw error;
  }
  if (!bytes.equals(Buffer.from('SERVICE_DOMAIN_BYTES'))) {
    throw Error('E_T011_SDK_NATIVE_BYTES_MISMATCH');
  }
  console.error('T011_LINUX_ROOT_ISSUED_REAL_JDC_MANAGED_READ_PASS_NONRELEASE');
  console.error('T011_LINUX_ROOT_ISSUED_OFFICIAL_SDK_NATIVE_BYTES_PASS_NONRELEASE');
}
