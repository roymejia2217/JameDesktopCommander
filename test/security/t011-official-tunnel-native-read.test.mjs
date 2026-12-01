// Nonshipping transport acceptance using the real pinned client, JDC MCP
// server and a synthetic native IPC endpoint. No host-authentication claim.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { unlink } from 'node:fs/promises';
import { createJdcServer } from '../../dist/server.js';
import * as transportFixture from './support/t011-official-tunnel-read.mjs';

test('pinned MCP HTTPS endpoint rejects missing and wrong certificates before dispatch', { timeout: 20000 }, async () => {
  assert.equal(typeof transportFixture.verifyPinnedMcpChannel, 'function',
    'authenticated channel must be exercised before native read');
  await transportFixture.verifyPinnedMcpChannel();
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
    assert.deepEqual(await transportFixture.exerciseOfficialTunnelRead(binary, socket, createJdcServer), bytes);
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
