import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer, connect } from 'node:net';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { unlink } from 'node:fs/promises';

async function withChannel(handler, run) {
  const socketPath = process.platform === 'win32'
    ? '\\\\.\\pipe\\rdc-issued-' + randomUUID()
    : path.join(tmpdir(), 'rdc-issued-' + randomUUID() + '.sock');
  const sockets = new Set();
  let connections = 0;
  const server = createServer(socket => {
    connections++;
    sockets.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => sockets.delete(socket));
    handler(socket);
  });
  try {
    server.listen(socketPath);
    await once(server, 'listening');
    await run(signal => connect({ path: socketPath, signal }), () => connections);
  } finally {
    for (const socket of sockets) socket.destroy();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    if (process.platform !== 'win32') await unlink(socketPath).catch(error => {
      if (error.code !== 'ENOENT') throw error;
    });
  }
}

test('issued native runtime reads exact framed bytes only for the enrolled logical object', async () => {
  const { createIssuedNativeReadOperation, readIssuedNativeBytes } = await import('../dist/security/issued-native-channel.js');
  const text = '\uFEFFexact bytes';
  const bytes = Buffer.from(text);
  await withChannel(socket => {
    socket.write('C');
    socket.once('data', request => {
      assert.deepEqual(request, Buffer.from('R'));
      const header = Buffer.alloc(5);
      header[0] = 0x41;
      header.writeUInt32BE(bytes.length, 1);
      socket.write(header.subarray(0, 2));
      socket.end(Buffer.concat([header.subarray(2), bytes]));
    });
  }, async (open, count) => {
    const read = createIssuedNativeReadOperation('/managed/service.bin', signal => readIssuedNativeBytes(open, 3000, signal));
    const signal = new AbortController().signal;
    assert.deepEqual(await read({ path: '/outside.bin', offset: 0, length: 1000 }, signal), { status: 'denied' });
    assert.deepEqual(await read({ path: '/managed/service.bin', offset: 1, length: 1000 }, signal), { status: 'unsupported' });
    assert.equal(count(), 0);
    assert.deepEqual(await read({ path: '/managed/service.bin', offset: 0, length: 1000 }, signal), { status: 'read', text });
    assert.equal(count(), 1);
  });
});

test('malformed or truncated native read frames cannot disclose a prefix', async () => {
  const { readIssuedNativeBytes } = await import('../dist/security/issued-native-channel.js');
  for (const reply of [Buffer.from([0x41, 0, 0, 0, 2, 0x61]), Buffer.from([0x41, 0, 0, 0, 0, 0x61]), Buffer.from([0x41, 0, 0x20, 0, 0])]) {
    await withChannel(socket => {
      socket.write('C');
      socket.once('data', () => socket.end(reply));
    }, async open => {
      await assert.rejects(readIssuedNativeBytes(open, 3000), /E_NATIVE_READ_DENIED/);
    });
  }
});

test('issued native mutation preserves exact frames and distinguishes denial from missing acknowledgement', async () => {
  const { exchangeIssuedMutation } = await import('../dist/security/issued-native-channel.js');
  const request = { kind: 'write', path: '/managed/report.txt', content: 'abc', mode: 'append' };
  const field = Buffer.from(request.path);
  const frame = Buffer.alloc(4 + 1 + 4 + field.length + 4 + 3);
  frame.writeUInt32BE(frame.length - 4);
  frame[4] = 2;
  frame.writeUInt32BE(field.length, 5);
  field.copy(frame, 9);
  frame.writeUInt32BE(3, 9 + field.length);
  frame.write('abc', 13 + field.length);
  for (const [wire, status, lostAck] of [['A', 'committed', false], ['D', 'denied', false], ['', 'recovery-required', true], ['AA', 'recovery-required', false]]) {
    await withChannel(socket => {
      socket.write('C');
      let received = Buffer.alloc(0);
      socket.on('data', chunk => {
        received = Buffer.concat([received, chunk]);
        if (received.length >= frame.length) {
          assert.deepEqual(received, frame);
          socket.end(wire);
        }
      });
    }, async (open, count) => {
      assert.deepEqual(await exchangeIssuedMutation(open, request, new AbortController().signal, 3000, false), { status, lostAck });
      assert.equal(count(), 1);
    });
  }
});
