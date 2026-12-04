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

test('domain read uses a bounded versioned request and exact terminal bytes', async () => {
  const { createIssuedDomainReadOperation, encodeIssuedDomainRead, readIssuedDomainBytes } = await import('../dist/security/issued-native-channel.js');
  const name = '/managed/report.txt';
  const pathBytes = Buffer.from(name);
  const wire = Buffer.alloc(10 + pathBytes.length);
  wire.writeUInt32BE(wire.length - 4);
  wire[4] = 5; wire[5] = 1;
  wire.writeUInt32BE(pathBytes.length, 6); pathBytes.copy(wire, 10);
  assert.deepEqual(encodeIssuedDomainRead(name), wire);
  for (const path of ['/outside.txt', '/managed/../report.txt', '/managed/CON.txt', '/managed/.jdc-state', '/managed/a.bin', '/managed/a.txt:stream', '/managed/_hidden.txt', '/managed/-hidden.txt', '/managed/report.txt\n', '/managed/report.TXT']) {
    assert.throws(() => encodeIssuedDomainRead(path));
  }
  for (const [reply, expected] of [
    [Buffer.from([0x41, 0, 0, 0, 3, 0x61, 0x62, 0x63]), { status: 'read', text: 'abc' }],
    [Buffer.from('D'), { status: 'denied' }],
    [Buffer.from([0x41, 0, 0, 0, 3, 0x61]), { status: 'denied' }],
    [Buffer.from([0x41, 0, 0, 0, 0, 0x61]), { status: 'denied' }],
    [Buffer.from([0x41, 0, 0, 0, 1, 0xff]), { status: 'denied' }],
  ]) {
    await withChannel(socket => {
      socket.write('C');
      let received = Buffer.alloc(0);
      socket.on('data', chunk => {
        received = Buffer.concat([received, chunk]);
        if (received.length >= wire.length) {
          assert.deepEqual(received, wire);
          socket.write(reply.subarray(0, 1));
          socket.end(reply.subarray(1));
        }
      });
    }, async (open, count) => {
      const read = createIssuedDomainReadOperation((path, signal) => readIssuedDomainBytes(open, path, 3000, signal));
      const signal = new AbortController().signal;
      assert.deepEqual(await read({ path: '/outside.txt', offset: 0, length: 1000 }, signal), { status: 'denied' });
      assert.deepEqual(await read({ path: name, offset: 1, length: 1000 }, signal), { status: 'unsupported' });
      assert.equal(count(), 0);
      assert.deepEqual(await read({ path: name, offset: 0, length: 1000 }, signal), expected);
      assert.equal(count(), 1);
    });
  }
});

test('domain read acknowledges a complete frame before waiting for EOF on a one-shot pipe', async () => {
  const { readIssuedDomainBytes, encodeIssuedDomainRead } = await import('../dist/security/issued-native-channel.js');
  const path = '/managed/ack.txt';
  for (const extra of [false, true]) {
    await withChannel(socket => {
      socket.write('C');
      let request = Buffer.alloc(0);
      const expected = encodeIssuedDomainRead(path);
      function receive(chunk) {
        request = Buffer.concat([request, chunk]);
        if (request.length < expected.length) return;
        socket.off('data', receive);
        assert.deepEqual(request, expected);
        socket.once('data', ack => {
          assert.deepEqual(ack, Buffer.from('K'));
          socket.end(extra ? 'X' : '');
        });
        socket.write(Buffer.from([0x41, 0, 0, 0, 2, 0x6f, 0x6b]));
      }
      socket.on('data', receive);
    }, async open => {
      const pending = readIssuedDomainBytes(open, path, 1500, undefined, true);
      if (extra) await assert.rejects(pending, /E_NATIVE_READ_DENIED/);
      else assert.deepEqual(await pending, Buffer.from('ok'));
    });
  }
});

test('persistent issued domain serializes reads and mutations and never reconnects after uncertainty', async () => {
  const { createIssuedPersistentDomainOperations, encodeIssuedDomainRead, encodeIssuedMutation } = await import('../dist/security/issued-native-channel.js');
  const signal = new AbortController().signal;
  const path = '/managed/report.txt';
  const read = { path, offset: 0, length: 1000 };
  const write = { kind: 'write', path, mode: 'create', content: 'abc' };
  let entered, release;
  const reading = new Promise(resolve => { entered = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  let peerDone;
  await withChannel(socket => {
    peerDone = (async () => {
      const reader = socket[Symbol.asyncIterator]();
      const expect = async bytes => assert.deepEqual((await reader.next()).value, bytes);
      await expect(Buffer.from('R'));
      socket.write('C');
      await expect(encodeIssuedDomainRead(path));
      entered(); await resume;
      socket.write(Buffer.from([0x41, 0, 0, 0, 3, 97, 98, 99]));
      await expect(Buffer.from('K'));
      socket.write('C');
      await expect(encodeIssuedMutation(write));
      socket.write('D');
      await expect(Buffer.from('K'));
      socket.write('C');
      await expect(encodeIssuedMutation(write));
      socket.end(); // submitted, but no authoritative result
    })();
  }, async (open, count) => {
    const owner = createIssuedPersistentDomainOperations(open, 3000);
    try {
      assert.deepEqual(await owner.managedRead({ ...read, path: '/outside.txt' }, signal), { status: 'denied' });
      assert.equal(count(), 0);
      const pending = owner.managedRead(read, signal);
      await reading;
      assert.deepEqual(await owner.managedMutation(write, signal), { status: 'denied' });
      assert.deepEqual(await owner.managedRead(read, signal), { status: 'denied' });
      release();
      assert.deepEqual(await pending, { status: 'read', text: 'abc' });
      assert.deepEqual(await owner.managedMutation(write, signal), { status: 'denied' });
      assert.deepEqual(await owner.managedMutation(write, signal), { status: 'recovery-required' });
      assert.deepEqual(await owner.managedRead(read, signal), { status: 'denied' });
      assert.deepEqual(await owner.managedMutation(write, signal), { status: 'recovery-required' });
      assert.equal(count(), 1);
      await peerDone;
    } finally { release(); owner.close(); }
  });
});