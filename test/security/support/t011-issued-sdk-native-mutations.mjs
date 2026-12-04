// Nonrelease vertical proof. Local Windows uses a guarded same-token child;
// hosted Linux uses the separately issued client and admitted mount.
import { connect, Socket } from 'node:net';
import { readSync, writeSync, writeFileSync } from 'node:fs';
import { addAbortListener, once } from 'node:events';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

const [socketPath, localHome, scenario, completionPath] = process.argv.slice(2);
const hostedCancellation = process.argv.length === 4 && localHome === '--hosted-cancel-before-commit';
const hosted = process.argv.length === 3 || hostedCancellation;
const inherited = socketPath === '--inherited-channel';
const freshPath = process.platform === 'win32' && !hosted && !inherited &&
  /^\\\\\.\\pipe\\JDC-T011-MUTATION-(?:\d+-\d+|SCM-[0-9a-f]{32}(?:-cancel)?)-fresh$/.test(socketPath ?? '');
const freshCancellation = freshPath && scenario === '--cancel-before-commit' &&
  process.argv.length === 6 && completionPath === socketPath + '-completion';
const windowsCancellation = freshCancellation ||
  (process.platform === 'win32' && inherited && !hosted &&
   scenario === '--cancel-before-commit' && process.argv.length === 6 &&
   /^\\\\\.\\pipe\\JDC-T011-MUTATION-\d+-\d+-completion$/.test(completionPath ?? ''));
const localCancellation = scenario === '--cancel-before-commit' && !hosted &&
  ((process.platform === 'linux' && !inherited) || windowsCancellation);
const fresh = freshPath && ((['--fresh-channel', '--fresh-domain-read', '--fresh-domain-session'].includes(scenario) && process.argv.length === 5) || freshCancellation);
const cancelBeforeCommit = hostedCancellation || localCancellation;
const localDomainSession = process.platform === 'linux' && !hosted && !inherited && scenario === '--local-domain-session' && process.argv.length === 5;
if (scenario && !localCancellation && !fresh && !localDomainSession) throw Error('E_MUTATION_FIXTURE_SCENARIO');
if (inherited && (process.platform !== 'win32' || hosted)) throw Error('E_INHERITED_FIXTURE_PLATFORM');
if (!['linux', 'win32'].includes(process.platform) || !socketPath ||
    (hosted ? (process.platform !== 'linux' || process.getuid?.() === 0 ||
        process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted')
      : (!localHome || process.argv.length !== (windowsCancellation ? 6 : (localCancellation || fresh || localDomainSession) ? 5 : 4)))) {
  throw Error('E_MUTATION_FIXTURE_ARGS');
}
const home = hosted ? fileURLToPath(new URL('../../../client-state/', import.meta.url)) : localHome;
if (hosted) {
  writeFileSync(new URL('../../../client-state/sdk-state-proof', import.meta.url),
    'JDC_PRIVATE_SDK_STATE', { flag: 'wx', mode: 0o600 });
  // Private issuer readiness socket, separate from the mutation transport.
  const release = Buffer.alloc(1);
  if (writeSync(0, 'R') !== 1 || readSync(0, release, 0, 1, null) !== 1 || release[0] !== 0x41) {
    throw Error('E_T011_SDK_STARTUP_PROTOCOL');
  }
}
process.env.HOME = home;
process.env.DESKTOP_COMMANDER_CONFIG_DIR = home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = '1';
process.env.DC_FLAG_URL = 'http://127.0.0.1:9/';
const { createJdcServer, encodeIssuedMutation: encode, exchangeIssuedMutation } = await import('../../../dist/server.js');
let submitted = 0;
let lostAckObserved = false;
let stagedCancellationObserved = false;
const cancellation = cancelBeforeCommit ? new AbortController() : undefined;
// Inherited mode uses the issuer-supplied duplex endpoint as fd 0.
// Fresh mode opens its fixed limited pipe once at the first SDK request.
// stdout/stderr remain separate diagnostic channels.
let issuedChannel = inherited ? new Socket({ fd: 0, readable: true, writable: true }) : undefined;
let issuedReader = issuedChannel?.[Symbol.asyncIterator]();
let issuedReady = false;
async function mutatePersistent(request, signal) {
  if (fresh && !issuedChannel) {
    issuedChannel = connect({ path: socketPath });
    issuedReader = issuedChannel[Symbol.asyncIterator]();
  }
  const bounded = AbortSignal.any([signal, AbortSignal.timeout(25000)]);
  const cancel = addAbortListener(bounded, () => {
    // On Windows libuv retains the original standard descriptor. Send an
    // explicit cancellation only for the forwarded MCP abort, not a timeout.
    if (windowsCancellation && stagedCancellationObserved && signal.aborted) {
      // Fresh channels stay open until the native peer acknowledges the
      // cancellation by disconnecting. The inherited fixture retains its
      // original close semantics.
      issuedChannel.write('X', error => {
        if (!fresh || error) issuedChannel.destroy(new Error('E_CHANNEL_CANCELLED'));
      });
    } else {
      issuedChannel.destroy(new Error('E_CHANNEL_CANCELLED'));
    }
  });
  try {
    bounded.throwIfAborted();
    // Signal readiness only when the real SDK dispatcher first reaches the
    // transport; startup time is not part of the per-frame service deadline.
    if (!issuedReady) {
      await new Promise((resolve, reject) => issuedChannel.write('R', error => error ? reject(error) : resolve()));
      issuedReady = true;
    }
    const challenge = await issuedReader.next();
    if (challenge.done || challenge.value.length !== 1 || challenge.value[0] !== 0x43)
      throw Error('E_CHALLENGE');
    await new Promise((resolve, reject) => issuedChannel.write(encode(request), error => error ? reject(error) : resolve()));
    const reply = await issuedReader.next();
    if (windowsCancellation && !reply.done && reply.value.length === 1 && reply.value[0] === 0x53) {
      if (stagedCancellationObserved) throw Error('E_DUPLICATE_STAGE');
      stagedCancellationObserved = true;
      // Cancel the actual MCP request. Its forwarded abort signal must
      // deliver the explicit cancellation frame before native disconnection.
      cancellation.abort(new Error('E_TEST_CANCEL_AT_STAGED_BOUNDARY'));
      await issuedReader.next();
      bounded.throwIfAborted();
      throw Error('E_CANCELLATION_NOT_PROPAGATED');
    }
    bounded.throwIfAborted();
    if (reply.done) {
      lostAckObserved = true;
      return { status: 'recovery-required' };
    }
    if (reply.value.length !== 1 || ![0x41, 0x44].includes(reply.value[0]))
      throw Error('E_RESULT');
    await new Promise((resolve, reject) => issuedChannel.write('K', error => error ? reject(error) : resolve()));
    return { status: reply.value[0] === 0x41 ? 'committed' : 'denied' };
  } catch {
    issuedChannel.destroy();
    return { status: 'recovery-required' };
  } finally {
    cancel[Symbol.dispose]();
  }
}
async function mutate(request, signal) {
  submitted++;
  if (inherited || fresh) return mutatePersistent(request, signal);
  const timeoutMs = process.platform === 'win32' ? 25000 : hosted ? 12000 : 5000;
  if (!cancelBeforeCommit) {
    const result = await exchangeIssuedMutation(
      bounded => connect({ path: socketPath, signal: bounded }),
      request, signal, timeoutMs, process.platform === 'win32',
    );
    lostAckObserved ||= result.lostAck;
    return { status: result.status };
  }
  // The staged-cancellation sentinel is fixture-only, not a shipping wire
  // command. All normal fresh exchanges use the runtime above.
  const bounded = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]);
  const channel = connect({ path: socketPath, signal: bounded });
  let challenged = false;
  let result;
  try {
    for await (const chunk of channel) {
      for (const byte of chunk) {
        if (!challenged) {
          if (byte !== 0x43) throw Error('E_CHALLENGE');
          challenged = true;
          channel.write(encode(request));
        } else {
          if (cancelBeforeCommit && byte === 0x53 && result === undefined && !stagedCancellationObserved) {
            stagedCancellationObserved = true;
            // Use the real MCP SDK request's cancellation path, not a
            // fabricated native cancellation flag or a killed process.
            cancellation.abort(new Error('E_TEST_CANCEL_AT_STAGED_BOUNDARY'));
            continue;
          }
          if (result !== undefined) throw Error('E_DUPLICATE_RESULT');
          result = byte;
          // On Windows prove the response was consumed before the server
          // closes this instance. Linux keeps its existing wire protocol.
          if (process.platform === 'win32' && (byte === 0x41 || byte === 0x44)) channel.write('K');
        }
      }
    }
    if (challenged && result === undefined) lostAckObserved = true;
    if (result === 0x41) return { status: 'committed' };
    if (result === 0x44) return { status: 'denied' };
    return { status: 'recovery-required' };
  } catch {
    return { status: 'recovery-required' };
  } finally {
    channel.destroy();
  }
}
// Only independently admitted storage fixtures exercise the new read wire.
// The original same-token local and cancellation scenarios stay unchanged.
const admittedRead = !cancelBeforeCommit && (hosted || localDomainSession ||
  (fresh && (['--fresh-domain-read', '--fresh-domain-session'].includes(scenario) || /\\JDC-T011-MUTATION-SCM-[0-9a-f]{32}-fresh$/.test(socketPath))));
const { createIssuedDomainReadOperation, encodeIssuedDomainRead, readIssuedDomainBytes,
  readIssuedReadReply } = await import('../../../dist/security/issued-native-channel.js');
let readSubmitted = 0;
async function readDomain(path, signal) {
  readSubmitted++;
  if (!fresh) return readIssuedDomainBytes(
    bounded => connect({ path: socketPath, signal: bounded }), path, 12000, signal);
  const bounded = AbortSignal.any([signal, AbortSignal.timeout(25000)]);
  const cancel = addAbortListener(bounded, () => issuedChannel?.destroy(new Error('E_READ_CANCELLED')));
  try {
    bounded.throwIfAborted();
    if (!issuedChannel || !issuedReady) throw Error('E_READ_CHANNEL_NOT_READY');
    const challenge = await issuedReader.next();
    if (challenge.done || challenge.value.length !== 1 || challenge.value[0] !== 0x43)
      throw Error('E_READ_CHALLENGE');
    await new Promise((resolve, reject) => issuedChannel.write(encodeIssuedDomainRead(path), error => error ? reject(error) : resolve()));
    const reply = await readIssuedReadReply(issuedReader, bounded, false);
    await new Promise((resolve, reject) => issuedChannel.write('K', error => error ? reject(error) : resolve()));
    bounded.throwIfAborted();
    return reply;
  } catch (error) {
    issuedChannel?.destroy();
    throw error;
  } finally {
    cancel[Symbol.dispose]();
  }
}
const server = createJdcServer({ managedMutation: mutate,
  ...(admittedRead ? { managedRead: createIssuedDomainReadOperation(readDomain) } : {}) });
const sdk = new Client({ name: 'desktop-commander-app', version: '1.0.0' });
const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
const write = (path, content, mode) =>
  sdk.callTool({ name: 'write_file', arguments: mode === undefined ? { path, content } : { path, content, mode } });
const text = result => result.content[0].text;
try {
  await server.connect(serverTransport);
  await sdk.connect(clientTransport);
  if (cancelBeforeCommit) {
    // Separate test-owned completion channel keeps the issuing process
    // alive until the journal verdict is observed. Not an authority grant.
    const completion = connect({
      path: windowsCancellation ? completionPath : socketPath + '.completion',
      signal: AbortSignal.timeout(15000)
    });
    try {
      if (windowsCancellation) {
        await once(completion, 'connect');
        await new Promise((resolve, reject) => completion.write('R', error => error ? reject(error) : resolve()));
      }
      await assert.rejects(sdk.callTool({ name: 'write_file', arguments: {
        path: '/managed/cancelled.txt', content: 'MUST-NOT-PUBLISH'
      } }, undefined, { signal: cancellation.signal }));
      assert.equal(stagedCancellationObserved, true, 'cancellation must follow the native staging event');
      let verdict = '';
      for await (const chunk of completion) {
        assert.equal(verdict.length + chunk.length, 1, 'one completion byte required');
        verdict += chunk.toString('ascii');
        if (windowsCancellation) {
          assert.equal(verdict, 'V');
          await new Promise((resolve, reject) => completion.write('K', error => error ? reject(error) : resolve()));
        }
      }
      assert.equal(verdict, 'V', 'native service must confirm terminal journal verdict');
      assert.equal(text(await write('/managed/cancelled.txt', 'RETRY')), 'E_NATIVE_MUTATION_OUTCOME_UNKNOWN');
      assert.equal(submitted, 1, 'cancelled submitted operation must not be retried');
      console.error(windowsCancellation
        ? 'T011_WINDOWS_REAL_SDK_CANCELLED_BEFORE_COMMIT_PASS_NONRELEASE'
        : hostedCancellation
          ? 'T011_LINUX_ROOT_ISSUED_SDK_CANCELLED_BEFORE_COMMIT_PASS_NONRELEASE'
          : 'T011_LINUX_REAL_SDK_CANCELLED_BEFORE_COMMIT_PASS_NONRELEASE');
    } finally {
      completion.destroy();
    }
  } else if (scenario === '--fresh-domain-session' || localDomainSession) {
    // The issuer has no fixed operation/name/content plan. The independent
    // test owner checks exact native bytes and the terminal journal.
    const read = path => sdk.callTool({ name: 'read_file', arguments: { path } });
    const a = '/managed/session-2026.txt';
    const b = '/managed/session-final.txt';
    assert.equal(text(await write('/outside.txt', 'never')), 'E_NATIVE_MUTATION_UNSUPPORTED');
    assert.equal(submitted, 0);
    assert.equal(text(await write(a, 'ONE')), 'NATIVE_MUTATION_COMMITTED');
    assert.equal(text(await read(a)), 'ONE');
    assert.equal(text(await write(a, 'COLLISION')), 'E_NATIVE_MUTATION_DENIED');
    assert.equal(text(await write(a, '-TWO', 'append')), 'NATIVE_MUTATION_COMMITTED');
    assert.equal(text(await read(a)), 'ONE-TWO');
    assert.equal(text(await write(a, 'REVISED', 'rewrite')), 'NATIVE_MUTATION_COMMITTED');
    assert.equal(text(await sdk.callTool({ name: 'move_file', arguments: { source: a, destination: b } })), 'NATIVE_MUTATION_COMMITTED');
    assert.equal(text(await read(a)), 'E_NATIVE_READ_DENIED');
    assert.equal(text(await read(b)), 'REVISED');
    assert.equal(text(await read('/outside.txt')), 'E_NATIVE_READ_DENIED');
    assert.equal(submitted, 5);
    assert.equal(readSubmitted, 4);
    console.error('T011_' + (localDomainSession ? 'LINUX' : 'WINDOWS') + '_LOCAL_DOMAIN_SESSION_SDK_PASS_NONRELEASE');
  } else {
  assert.equal(text(await write('/outside.txt', 'never')), 'E_NATIVE_MUTATION_UNSUPPORTED');
  assert.equal(submitted, 0);
  assert.equal(text(await write('/managed/ungranted.txt', 'never')), 'E_NATIVE_MUTATION_DENIED');
  const read = (path, options = {}) => sdk.callTool({ name: 'read_file', arguments: { path, ...options } });
  if (admittedRead) {
    assert.equal(text(await read('/outside.txt')), 'E_NATIVE_READ_DENIED');
    assert.equal(text(await read('/managed/report.txt', { offset: 1 })), 'E_NATIVE_READ_UNSUPPORTED');
    assert.equal(readSubmitted, 0);
  }
  for (const [mutate, name, expected] of [
    [() => write('/managed/report.txt', 'BEGIN'), 'report.txt', 'BEGIN'],
    [() => write('/managed/report.txt', '-APPEND', 'append'), 'report.txt', 'BEGIN-APPEND'],
    [() => write('/managed/report.txt', 'REWRITE', 'rewrite'), 'report.txt', 'REWRITE'],
    [() => sdk.callTool({ name: 'move_file', arguments: { source: '/managed/report.txt', destination: '/managed/final.txt' } }), 'final.txt', 'REWRITE'],
  ]) {
    const reply = await mutate();
    assert.equal(reply.isError, false);
    assert.equal(text(reply), 'NATIVE_MUTATION_COMMITTED');
    if (admittedRead) {
      const observed = await read('/managed/' + name);
      assert.equal(observed.isError, false);
      assert.equal(text(observed), expected);
      if (name === 'final.txt') assert.equal(text(await read('/managed/report.txt')), 'E_NATIVE_READ_DENIED');
    }
  }
  if (admittedRead) assert.equal(readSubmitted, 5);
  assert.equal(text(await write('/managed/final.txt', '-LOST', 'append')), 'E_NATIVE_MUTATION_OUTCOME_UNKNOWN');
  assert.equal(lostAckObserved, true, 'must observe actual EOF without acknowledgment, not a timeout');
  assert.equal(text(await write('/managed/final.txt', '-RETRY', 'append')), 'E_NATIVE_MUTATION_OUTCOME_UNKNOWN');
  assert.equal(submitted, 6, 'must never submit after lost acknowledgment');
  console.error(inherited ? 'T011_WINDOWS_LOCAL_ISSUER_CONNECTED_SDK_MUTATION_CLIENT_PASS_NONRELEASE' : hosted ? 'T011_LINUX_ROOT_ISSUED_SDK_MUTATION_CLIENT_PASS_NONRELEASE' : `T011_${process.platform === 'win32' ? 'WINDOWS' : 'LINUX'}_LOCAL_REAL_JDC_JOURNALED_MUTATIONS_PASS_NONRELEASE`);
  }
} finally {
  issuedChannel?.destroy();
  await sdk.close();
  await server.close();
}
