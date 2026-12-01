// Disposable cross-SCM issued Node endpoint. The official host is a third
// independently managed service; this restricted child never launches a process.
import assert from 'node:assert/strict';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import path from 'node:path';
import { createManagedFixtureEndpoint } from './t011-official-tunnel-read.mjs';

try {
  const pipe = process.argv[2];
  const state = process.env.DESKTOP_COMMANDER_CONFIG_DIR;
  if (process.platform !== 'win32' || process.argv.length !== 3 ||
      !/^\\\\\.\\pipe\\JDC-T011-SCM-SDK-[0-9a-f]{32}$/.test(pipe) ||
      !state || !path.isAbsolute(state) || path.basename(state) !== 'sdk-managed-state') {
    throw Error('E_SCM_MANAGED_CLIENT_REQUIRED');
  }
  const root = path.join(path.dirname(state), 'sdk-pki');
  const read = name => readFileSync(path.join(root, name));
  const ports = read('host-plan.txt').toString('ascii').split('\n');
  assert.equal(ports.length, 2);
  const [control, port] = ports.map(value => {
    const n = Number(value);
    assert.ok(Number.isInteger(n) && n >= 1024 && n <= 65535 && String(n) === value);
    return n;
  });
  assert.notEqual(control, port);
  const { createJdcServer } = await import('../../../dist/server.js');
  const pki = { ca: read('ca.pem'), host: { cert: read('host.pem') },
    server: { cert: read('server.pem'), key: read('server.key') } };
  let resolveRead;
  const completed = new Promise(resolve => { resolveRead = resolve; });
  const endpoint = createManagedFixtureEndpoint(pki, pipe, createJdcServer, resolveRead);
  let timer;
  try {
    endpoint.server.listen(port, '127.0.0.1');
    await once(endpoint.server, 'listening');
    // Publish readiness only after the real TLS listener has bound. This
    // marker orders service startup; it does not authenticate a request.
    const pending = path.join(state, 'host-ready.pending');
    writeFileSync(pending, 'JDC_MANAGED_SDK_READY', { flag: 'wx' });
    renameSync(pending, path.join(state, 'host-ready'));
    const bytes = await Promise.race([completed, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error('E_SCM_MANAGED_READ_TIMEOUT')), 42000);
    })]);
    assert.equal(bytes, 'SERVICE_DOMAIN_BYTES');
    assert.equal(endpoint.binding.operations, 1);
  } finally {
    clearTimeout(timer);
    if (endpoint.server.listening) {
      const closed = once(endpoint.server, 'close');
      endpoint.server.close();
      endpoint.server.closeAllConnections();
      await closed;
    }
  }
  process.exit(21);
} catch {
  process.exit(1);
}
