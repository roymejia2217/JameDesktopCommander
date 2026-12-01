// Only the disposable hosted root issuer may start this fixed-object endpoint.
// The official tunnel is separately started by systemd, never by this process.
import assert from 'node:assert/strict';
import { writeSync, writeFileSync, readFileSync } from 'node:fs';
import { once } from 'node:events';
import { addAbortSignal } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { awaitIssuerRelease } from './t011-issued-sdk-native-read.mjs';

assert.equal(process.platform, 'linux');
assert.notEqual(process.getuid(), 0);
assert.equal(process.env.GITHUB_ACTIONS, 'true');
assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted');
assert.equal(process.argv.length, 3);
const home = fileURLToPath(new URL('./client-state/', import.meta.url));
writeFileSync(new URL('./client-state/sdk-state-proof', import.meta.url),
  'JDC_PRIVATE_SDK_STATE', { flag: 'wx', mode: 0o600 });
assert.equal(writeSync(0, 'R'), 1);
await awaitIssuerRelease(addAbortSignal(AbortSignal.timeout(5000), process.stdin));
process.env.HOME = home;
process.env.DESKTOP_COMMANDER_CONFIG_DIR = home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = '1';
process.env.DC_FLAG_URL = 'http://127.0.0.1:9/';
const { createJdcServer } = await import('./dist/server.js');
const { createManagedFixtureEndpoint } = await import('./t011-official-tunnel-read.mjs');
const read = name => readFileSync(new URL(name, import.meta.url));
const pki = {
  ca: read('./managed-pki/ca.pem'),
  host: { cert: read('./managed-pki/host.pem') },
  server: { cert: read('./managed-pki/server.pem'), key: read('./client-state/server.key') },
};
let resolveRead;
const completed = new Promise(resolve => { resolveRead = resolve; });
const endpoint = createManagedFixtureEndpoint(pki, process.argv[2], createJdcServer, resolveRead);
const server = endpoint.server;
let timer;
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  console.error('T011_MANAGED_ENDPOINT_READY:' + server.address().port);
  const bytes = await Promise.race([completed, new Promise((_, reject) => {
    timer = setTimeout(() => reject(Error('E_MANAGED_TUNNEL_READ_TIMEOUT')), 45000);
  })]);
  assert.equal(bytes, 'SERVICE_DOMAIN_BYTES');
  assert.equal(endpoint.binding.operations, 1);
  console.error('T011_LINUX_MANAGED_TUNNEL_EXACT_BYTES_NONRELEASE');
} finally {
  clearTimeout(timer);
  if (server.listening) {
    const closed = once(server, 'close');
    server.close();
    server.closeIdleConnections();
    await closed;
  }
}
