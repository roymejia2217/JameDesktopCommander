// Local same-token Rust issuer fixture only; never staged for SCM or release.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { exerciseOfficialTunnelRead, exerciseOfficialTunnelDomain } from './t011-official-tunnel-read.mjs';

try {
  const pipe = process.argv[2];
  const domain = process.argv.length === 4 && process.argv[3] === '--domain-session';
  const fixed = process.argv.length === 3 && /^\\\\\.\\pipe\\JDC-T011-SCM-SDK-[0-9a-f]{32}$/.test(pipe ?? '');
  const session = domain && /^\\\\\.\\pipe\\JDC-T011-MUTATION-\d+-\d+-fresh$/.test(pipe ?? '');
  if (process.platform !== 'win32' || (!fixed && !session) ||
      !process.env.DESKTOP_COMMANDER_CONFIG_DIR || !process.env.JDC_T011_OFFICIAL_TUNNEL_BIN) {
    throw Error('E_LOCAL_TUNNEL_FIXED_CLIENT_REQUIRED');
  }
  const runtime = await import('../../../dist/server.js');
  if (session) {
    await exerciseOfficialTunnelDomain(process.env.JDC_T011_OFFICIAL_TUNNEL_BIN, pipe, runtime);
    process.exit(20);
  }
  const bytes = await exerciseOfficialTunnelRead(process.env.JDC_T011_OFFICIAL_TUNNEL_BIN, pipe, runtime);
  assert.deepEqual(bytes, Buffer.from('SERVICE_DOMAIN_BYTES'));
  process.exit(20);
} catch (error) {
  // Local disposable acceptance diagnostics only. Never print TLS keys,
  // native response bytes, paths or arbitrary exception messages.
  if (process.argv[3] === '--domain-session') {
    const state = process.env.DESKTOP_COMMANDER_CONFIG_DIR;
    if (state && path.isAbsolute(state) && path.basename(state) === 'client-state') {
      const location = String(error?.stack ?? '').split('\n').find(line => line.includes('t011-official-tunnel-read.mjs'));
      const reason = error?.code === 'ERR_ASSERTION' ? (typeof error.actual === 'string' && /^[A-Z_]{1,80}$/.test(error.actual) ? error.actual : 'ASSERTION_FAILED') : String(error?.code ?? error?.name ?? 'UNKNOWN');
      writeFileSync(path.join(state, 'domain-verdict'), JSON.stringify({ reason, location: location?.match(/\.mjs:\d+:\d+/)?.[0] }), { flag: 'wx' });
    }
  }
  process.exit(1);
}
