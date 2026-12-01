// Local same-token Rust issuer fixture only; never staged for SCM or release.
import assert from 'node:assert/strict';
import { exerciseOfficialTunnelRead } from './t011-official-tunnel-read.mjs';

try {
  const pipe = process.argv[2];
  if (process.platform !== 'win32' || process.argv.length !== 3 ||
      typeof pipe !== 'string' || !/^\\\\\.\\pipe\\JDC-T011-SCM-SDK-[0-9a-f]{32}$/.test(pipe) ||
      !process.env.DESKTOP_COMMANDER_CONFIG_DIR || !process.env.JDC_T011_OFFICIAL_TUNNEL_BIN) {
    throw Error('E_LOCAL_TUNNEL_FIXED_CLIENT_REQUIRED');
  }
  const { createJdcServer } = await import('../../../dist/server.js');
  const bytes = await exerciseOfficialTunnelRead(process.env.JDC_T011_OFFICIAL_TUNNEL_BIN, pipe, createJdcServer);
  assert.deepEqual(bytes, Buffer.from('SERVICE_DOMAIN_BYTES'));
  process.exit(20);
} catch {
  process.exit(1);
}
