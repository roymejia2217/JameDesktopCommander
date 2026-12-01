// Disposable PKI for transport acceptance. No production enrollment or OS
// origin grant: a process with the private key can impersonate the client.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { createServer, request } from 'node:https';
import { once } from 'node:events';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

export async function makeFixturePki(dir) {
  const openssl = process.env.JDC_T011_OPENSSL_BIN;
  assert.ok(openssl && path.isAbsolute(openssl), 'explicit OpenSSL executable required');
  const run = (...args) => execFileSync(openssl, args, { cwd: dir, stdio: 'ignore', timeout: 10000, windowsHide: true });
  run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-sha256',
    '-subj', '/CN=JDC Disposable CA', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', 'ca.key', '-out', 'ca.pem');
  for (const name of ['server', 'host', 'wrong']) {
    const server = name === 'server';
    await writeFile(path.join(dir, name + '.ext'), 'basicConstraints=critical,CA:FALSE\n' +
      'keyUsage=critical,digitalSignature,keyEncipherment\n' +
      'extendedKeyUsage=' + (server ? 'serverAuth\nsubjectAltName=IP:127.0.0.1\n' : 'clientAuth\n'), { mode: 0o600 });
    run('req', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-subj', '/CN=JDC Disposable ' + name,
      '-keyout', name + '.key', '-out', name + '.csr');
    run('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
      '-CAcreateserial', '-days', '1', '-sha256', '-extfile', name + '.ext', '-out', name + '.pem');
  }
  const read = name => readFile(path.join(dir, name));
  const pair = async name => ({ cert: await read(name + '.pem'), key: await read(name + '.key') });
  return { ca: await read('ca.pem'), server: await pair('server'), host: await pair('host'), wrong: await pair('wrong'),
    caFile: path.join(dir, 'ca.pem'), hostCert: path.join(dir, 'host.pem'), hostKey: path.join(dir, 'host.key') };
}

export function createPinnedFixtureServer(pki, handler) {
  const pin = new X509Certificate(pki.host.cert).fingerprint256;
  return createServer({
    ...pki.server, ca: pki.ca, requestCert: true, rejectUnauthorized: true,
    minVersion: 'TLSv1.2', handshakeTimeout: 5000, requestTimeout: 10000,
  }, (req, res) => {
    const peer = req.socket.getPeerCertificate();
    if (!req.socket.authorized || peer.fingerprint256 !== pin) {
      res.writeHead(403, { Connection: 'close' }).end();
      return;
    }
    handler(req, res);
  });
}

export async function closePinnedFixtureServer(server) {
  if (!server?.listening) return;
  const closed = once(server, 'close');
  server.close();
  // The accepted read has finished; no long-lived stream may hold the proof open.
  server.closeAllConnections();
  await closed;
}

export async function requestFixtureEndpoint(port, ca, pair = {}) {
  return new Promise((resolve, reject) => {
    const req = request({ hostname: '127.0.0.1', port, path: '/mcp',
      method: 'POST', ca, ...pair, rejectUnauthorized: true, agent: false, timeout: 5000 }, res => {
      res.resume();
      res.once('end', () => resolve(res.statusCode));
      res.once('error', reject);
    });
    req.once('timeout', () => req.destroy(Error('E_FIXTURE_TLS_TIMEOUT')));
    req.once('error', reject);
    req.end();
  });
}
