// Fixed startup entrypoint for the independently issued SCM host child.
// The native service verifies installed payload and key custody before
// launching this process. This is never an ordinary CLI or MCP command.
import { open } from 'node:fs/promises';
import { startInheritedInteractionHost } from './security/inherited-interaction-host.js';

async function read(name: string, limit: number): Promise<Buffer> {
    const file = await open(new URL('../pki/' + name, import.meta.url), 'r');
    try {
        const info = await file.stat();
        if (!info.isFile() || info.size < 1 || info.size > limit) throw Error('E_INTERACTION_PKI');
        const bytes = await file.readFile();
        if (bytes.length !== info.size) throw Error('E_INTERACTION_PKI');
        return bytes;
    } finally { await file.close(); }
}

async function main(): Promise<void> {
    if (process.platform !== 'win32' || process.argv.length !== 2) throw Error('E_INTERACTION_STARTUP');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(await read('port.txt', 5));
    const port = Number(text);
    if (!Number.isInteger(port) || port < 1024 || port > 65535 || String(port) !== text) {
        throw Error('E_INTERACTION_STARTUP');
    }
    const pki = {
        ca: await read('ca.pem', 65536),
        server: { cert: await read('server.pem', 65536), key: await read('server.key', 65536) },
        host: { cert: await read('host.pem', 65536) },
    };
    const grant = new AbortController();
    const owner = await startInheritedInteractionHost(pki, port, grant.signal);
    try { await owner.closed; }
    finally { grant.abort(); await owner.close(); }
}

void main().catch(() => {
    // Never disclose certificate/key data, installed paths or request content.
    process.stderr.write('E_INTERACTION_HOST_STARTUP_OR_SHUTDOWN\n');
    process.exitCode = 1;
});
