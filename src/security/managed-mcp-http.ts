import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import type { Socket } from 'node:net';
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http';
import { createServer, type Server as HttpsServer } from 'node:https';
import { TLSSocket } from 'node:tls';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

export type ManagedMcpTls = Readonly<{
    ca: Buffer | string;
    server: Readonly<{ cert: Buffer | string; key: Buffer | string }>;
    host: Readonly<{ cert: Buffer | string }>;
}>;

/**
 * Authenticates the provisioned host certificate, not the process that holds
 * its private key. The protected OS launcher must establish key custody
 * separately. Never accept a certificate or TLS option from an MCP request.
 */
export function createPinnedMcpHttpsServer(pki: ManagedMcpTls, handler: RequestListener): HttpsServer {
    const pin = new X509Certificate(pki.host.cert).fingerprint256;
    const server = createServer({
        cert: pki.server.cert,
        key: pki.server.key,
        ca: pki.ca,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        handshakeTimeout: 5000,
        headersTimeout: 10000,
        requestTimeout: 10000,
    }, (req, res) => {
        const peer = req.socket;
        if (!(peer instanceof TLSSocket) || peer.remoteAddress !== '127.0.0.1' ||
            !peer.authorized || peer.getPeerCertificate().fingerprint256 !== pin) {
            res.writeHead(403, { Connection: 'close' }).end();
            return;
        }
        handler(req, res);
    });
    server.maxHeadersCount = 64;
    server.maxConnections = 64;
    return server;
}

export type ManagedMcpListener = Readonly<{
    port: number;
    close: () => Promise<void>;
}>;

const ownedListeners = new WeakSet<HttpsServer>();

/** Start one previously composed managed endpoint. Only a trusted launcher
 * supplies the server and port. No wildcard binding, implicit port fallback,
 * request-driven startup or reuse of a stopped listener is permitted.
 * The optional signal cancels startup; the owner explicitly closes on stop.
 */
export async function startManagedMcpListener(server: HttpsServer, port: number, signal?: AbortSignal): Promise<ManagedMcpListener> {
    if (!Number.isInteger(port) || port < 0 || port > 65535 || server.listening || ownedListeners.has(server)) {
        throw new Error('E_MANAGED_LISTENER_STARTUP');
    }
    signal?.throwIfAborted();
    ownedListeners.add(server);
    const sockets = new Set<Socket>();
    const track = (socket: Socket) => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
    };
    server.on('connection', track);
    let closing: Promise<void> | undefined;
    const close = (): Promise<void> => closing ??= new Promise<void>((resolve, reject) => {
        // Stop accepting first. HTTPS closeAllConnections does not cover
        // every pre-handshake TCP connection; destroy those explicitly too.
        server.close(error => {
            server.off('connection', track);
            if (error && (error as NodeJS.ErrnoException).code !== 'ERR_SERVER_NOT_RUNNING') reject(error);
            else resolve();
        });
        server.closeAllConnections();
        for (const socket of sockets) socket.destroy();
    });
    try {
        const listening = once(server, 'listening', { signal });
        server.listen({ host: '127.0.0.1', port, exclusive: true });
        await listening;
        signal?.throwIfAborted();
        const address = server.address();
        if (!address || typeof address === 'string' || address.address !== '127.0.0.1' ||
            (port !== 0 && address.port !== port)) throw new Error('E_MANAGED_LISTENER_STARTUP');
        return Object.freeze({ port: address.port, close });
    } catch (error) {
        await close();
        throw error;
    }
}
/** Transport lifecycle only. Must sit behind authenticated ingress.
 * A new SDK transport must not imply a new native authority or recovery gate.
 */
export function createMcpHttpRequestHandler(createSession: (res: ServerResponse) => Server): RequestListener {
    return (req: IncomingMessage, res: ServerResponse) => {
        if (req.url !== '/mcp') {
            res.writeHead(404).end();
            return;
        }
        void (async () => {
            let mcp: Server | undefined;
            let closing: Promise<void> | undefined;
            const close = () => {
                if (mcp) closing ??= mcp.close().catch(() => {});
                return closing;
            };
            try {
                mcp = createSession(res);
                const transport = new StreamableHTTPServerTransport({
                    sessionIdGenerator: undefined,
                    enableJsonResponse: true,
                });
                res.once('close', () => { void close(); });
                await mcp.connect(transport);
                if (res.destroyed) return;
                await transport.handleRequest(req, res);
            } catch {
                if (!res.headersSent && !res.destroyed) res.writeHead(500).end();
                else if (!res.writableEnded) res.destroy();
            } finally {
                if (res.destroyed || res.writableEnded) await close();
            }
        })();
    };
}
