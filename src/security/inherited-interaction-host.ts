import { Socket } from 'node:net';
import type { ManagedMcpTls } from './managed-mcp-http.js';
import { createIssuedScopedComputerSession } from '../handlers/scoped-computer.js';
import { startScopedInteractionMcpHttpsEndpoint } from '../server.js';

/**
 * The native SCM host passes its already authenticated, connected duplex
 * endpoint as the only inherited stdin handle. No path, pipe name or
 * reconnect is accepted from MCP. The native launcher owns the grant.
 * TLS material is supplied by the protected startup owner, not a request.
 */
export async function startInheritedInteractionHost(
    pki: ManagedMcpTls, port: number, signal: AbortSignal,
) {
    signal.throwIfAborted();
    const channel = new Socket({ fd: 0, readable: true, writable: true });
    const computer = createIssuedScopedComputerSession(channel, channel, () => {});
    let owner: Awaited<ReturnType<typeof startScopedInteractionMcpHttpsEndpoint>> | undefined;
    try {
        owner = await startScopedInteractionMcpHttpsEndpoint(pki, { computer }, port, signal);
        // Exact ready marker before any framed request. The native service
        // does not enter its relay loop until the listener is actually bound.
        await new Promise<void>((resolve, reject) => {
            channel.write(Buffer.from('R'), error => error ? reject(error) : resolve());
        });
        signal.throwIfAborted();
        computer.signal.throwIfAborted();
        return owner;
    } catch (error) {
        await owner?.close().catch(() => {});
        computer.close();
        throw error;
    }
}
