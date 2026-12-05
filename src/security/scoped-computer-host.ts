import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema, McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import { addAbortListener } from 'node:events';
import { VERSION } from '../version.js';
import { toMcpInputSchema } from '../tools/mcp-json-schema.js';
import {
    ScopedComputerActionSchema, ScopedComputerInspectionSchema,
    getScopedComputerDispatcher, type ScopedComputerOperation,
} from '../handlers/scoped-computer.js';
import {
    createMcpHttpRequestHandler, createPinnedMcpHttpsServer,
    startManagedMcpListener, type ManagedMcpTls,
} from './managed-mcp-http.js';

/** Computer-only composition. No legacy initializer, resources, telemetry,
 * filesystem tools, browser launchers or other ambient capabilities. */
export function createScopedComputerServerFactory(operation: ScopedComputerOperation): () => Server {
    const dispatch = getScopedComputerDispatcher(operation);
    return () => {
        const server = new Server({ name: 'desktop-commander', version: VERSION }, { capabilities: { tools: {} } });
        server.setRequestHandler(ListToolsRequestSchema, async () => ({
            tools: [
                { name: 'computer_inspect', description: 'Inspect the admitted window using bounded semantic references. No ambient desktop access.',
                    inputSchema: toMcpInputSchema(ScopedComputerInspectionSchema), annotations: { title: 'Computer Inspect', readOnlyHint: true } },
                { name: 'computer_interact', description: 'Apply one supported semantic action to the latest admitted-window snapshot. Inspect again after every action; never retry an unknown outcome.',
                    inputSchema: toMcpInputSchema(ScopedComputerActionSchema), annotations: { title: 'Computer Interact', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true } },
            ],
        }));
        server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
            const { name, arguments: args } = request.params;
            if (name !== 'computer_inspect' && name !== 'computer_interact') {
                throw new McpError(ErrorCode.InvalidParams, 'E_COMPUTER_TOOL_UNAVAILABLE');
            }
            return dispatch(name, args, extra.signal);
        });
        return server;
    };
}

type Computer = Readonly<{ execute: ScopedComputerOperation; close: () => void | Promise<void>; signal: AbortSignal }>;
export async function startScopedComputerMcpHttpsEndpoint(pki: ManagedMcpTls, computer: Computer, port: number, grant: AbortSignal) {
    const effectiveGrant = AbortSignal.any([grant, computer.signal]);
    let listener: Awaited<ReturnType<typeof startManagedMcpListener>> | undefined;
    let subscription: ReturnType<typeof addAbortListener> | undefined;
    const lifetime = new AbortController();
    let closing = false;
    let resolveClosed!: () => void;
    let rejectClosed!: (error: unknown) => void;
    const closed = new Promise<void>((resolve, reject) => { resolveClosed = resolve; rejectClosed = reject; });
    void closed.catch(() => {});
    const close = () => {
        if (closing) return closed;
        closing = true;
        lifetime.abort();
        subscription?.[Symbol.dispose]();
        const tasks = [Promise.resolve().then(() => listener?.close()), Promise.resolve().then(() => computer.close())];
        void Promise.allSettled(tasks).then(results => {
            if (results.some(result => result.status === 'rejected')) rejectClosed(new Error('E_INTERACTION_SHUTDOWN'));
            else resolveClosed();
        }, rejectClosed);
        return closed;
    };
    try {
        effectiveGrant.throwIfAborted();
        const factory = createScopedComputerServerFactory((request, signal) => closing || effectiveGrant.aborted
            ? Promise.resolve({ status: 'denied' })
            : computer.execute(request, AbortSignal.any([signal, effectiveGrant, lifetime.signal])));
        listener = await startManagedMcpListener(createPinnedMcpHttpsServer(pki, createMcpHttpRequestHandler(factory)), port, effectiveGrant);
        subscription = addAbortListener(effectiveGrant, () => { void close().catch(() => {}); });
        effectiveGrant.throwIfAborted();
        return Object.freeze({ port: listener.port, close, closed });
    } catch (error) {
        await close().catch(() => {});
        throw error;
    }
}
