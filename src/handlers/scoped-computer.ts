import { addAbortListener } from 'node:events';
import { z } from 'zod';
import type { Readable, Writable } from 'node:stream';
import type { ServerResult } from '../types.js';
import { SnapshotSchema } from '../tools/computer-snapshot-schema.js';

const elementId = z.string().regex(/^e[0-9]{1,3}$/u);
const snapshotId = z.string().regex(/^[a-f0-9]{32}$/u);
const common = { snapshotId, elementId };
export const ScopedComputerActionSchema = z.object({
    ...common,
    kind: z.enum(['invoke', 'setValue', 'focus', 'select', 'toggle', 'expand', 'collapse', 'scrollIntoView']),
    value: z.string().max(4096).refine(v => !v.includes('\0')).optional(),
}).strict().refine(v => v.kind === 'setValue' ? v.value !== undefined : v.value === undefined);
export const ScopedComputerInspectionSchema = z.object({
    action: z.literal('snapshot'),
    maxDepth: z.number().int().min(1).max(8).default(6),
    maxElements: z.number().int().min(1).max(500).default(300),
    includeScreenshot: z.literal(false).optional(),
}).strict();

const snapshotSchema = SnapshotSchema.extend({ screenshot: z.null(), foregroundProcessId: z.number().int().positive() });
const replySchema = z.discriminatedUnion('status', [
    z.object({ status: z.literal('snapshot'), snapshot: snapshotSchema }).strict(),
    z.object({ status: z.enum(['applied', 'invalidRequest', 'staleSnapshot', 'denied', 'unsupported', 'cancelled', 'outcomeUnknown']) }).strict(),
]);

type Request = Readonly<
    { method: 'inspect'; maxDepth: number; maxElements: number } |
    ({ method: 'act' } & z.infer<typeof ScopedComputerActionSchema>)
>;
/** Internal dependency supplied only by a protected launcher. The operation
 * must authenticate the independently issued peer and own the native window
 * session. This type and the MCP dispatcher are not authentication. */
export type ScopedComputerOperation = (request: Request, signal: AbortSignal) => Promise<unknown>;

function failure(code: string): ServerResult {
    const payload = { error: { code } };
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload, isError: true };
}
function success(payload: Record<string, unknown>): ServerResult {
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
}

/** Transport uncertainty retires the entire startup-owned action session,
 * including every subsequent MCP connection. Never reconnect or replay here. */
export function createScopedComputerDispatcher(operation: ScopedComputerOperation) {
    let busy = false;
    let retired = false;
    return async (name: string, args: unknown, signal: AbortSignal): Promise<ServerResult> => {
        if (retired) return failure('E_COMPUTER_OUTCOME_UNKNOWN');
        const action = name === 'computer_interact';
        const parsed = action ? ScopedComputerActionSchema.safeParse(args) : ScopedComputerInspectionSchema.safeParse(args);
        if (!parsed.success) return failure('E_COMPUTER_INVALID_REQUEST');
        if (signal.aborted) return failure('E_COMPUTER_CANCELLED');
        if (busy) return failure('E_COMPUTER_BUSY');
        let request: Request;
        if ('kind' in parsed.data) request = Object.freeze({ method: 'act', ...parsed.data });
        else request = Object.freeze({ method: 'inspect', maxDepth: parsed.data.maxDepth, maxElements: parsed.data.maxElements });

        busy = true;
        const bounded = AbortSignal.any([signal, AbortSignal.timeout(15000)]);
        let listener: ReturnType<typeof addAbortListener> | undefined;
        let entered = false;
        try {
            const cancellation = new Promise<never>((_, reject) => {
                listener = addAbortListener(bounded, () => reject(new Error('cancelled')));
            });
            const pending = Promise.resolve().then(() => {
                bounded.throwIfAborted();
                entered = true;
                return operation(request, bounded);
            });
            const raw = await Promise.race([pending, cancellation]);
            bounded.throwIfAborted();
            const reply = replySchema.safeParse(raw);
            if (!reply.success) throw new Error('invalid reply');
            if (reply.data.status === 'snapshot') {
                if (action) throw new Error('unexpected reply');
                return success(reply.data.snapshot);
            }
            if (reply.data.status === 'applied') {
                if (!action) throw new Error('unexpected reply');
                return success({ status: 'applied' });
            }
            if (reply.data.status === 'outcomeUnknown') {
                retired = true;
                return failure('E_COMPUTER_OUTCOME_UNKNOWN');
            }
            const codes = {
                invalidRequest: 'E_COMPUTER_INVALID_REQUEST',
                staleSnapshot: 'E_COMPUTER_STALE_SNAPSHOT',
                denied: 'E_COMPUTER_DENIED',
                unsupported: 'E_COMPUTER_UNSUPPORTED',
                cancelled: 'E_COMPUTER_CANCELLED',
            } as const;
            return failure(codes[reply.data.status]);
        } catch {
            if (entered) {
                retired = true;
                return failure('E_COMPUTER_OUTCOME_UNKNOWN');
            }
            return failure('E_COMPUTER_CANCELLED');
        } finally {
            listener?.[Symbol.dispose]();
            busy = false;
        }
    };
}

const authorityDispatchers = new WeakMap<ScopedComputerOperation, ReturnType<typeof createScopedComputerDispatcher>>();

/** One dispatcher per startup-owned operation, independent of MCP composition. */
export function getScopedComputerDispatcher(operation: ScopedComputerOperation) {
    let dispatch = authorityDispatchers.get(operation);
    if (!dispatch) {
        dispatch = createScopedComputerDispatcher(operation);
        authorityDispatchers.set(operation, dispatch);
    }
    return dispatch;
}

/** Bound, preconnected byte streams owned by an independently issued launcher.
 * There is deliberately no path, socket-name, reconnect or credential input. */
export function createIssuedScopedComputerSession(
    input: Readable, output: Writable, release: () => void,
): Readonly<{ execute: ScopedComputerOperation; close: () => void; signal: AbortSignal }> {
    const maxRequest = 32 * 1024;
    const maxReply = 8 * 1024 * 1024;
    const reader = input[Symbol.asyncIterator]();
    let remainder: Buffer = Buffer.alloc(0);
    let retired = false;
    let busy = false;
    const lifetime = new AbortController();
    const close = () => {
        if (retired) return;
        retired = true;
        lifetime.abort();
        try { release(); } catch { /* Already retired. */ } finally { input.destroy(); output.destroy(); }
    };
    const observeIdle = () => {
        if (retired || busy) return;
        // An issued peer may not send an unsolicited reply. Keep the stream
        // paused, but observe idle EOF without waiting for the next MCP call.
        if (input.readableLength > 0) close();
        else input.read(0);
    };
    input.on('error', close);
    input.on('end', close);
    input.on('close', close);
    input.on('readable', observeIdle);
    output.on('error', close);
    output.on('finish', close);
    output.on('close', close);
    if (input.destroyed || input.readableEnded || output.destroyed || output.writableEnded) close();
    else observeIdle();

    async function exact(size: number, signal: AbortSignal): Promise<Buffer> {
        const result = Buffer.allocUnsafe(size);
        let copied = 0;
        while (copied < size) {
            signal.throwIfAborted();
            if (!remainder.length) {
                const next = await reader.next();
                if (next.done || !Buffer.isBuffer(next.value) || next.value.length > maxReply + 4) {
                    throw Error('E_COMPUTER_FRAME');
                }
                remainder = next.value;
            }
            const count = Math.min(size - copied, remainder.length);
            remainder.copy(result, copied, 0, count);
            remainder = remainder.subarray(count);
            copied += count;
        }
        return result;
    }

    const execute: ScopedComputerOperation = async (request, signal) => {
        if (retired || busy || signal.aborted) throw Error('E_COMPUTER_CHANNEL_UNAVAILABLE');
        busy = true;
        const cancel = addAbortListener(signal, close);
        try {
            const payload = Buffer.from(JSON.stringify(request), 'utf8');
            if (payload.length < 1 || payload.length > maxRequest) throw Error('E_COMPUTER_FRAME');
            const frame = Buffer.allocUnsafe(4 + payload.length);
            frame.writeUInt32BE(payload.length);
            payload.copy(frame, 4);
            await new Promise<void>((resolve, reject) => {
                output.write(frame, error => error ? reject(error) : resolve());
            });
            const size = (await exact(4, signal)).readUInt32BE(0);
            if (size < 1 || size > maxReply) throw Error('E_COMPUTER_FRAME');
            const bytes = await exact(size, signal);
            if (remainder.length || retired || signal.aborted) throw Error('E_COMPUTER_FRAME');
            const reply = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
            const parsed = replySchema.safeParse(reply);
            if (!parsed.success ||
                (parsed.data.status === 'snapshot' && request.method !== 'inspect') ||
                (parsed.data.status === 'applied' && request.method !== 'act')) {
                throw Error('E_COMPUTER_FRAME');
            }
            if (parsed.data.status === 'outcomeUnknown') close();
            return parsed.data;
        } catch (error) {
            close();
            throw error;
        } finally {
            cancel[Symbol.dispose]();
            busy = false;
            observeIdle();
        }
    };
    return Object.freeze({ execute, close, signal: lifetime.signal });
}

/** Compatibility for local test consumers that only own a dispatcher.
 * An HTTPS endpoint must own the entire session and its revocation signal. */
export function createIssuedScopedComputerOperation(
    input: Readable, output: Writable, release: () => void,
): ScopedComputerOperation {
    return createIssuedScopedComputerSession(input, output, release).execute;
}
