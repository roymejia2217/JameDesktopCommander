import { addAbortListener } from 'node:events';
import { z } from 'zod';
import type { ServerResult } from '../types.js';

const reference = { snapshotId: z.string().regex(/^[a-f0-9]{32}$/u), elementId: z.string().regex(/^e[0-9]{1,3}$/u) };
const actionShape = {
    ...reference,
    kind: z.enum(['click', 'fill', 'press', 'select', 'check', 'uncheck', 'scrollIntoView']),
    value: z.string().max(4096).refine(v => !v.includes('\0')).optional(),
};
const validValue = (v: {kind: string; value?: string}) =>
    ['fill', 'press', 'select'].includes(v.kind) ? v.value !== undefined : v.value === undefined;
export const BrowserActionSchema = z.object(actionShape).strict().refine(validValue);
export const BrowserInspectSchema = z.object({}).strict();
export const BrowserNavigateSchema = z.object({ url: z.string().min(1).max(4096) }).strict();
export const BrowserRequestSchema = z.union([
    z.object({ method: z.literal('inspect') }).strict(),
    z.object({ method: z.literal('navigate'), ...BrowserNavigateSchema.shape }).strict(),
    z.object({ method: z.literal('act'), ...actionShape }).strict().refine(validValue),
]);
export type BrowserRequest = Readonly<z.infer<typeof BrowserRequestSchema>>;
const BrowserReplySchema = z.union([
    z.object({
        status: z.literal('snapshot'), snapshotId: reference.snapshotId,
        url: z.string().max(4096), text: z.string().max(32768), truncated: z.boolean(),
        elements: z.array(z.object({
            id: reference.elementId, name: z.string().max(512), tag: z.string().max(128),
            role: z.string().max(128), type: z.string().max(128), disabled: z.boolean(), protected: z.boolean(),
        }).strict()).max(300),
    }).strict(),
    z.object({ status: z.enum(['applied', 'denied', 'invalidRequest', 'staleSnapshot', 'unsupported', 'busy', 'cancelled', 'outcomeUnknown']) }).strict(),
]);
export type BrowserReply = z.infer<typeof BrowserReplySchema>;
export type ScopedBrowserOperation = (request: BrowserRequest, signal: AbortSignal) => Promise<unknown>;

export const scopedBrowserToolNames = ['browser_inspect', 'browser_interact', 'browser_navigate'] as const;
export function isScopedBrowserTool(name: string): boolean {
    return (scopedBrowserToolNames as readonly string[]).includes(name);
}

function result(payload: BrowserReply): ServerResult {
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload,
        ...(['snapshot', 'applied'].includes(payload.status) ? {} : { isError: true }) };
}

/** The operation is a startup-owned capability, not a caller-selected browser
 * or URL authority. A failed/uncertain transport is terminal across sessions. */
export function createScopedBrowserDispatcher(operation: ScopedBrowserOperation) {
    let busy = false;
    let retired = false;
    return async (name: string, args: unknown, caller: AbortSignal): Promise<ServerResult> => {
        if (retired) return result({ status: 'outcomeUnknown' });
        let parsed: ReturnType<typeof BrowserRequestSchema.safeParse>;
        if (name === 'browser_inspect') {
            if (!BrowserInspectSchema.safeParse(args ?? {}).success) return result({ status: 'invalidRequest' });
            parsed = BrowserRequestSchema.safeParse({ method: 'inspect' });
        } else if (name === 'browser_navigate') {
            const input = BrowserNavigateSchema.safeParse(args);
            if (!input.success) return result({ status: 'invalidRequest' });
            parsed = BrowserRequestSchema.safeParse({ method: 'navigate', ...input.data });
        } else if (name === 'browser_interact') {
            const input = BrowserActionSchema.safeParse(args);
            if (!input.success) return result({ status: 'invalidRequest' });
            parsed = BrowserRequestSchema.safeParse({ method: 'act', ...input.data });
        } else return result({ status: 'invalidRequest' });
        if (!parsed.success) return result({ status: 'invalidRequest' });
        if (caller.aborted) return result({ status: 'cancelled' });
        if (busy) return result({ status: 'busy' });
        busy = true;
        const signal = AbortSignal.any([caller, AbortSignal.timeout(15000)]);
        let entered = false;
        let listener: ReturnType<typeof addAbortListener> | undefined;
        try {
            const cancellation = new Promise<never>((_, reject) => {
                listener = addAbortListener(signal, () => reject(Error('cancelled')));
            });
            const pending = Promise.resolve().then(() => {
                signal.throwIfAborted();
                entered = true;
                return operation(Object.freeze(parsed.data), signal);
            });
            const raw = await Promise.race([pending, cancellation]);
            signal.throwIfAborted();
            const reply = BrowserReplySchema.safeParse(raw);
            if (!reply.success || reply.data.status === 'snapshot' && parsed.data.method !== 'inspect' ||
                reply.success && reply.data.status === 'applied' && parsed.data.method === 'inspect') {
                throw Error('invalid browser reply');
            }
            if (reply.data.status === 'outcomeUnknown') retired = true;
            return result(reply.data);
        } catch {
            if (entered) retired = true;
            return result({ status: entered ? 'outcomeUnknown' : 'cancelled' });
        } finally {
            listener?.[Symbol.dispose]();
            busy = false;
        }
    };
}
