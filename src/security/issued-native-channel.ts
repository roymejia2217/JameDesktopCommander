import { addAbortListener } from 'node:events';
import type { Socket } from 'node:net';
import type { ManagedReadOperation } from '../handlers/managed-read.js';
import { isManagedTextPath } from '../handlers/managed-mutation.js';
import type { ManagedMutationOperation, ManagedMutationRequest, ManagedMutationResult } from '../handlers/managed-mutation.js';

// Current native wire contract: one admitted read or mutation per fresh
// channel. The trusted launcher supplies the connection factory; neither
// an MCP path nor an environment variable establishes endpoint identity.
export type IssuedChannel = (signal: AbortSignal) => Socket;

const LIMIT = 1024 * 1024;
function deadline(timeoutMs: number, signal?: AbortSignal): AbortSignal {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 25000) {
        throw Error('E_NATIVE_INVALID_TIMEOUT');
    }
    const timeout = AbortSignal.timeout(timeoutMs);
    return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

function send(socket: Socket, bytes: Buffer | string): Promise<void> {
    return new Promise((resolve, reject) => socket.write(bytes, error => error ? reject(error) : resolve()));
}

export async function readIssuedNativeBytes(open: IssuedChannel, timeoutMs: number, signal?: AbortSignal): Promise<Buffer> {
    const bounded = deadline(timeoutMs, signal);
    bounded.throwIfAborted();
    const socket = open(bounded);
    const cancel = addAbortListener(bounded, () => socket.destroy(Error('E_NATIVE_READ_CANCELLED')));
    let challenged = false;
    const header = Buffer.alloc(5);
    let headerSize = 0;
    let payload: Buffer | undefined;
    let received = 0;
    const denied = () => Error('E_NATIVE_READ_DENIED');
    try {
        for await (const chunk of socket) {
            bounded.throwIfAborted();
            if (!Buffer.isBuffer(chunk)) throw denied();
            if (!challenged) {
                if (chunk.length !== 1 || chunk[0] !== 0x43) throw denied();
                challenged = true;
                await send(socket, 'R');
                continue;
            }
            let offset = 0;
            if (!payload) {
                const count = Math.min(header.length - headerSize, chunk.length);
                chunk.copy(header, headerSize, 0, count);
                headerSize += count;
                offset = count;
                if (headerSize !== header.length) continue;
                const length = header.readUInt32BE(1);
                if (header[0] !== 0x41 || length > LIMIT) throw denied();
                payload = Buffer.alloc(length);
            }
            const count = chunk.length - offset;
            if (count > payload.length - received) throw denied();
            chunk.copy(payload, received, offset);
            received += count;
        }
        bounded.throwIfAborted();
        if (!challenged || !payload || received !== payload.length) throw denied();
        return payload;
    } finally {
        cancel[Symbol.dispose]();
        socket.destroy();
    }
}

/** The current native read peer serves one bound object, not an arbitrary
 * requested path. The logical name is supplied at startup by its issuer.
 * Do not interpret the path locally, approximate pagination or disclose
 * a prefix of a malformed reply.
 */
export function createIssuedNativeReadOperation(
    approvedPath: string, readBytes: (signal: AbortSignal) => Promise<Buffer>,
): ManagedReadOperation {
    return async (request, signal) => {
        if (request.path !== approvedPath) return { status: 'denied' };
        if (request.offset !== 0 || request.length !== 1000) return { status: 'unsupported' };
        try {
            const bytes = await readBytes(signal);
            if (signal.aborted || bytes.length > LIMIT) return { status: 'denied' };
            return { status: 'read', text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
        } catch {
            return { status: 'denied' };
        }
    };
}

/** V1 data-only request in the admitted flat text namespace. The broker
 * independently validates the same name; this is not authorization. */
export function encodeIssuedDomainRead(path: string): Buffer {
    if (!isManagedTextPath(path)) throw Error('E_NATIVE_READ_DENIED');
    const data = Buffer.from(path, 'utf8');
    const frame = Buffer.alloc(10 + data.length);
    frame.writeUInt32BE(frame.length - 4);
    frame[4] = 5;
    frame[5] = 1;
    frame.writeUInt32BE(data.length, 6);
    data.copy(frame, 10);
    return frame;
}

/** Read one complete reply from a trusted issued stream. A persistent
 * fixture has a per-response acknowledgment; a one-shot peer must end. */
export async function readIssuedReadReply(
    reader: AsyncIterator<Buffer>, signal: AbortSignal, requireEof: boolean,
): Promise<Buffer | null> {
    const header = Buffer.alloc(5);
    let headerSize = 0;
    let result: Buffer | null | undefined;
    let received = 0;
    const denied = () => Error('E_NATIVE_READ_DENIED');
    for (;;) {
        signal.throwIfAborted();
        const next = await reader.next();
        signal.throwIfAborted();
        if (next.done) {
            if (requireEof && result !== undefined && (result === null || received === result.length)) return result;
            throw denied();
        }
        const chunk = next.value;
        if (!Buffer.isBuffer(chunk) || chunk.length === 0) throw denied();
        if (result === null || (result !== undefined && received === result.length)) throw denied();
        let offset = 0;
        if (headerSize === 0 && chunk[0] === 0x44) {
            if (chunk.length !== 1) throw denied();
            result = null;
        } else {
            if (result === undefined) {
                const count = Math.min(5 - headerSize, chunk.length);
                chunk.copy(header, headerSize, 0, count);
                headerSize += count;
                offset = count;
                if (headerSize !== 5) continue;
                const length = header.readUInt32BE(1);
                if (header[0] !== 0x41 || length > LIMIT) throw denied();
                result = Buffer.alloc(length);
            }
            const count = chunk.length - offset;
            if (count > result.length - received) throw denied();
            chunk.copy(result, received, offset);
            received += count;
        }
        if (!requireEof && (result === null || (result !== undefined && received === result.length))) return result;
    }
}

export async function readIssuedDomainBytes(
    open: IssuedChannel, path: string, timeoutMs: number, signal?: AbortSignal, acknowledge = false,
): Promise<Buffer | null> {
    const frame = encodeIssuedDomainRead(path);
    const bounded = deadline(timeoutMs, signal);
    bounded.throwIfAborted();
    const socket = open(bounded);
    const cancel = addAbortListener(bounded, () => socket.destroy(Error('E_NATIVE_READ_CANCELLED')));
    try {
        const reader = socket[Symbol.asyncIterator]();
        const challenge = await reader.next();
        bounded.throwIfAborted();
        if (challenge.done || !Buffer.isBuffer(challenge.value) || challenge.value.length !== 1 || challenge.value[0] !== 0x43) throw Error('E_NATIVE_READ_DENIED');
        await send(socket, frame);
        const reply = await readIssuedReadReply(reader, bounded, !acknowledge);
        if (acknowledge) {
            await send(socket, 'K');
            const terminal = await reader.next();
            bounded.throwIfAborted();
            if (!terminal.done) throw Error('E_NATIVE_READ_DENIED');
        }
        return reply;
    } finally {
        cancel[Symbol.dispose]();
        socket.destroy();
    }
}

export function createIssuedDomainReadOperation(
    read: (path: string, signal: AbortSignal) => Promise<Buffer | null>,
): ManagedReadOperation {
    return async (request, signal) => {
        try {
            encodeIssuedDomainRead(request.path);
            if (request.offset !== 0 || request.length !== 1000) return { status: 'unsupported' };
            signal.throwIfAborted();
            const bytes = await read(request.path, signal);
            if (signal.aborted || bytes === null || bytes.length > LIMIT) return { status: 'denied' };
            return { status: 'read', text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
        } catch {
            return { status: 'denied' };
        }
    };
}

export function encodeIssuedMutation(request: ManagedMutationRequest): Buffer {
    const tag = request.kind === 'move' ? 3 :
        request.mode === 'append' ? 2 : request.mode === 'create' ? 4 : 1;
    const fields = request.kind === 'move'
        ? [request.source, request.destination] : [request.path, request.content];
    const parts = [Buffer.from([tag])];
    for (const field of fields) {
        const bytes = Buffer.from(field, 'utf8');
        if (bytes.length > LIMIT || bytes.toString('utf8') !== field) throw Error('E_NATIVE_MUTATION_UNSUPPORTED');
        const length = Buffer.alloc(4);
        length.writeUInt32BE(bytes.length);
        parts.push(length, bytes);
    }
    const payload = Buffer.concat(parts);
    if (payload.length > LIMIT + 1024) throw Error('E_NATIVE_MUTATION_UNSUPPORTED');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(payload.length);
    return Buffer.concat([length, payload]);
}

type MutationExchange = ManagedMutationResult & Readonly<{ lostAck: boolean }>;

/** EOF without a complete terminal response is unknown, never a safe
 * rejection or a retry. The Windows one-shot peer additionally requires K
 * before disconnecting; the Linux peer ends the stream after its verdict.
 */
export async function exchangeIssuedMutation(
    open: IssuedChannel, request: ManagedMutationRequest, signal: AbortSignal,
    timeoutMs: number, acknowledge: boolean,
): Promise<MutationExchange> {
    let socket: Socket | undefined;
    let cancel: ReturnType<typeof addAbortListener> | undefined;
    let submitted = false;
    let result: number | undefined;
    try {
        const bounded = deadline(timeoutMs, signal);
        bounded.throwIfAborted();
        const encoded = encodeIssuedMutation(request);
        socket = open(bounded);
        const active = socket;
        cancel = addAbortListener(bounded, () => active.destroy(Error('E_NATIVE_MUTATION_CANCELLED')));
        for await (const chunk of socket) {
            bounded.throwIfAborted();
            if (!Buffer.isBuffer(chunk) || chunk.length !== 1) throw Error('E_NATIVE_MUTATION_PROTOCOL');
            if (!submitted) {
                if (chunk[0] !== 0x43) throw Error('E_NATIVE_MUTATION_PROTOCOL');
                await send(socket, encoded);
                submitted = true;
            } else {
                if (result !== undefined || (chunk[0] !== 0x41 && chunk[0] !== 0x44)) {
                    throw Error('E_NATIVE_MUTATION_PROTOCOL');
                }
                result = chunk[0];
                if (acknowledge) await send(socket, 'K');
            }
        }
        bounded.throwIfAborted();
        if (result === 0x41) return { status: 'committed', lostAck: false };
        if (result === 0x44) return { status: 'denied', lostAck: false };
        return { status: 'recovery-required', lostAck: submitted };
    } catch {
        return { status: 'recovery-required', lostAck: false };
    } finally {
        cancel?.[Symbol.dispose]();
        socket?.destroy();
    }
}

export function createIssuedNativeMutationOperation(
    open: IssuedChannel, timeoutMs: number, acknowledge: boolean,
): ManagedMutationOperation {
    return async (request, signal) => {
        const { status } = await exchangeIssuedMutation(open, request, signal, timeoutMs, acknowledge);
        return { status };
    };
}

/** One launcher-issued duplex session. Reads and mutations share one
 * serialization gate and one fail-stop lifetime. Never reopen on failure.
 * The native owner persists a mutation before A and consumes K before
 * issuing another challenge; EOF is not a per-request boundary here.
 */
export function createIssuedPersistentDomainOperations(open: IssuedChannel, timeoutMs: number) {
    const lifetime = new AbortController();
    let socket: Socket | undefined;
    let reader: AsyncIterator<Buffer> | undefined;
    let busy = false;
    const close = () => {
        if (!lifetime.signal.aborted) lifetime.abort();
        socket?.destroy();
    };
    async function exchange<T>(frame: Buffer, signal: AbortSignal, receive: (reader: AsyncIterator<Buffer>, bounded: AbortSignal) => Promise<T>): Promise<T> {
        const bounded = deadline(timeoutMs, signal);
        bounded.throwIfAborted();
        lifetime.signal.throwIfAborted();
        if (busy) throw Error('E_NATIVE_SESSION_BUSY');
        busy = true;
        const cancel = addAbortListener(bounded, close);
        try {
            if (!socket) {
                socket = open(lifetime.signal);
                socket.on('error', close);
                socket.once('close', close);
                reader = socket[Symbol.asyncIterator]();
                await send(socket, 'R');
            }
            const active = socket;
            const input = reader!;
            const challenge = await input.next();
            bounded.throwIfAborted();
            lifetime.signal.throwIfAborted();
            if (challenge.done || !Buffer.isBuffer(challenge.value) || !challenge.value.equals(Buffer.from('C'))) throw Error('E_NATIVE_SESSION_PROTOCOL');
            await send(active, frame);
            const result = await receive(input, bounded);
            bounded.throwIfAborted();
            lifetime.signal.throwIfAborted();
            await send(active, 'K');
            bounded.throwIfAborted();
            lifetime.signal.throwIfAborted();
            return result;
        } catch (error) {
            close();
            throw error;
        } finally {
            cancel[Symbol.dispose]();
            busy = false;
        }
    }
    const managedRead = createIssuedDomainReadOperation(async (path, signal) => {
        if (busy || lifetime.signal.aborted) return null;
        return exchange(encodeIssuedDomainRead(path), signal, (input, bounded) => readIssuedReadReply(input, bounded, false));
    });
    const managedMutation: ManagedMutationOperation = async (request, signal) => {
        if (lifetime.signal.aborted) return { status: 'recovery-required' };
        if (busy) return { status: 'denied' }; // never submitted
        try {
            const status = await exchange(encodeIssuedMutation(request), signal, async input => {
                const reply = await input.next();
                if (reply.done || !Buffer.isBuffer(reply.value) || reply.value.length !== 1 || ![0x41, 0x44].includes(reply.value[0])) throw Error('E_NATIVE_SESSION_PROTOCOL');
                return reply.value[0] === 0x41 ? 'committed' as const : 'denied' as const;
            });
            return { status };
        } catch {
            return { status: 'recovery-required' };
        }
    };
    return Object.freeze({ managedRead, managedMutation, close });
}