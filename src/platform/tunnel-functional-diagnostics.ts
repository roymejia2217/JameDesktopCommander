import {
    assessLocalTunnelOperability,
    type TunnelLocalOperability,
} from './tunnel-local-operability.js';

/**
 * Observational diagnostics from tunnel-client's local admin API.
 * This is not a fresh MCP tools/list or tools/call probe and cannot authorize restart.
 */
export interface TunnelFunctionalDiagnostics {
    kind: 'observational_only';
    localHealth: 'ready' | 'not_ready' | 'unverified';
    mcpInitializeObserved: boolean | null;
    toolDiscovery: 'observed_complete' | 'observed_incomplete' | 'unverified';
    dispatcher: {
        active: number | null;
        failuresCumulative: number | null;
        timeoutsCumulative: number | null;
    };
    queueDepth: number | null;
    controlPlaneFailuresConsecutive: number | null;
    controlPlaneHttpStatus: number | null;
    controlPlaneProblem:
        | 'none' | 'credential_rejected' | 'permission_denied'
        | 'rate_limited' | 'server_error' | 'other_http_error' | 'unverified';
    /** Static operator guidance, not evidence of credential expiry or permission to mutate state. */
    operatorGuidance: string | null;
    operability: TunnelLocalOperability;
}

const MAX_BYTES = 256 * 1024;
const TIMEOUT_MS = 5000;

function object(value: unknown): Record<string, unknown> | null {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
        ? value as Record<string, unknown> : null;
}
function child(root: unknown, key: string): Record<string, unknown> | null {
    return object(object(root)?.[key]);
}
function count(root: unknown, key: string): number | null {
    const value = object(root)?.[key];
    return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
        ? value : null;
}
function boolean(root: unknown, key: string): boolean | null {
    const value = object(root)?.[key];
    return typeof value === 'boolean' ? value : null;
}

// A 401 means rejected credentials, not independently proven expiry.
// Never classify a stale HTTP status when the official component is healthy.
function controlPlaneFailure(controlPlane: Record<string, unknown>): {
    httpStatus: number | null;
    problem: TunnelFunctionalDiagnostics['controlPlaneProblem'];
} {
    const details = child(controlPlane, 'details');
    if (controlPlane.status === 'ok' &&
        count(details, 'consecutive_failures') === 0 &&
        (controlPlane.reason_code === null || controlPlane.reason_code === undefined)) {
        // An explicit error reason conflicts with "ok"; it must not become
        // an observed healthy control plane merely because its counter reset.
        return { httpStatus: null, problem: 'none' };
    }
    const failures = count(details, 'consecutive_failures');
    if (controlPlane.status !== 'degraded' ||
        controlPlane.reason_code !== 'http_error' ||
        failures === null || failures === 0) {
        return { httpStatus: null, problem: 'unverified' };
    }
    const code = count(details, 'http_status');
    if (code === null || code < 400 || code > 599) {
        return { httpStatus: null, problem: 'unverified' };
    }
    if (code === 401) return { httpStatus: code, problem: 'credential_rejected' };
    if (code === 403) return { httpStatus: code, problem: 'permission_denied' };
    if (code === 429) return { httpStatus: code, problem: 'rate_limited' };
    if (code >= 500) return { httpStatus: code, problem: 'server_error' };
    return { httpStatus: code, problem: 'other_http_error' };
}

// Reuse the verified classification on both OS CLIs. Never echo an untrusted
// provider message, propose an automatic restart, or infer expiry from 401.
function recoveryGuidance(
    problem: TunnelFunctionalDiagnostics['controlPlaneProblem'],
): string | null {
    switch (problem) {
        case 'credential_rejected':
            return 'Review the active tunnel credential in the official provider credential manager; HTTP 401 does not prove expiry.';
        case 'permission_denied':
            return 'Review provider permissions for this account and tunnel profile; HTTP 403 is an access denial.';
        case 'rate_limited':
            return 'The provider is rate-limiting requests (HTTP 429); follow its retry guidance and avoid repeated restarts.';
        default:
            return null;
    }
}

export function parseTunnelFunctionalHealth(raw: unknown): TunnelFunctionalDiagnostics {
    const root = object(raw);
    const components = child(root, 'components');
    if (!root || !components) {
        throw new Error('Tunnel health has no supported components object.');
    }
    const mcp = child(components, 'mcp');
    const dispatcher = child(components, 'dispatcher');
    const queue = child(components, 'queue');
    const controlPlane = child(components, 'control-plane');
    if (!mcp || !dispatcher || !queue || !controlPlane) {
        throw new Error('Tunnel health is missing required diagnostic components.');
    }
    const mcpDetails = child(mcp, 'details');
    const init = child(mcpDetails, 'initialize');
    const toolsList = child(mcpDetails, 'tools_list');
    const ok = boolean(toolsList, 'ok');
    const complete = boolean(toolsList, 'complete');
    // The official client resets passive catalog evidence to a zero-valued
    // MCPToolsList, with an empty names array and no observation timestamp.
    // This is not an incomplete traversal; explicit invalidation sets partial.
    const names = toolsList?.tool_names;
    const resetCatalog = ok === false && complete === false &&
        boolean(toolsList, 'partial') === false &&
        boolean(toolsList, 'limited') === false &&
        toolsList?.observed_at === undefined && count(toolsList, 'retained_count') === 0 &&
        Array.isArray(names) && names.length === 0;
    const unavailableEvidence = mcpDetails?.evidence === 'unsupported_transport' ||
        mcpDetails?.evidence === 'not_configured';
    const observedAt = toolsList?.observed_at;
    const completeEvidence = mcpDetails?.evidence === 'same_child' &&
        boolean(toolsList, 'partial') === false && boolean(toolsList, 'limited') === false &&
        typeof observedAt === 'string' && Number.isFinite(Date.parse(observedAt)) &&
        Array.isArray(names) && names.every(name => typeof name === 'string' && name.length > 0) &&
        count(toolsList, 'retained_count') === names.length;
    // The official client's complete flag means a full, unlimited observed
    // traversal. Contradictory or absent positive evidence is not completion.
    const discovery = unavailableEvidence || resetCatalog ? 'unverified'
        : ok === true && complete === true
            ? completeEvidence ? 'observed_complete' : 'unverified'
            : ok === false || complete === false
                ? 'observed_incomplete' : 'unverified';
    const live = boolean(root, 'live');
    const ready = boolean(root, 'ready');
    const localHealth = live === null || ready === null
        ? 'unverified' : live && ready ? 'ready' : 'not_ready';
    const controlPlaneState = controlPlaneFailure(controlPlane);
    const observed: Omit<TunnelFunctionalDiagnostics, 'operability'> = {
        kind: 'observational_only',
        localHealth,
        mcpInitializeObserved: unavailableEvidence ? null : boolean(init, 'ok'),
        toolDiscovery: discovery,
        dispatcher: {
            active: count(child(dispatcher, 'details'), 'active'),
            failuresCumulative: count(child(dispatcher, 'details'), 'failures'),
            timeoutsCumulative: count(child(dispatcher, 'details'), 'timeouts'),
        },
        queueDepth: count(child(queue, 'details'), 'depth'),
        controlPlaneFailuresConsecutive:
            count(child(controlPlane, 'details'), 'consecutive_failures'),
        controlPlaneHttpStatus: controlPlaneState.httpStatus,
        controlPlaneProblem: controlPlaneState.problem,
        operatorGuidance: recoveryGuidance(controlPlaneState.problem),
    };
    return { ...observed, operability: assessLocalTunnelOperability(observed) };
}

function verifiedLoopbackBaseUrl(baseUrl: string): URL {
    const url = new URL(baseUrl);
    if (url.protocol !== 'http:' ||
        (url.hostname !== '127.0.0.1' && url.hostname !== '[::1]') ||
        url.username || url.password || url.search || url.hash ||
        url.pathname !== '/' || !url.port) {
        throw new Error('Tunnel diagnostic URL must be an exact local HTTP endpoint.');
    }
    return url;
}

/**
 * Read-only bounded lookup; rejects redirects and does not print URLs,
 * credentials, tool names, command lines or untrusted diagnostic strings.
 */
export async function readTunnelFunctionalDiagnostics(
    baseUrl: string,
    fetchFn: typeof fetch = fetch,
): Promise<TunnelFunctionalDiagnostics> {
    const url = verifiedLoopbackBaseUrl(baseUrl);
    url.pathname = '/health';
    url.searchParams.set('details', 'true');
    const response = await fetchFn(url, {
        method: 'GET',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok || response.status !== 200 || !response.body) {
        // Do not leave a rejected streaming response attached to a socket.
        // Cancellation is best effort: an untrusted source must not delay denial.
        void response.body?.cancel().catch(() => {});
        throw new Error('Tunnel diagnostic endpoint did not return a valid response.');
    }
    const length = response.headers.get('content-length');
    if (length !== null && (!/^\d+$/.test(length) || Number(length) > MAX_BYTES)) {
        void response.body.cancel().catch(() => {});
        throw new Error('Tunnel diagnostic response exceeds allowed size.');
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = response.body.getReader();
    let exhausted = false;
    try {
        while (true) {
            const result = await reader.read();
            if (result.done) {
                exhausted = true;
                break;
            }
            total += result.value.byteLength;
            if (total > MAX_BYTES) throw new Error('Tunnel diagnostic response exceeds allowed size.');
            chunks.push(result.value);
        }
    } finally {
        if (!exhausted) {
            // Releasing a reader does not cancel its source. Do not await
            // untrusted cancel hooks or replace the original read error.
            void reader.cancel().catch(() => {});
        }
        reader.releaseLock();
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
    }
    let parsed: unknown;
    try { parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
    catch { throw new Error('Tunnel diagnostic response contains invalid JSON.'); }
    return parseTunnelFunctionalHealth(parsed);
}
