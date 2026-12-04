import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  parseTunnelFunctionalHealth,
  readTunnelFunctionalDiagnostics,
} from '../dist/platform/windows/tunnel-functional-diagnostics.js';

const example = {
  live: true, ready: true, components: {
    mcp: { details: {
      initialize: { ok: true },
      tools_list: { ok: false, complete: false, tool_names: ['SECRET_TOOL'] },
    } },
    dispatcher: { details: { active: 1, failures: 9, timeouts: 9 } },
    queue: { details: { depth: 0 } },
    'control-plane': { details: { consecutive_failures: 0 } },
  },
};
test('observational-only result distinguishes readiness from MCP discovery', () => {
  assert.deepEqual(parseTunnelFunctionalHealth(example), {
    kind: 'observational_only',
    localHealth: 'ready',
    mcpInitializeObserved: true,
    toolDiscovery: 'observed_incomplete',
    dispatcher: { active: 1, failuresCumulative: 9, timeoutsCumulative: 9 },
    queueDepth: 0, controlPlaneFailuresConsecutive: 0,
    controlPlaneHttpStatus: null, controlPlaneProblem: 'unverified',
    operatorGuidance: null,
    operability: {
      kind: 'local_operability_v1', state: 'unverified',
      reasonCode: 'CONTROL_PLANE_UNVERIFIED', remoteRoundTrip: 'not_observed',
    },
  });
  assert.doesNotMatch(JSON.stringify(parseTunnelFunctionalHealth(example)), /SECRET_TOOL/);
});
test('incomplete snapshots are unknown rather than an invented healthy status', () => {
  const partial = structuredClone(example);
  delete partial.components.mcp.details.tools_list;
  delete partial.components.dispatcher.details.timeouts;
  const found = parseTunnelFunctionalHealth(partial);
  assert.equal(found.toolDiscovery, 'unverified');
  assert.equal(found.dispatcher.timeoutsCumulative, null);
  assert.throws(() => parseTunnelFunctionalHealth({ live: true, ready: true }), /components/);
});
test('missing readiness never becomes true by default', () => {
  const partial = structuredClone(example);
  delete partial.live;
  assert.equal(parseTunnelFunctionalHealth(partial).localHealth, 'unverified');
});
test('only exact HTTP loopback URLs are accepted', async () => {
  let invoked = 0;
  const mock = async () => { invoked++; return Response.json(example); };
  for (const bad of [
    'https://127.0.0.1:1234/', 'http://localhost:1234/',
    'http://10.0.0.2:1234/', 'http://evil.example:1234/',
    'http://127.0.0.1:1234/x', 'http://127.0.0.1:1234/?token=x',
    'http://admin:secret@127.0.0.1:1234/', 'file:///c:/temp',
  ]) {
    await assert.rejects(readTunnelFunctionalDiagnostics(bad, mock));
  }
  assert.equal(invoked, 0);
});
test('official request has bounded deadline, GET and redirect rejection', async () => {
  let invoked = 0;
  const mock = async (url, init) => {
    invoked++;
    assert.equal(url.toString(), 'http://127.0.0.1:1234/health?details=true');
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.equal(init.cache, 'no-store');
    assert.ok(init.signal instanceof AbortSignal);
    return Response.json(example);
  };
  const found = await readTunnelFunctionalDiagnostics('http://127.0.0.1:1234/', mock);
  assert.equal(invoked, 1);
  assert.equal(found.dispatcher.timeoutsCumulative, 9);
});
test('HTTP errors, missing body and oversized responses fail closed', async () => {
  for (const response of [
    new Response(null, { status: 401 }),
    new Response(null, { status: 200 }),
    new Response('x'.repeat(262145), { status: 200 }),
    new Response('bad json', { status: 200 }),
  ]) {
    await assert.rejects(readTunnelFunctionalDiagnostics('http://127.0.0.1:1234/',
      async () => response));
  }
});
test('oversized streamed diagnostic cancels the unread response body', async () => {
  let cancelled = 0;
  const body = new ReadableStream({
    pull(controller) {
      // This source deliberately stays open beyond the accepted byte limit.
      controller.enqueue(new Uint8Array(262145));
    },
    cancel() { cancelled++; },
  }, { highWaterMark: 0 });
  const mock = async () => new Response(body, { status: 200 });
  await assert.rejects(
    readTunnelFunctionalDiagnostics('http://127.0.0.1:1234/', mock),
    /exceeds allowed size/i,
  );
  assert.equal(cancelled, 1, 'rejected stream must be cancelled, not just unlocked');
});

test('rejected HTTP status and oversized declared length cancel the body', async () => {
  for (const [status, headers] of [
    [401, {}],
    [200, { 'content-length': '262145' }],
  ]) {
    let cancelled = 0;
    const body = new ReadableStream({
      cancel() { cancelled++; },
    }, { highWaterMark: 0 });
    const mock = async () => new Response(body, { status, headers });
    await assert.rejects(
      readTunnelFunctionalDiagnostics('http://127.0.0.1:1234/', mock),
    );
    assert.equal(cancelled, 1, `status=${status} rejected body not cancelled`);
  }
});

test('untrusted cancellation failure never hides the sanitized rejection', async () => {
  const body = new ReadableStream({
    cancel() { throw new Error('PRIVATE_CANCEL_FAILURE'); },
  }, { highWaterMark: 0 });
  const mock = async () => new Response(body, { status: 401 });
  await assert.rejects(
    readTunnelFunctionalDiagnostics('http://127.0.0.1:1234/', mock),
    error => {
      assert.match(error.message, /did not return a valid response/);
      assert.doesNotMatch(error.message, /PRIVATE_CANCEL_FAILURE/);
      return true;
    },
  );
});

test('valid complete diagnostic stream is read without cancellation', async () => {
  let cancelled = 0;
  const bytes = new TextEncoder().encode(JSON.stringify(example));
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
    cancel() { cancelled++; },
  });
  const result = await readTunnelFunctionalDiagnostics('http://127.0.0.1:1234/',
    async () => new Response(body, { status: 200 }));
  assert.equal(result.localHealth, 'ready');
  assert.equal(cancelled, 0, 'completed responses must not be treated as abandoned');
});

test('counters are strictly nonnegative safe integers', () => {
  const bad = structuredClone(example);
  bad.components.dispatcher.details.timeouts = -1;
  bad.components.dispatcher.details.failures = 1.5;
  const v = parseTunnelFunctionalHealth(bad);
  assert.equal(v.dispatcher.timeoutsCumulative, null);
  assert.equal(v.dispatcher.failuresCumulative, null);
});

test('running and locally ready tunnel exposes control-plane HTTP 401 as rejected credentials', () => {
  const incident = structuredClone(example);
  incident.components.mcp.details.initialize = { ok: false };
  incident.components['control-plane'] = {
    status: 'degraded',
    reason_code: 'http_error',
    details: {
      consecutive_failures: 564,
      http_status: 401,
      failure_category: 'http_error',
      last_error: 'PRIVATE_TOKEN_MUST_NOT_LEAK',
    },
  };
  const result = parseTunnelFunctionalHealth(incident);
  assert.equal(result.localHealth, 'ready');
  assert.equal(result.mcpInitializeObserved, false);
  assert.equal(result.controlPlaneFailuresConsecutive, 564);
  assert.equal(result.controlPlaneHttpStatus, 401);
  assert.equal(result.controlPlaneProblem, 'credential_rejected');
  assert.match(result.operatorGuidance, /official provider.*credential/i);
  assert.match(result.operatorGuidance, /does not prove expiry/i);
  assert.doesNotMatch(JSON.stringify(result), /PRIVATE_TOKEN_MUST_NOT_LEAK/);
});

test('contradictory OK control-plane reason never masquerades as a clean status', () => {
  const contradictory = structuredClone(example);
  contradictory.components['control-plane'] = {
    status: 'ok',
    reason_code: 'http_error',
    details: { consecutive_failures: 0, http_status: 401 },
  };
  const found = parseTunnelFunctionalHealth(contradictory);
  assert.equal(found.controlPlaneProblem, 'unverified');
  assert.equal(found.controlPlaneHttpStatus, null);
  assert.equal(found.operatorGuidance, null);
  assert.equal(found.operability.reasonCode, 'CONTROL_PLANE_UNVERIFIED');
});

test('control-plane causes classify safely without asserting expiry or trusting stale errors', () => {
  const cases = [
    [401, 'credential_rejected'],
    [403, 'permission_denied'],
    [429, 'rate_limited'],
    [500, 'server_error'],
    [418, 'other_http_error'],
  ];
  for (const [httpStatus, expected] of cases) {
    const incident = structuredClone(example);
    incident.components['control-plane'] = {
      status: 'degraded', reason_code: 'http_error',
      details: { consecutive_failures: 2, http_status: httpStatus },
    };
    const status = parseTunnelFunctionalHealth(incident);
    assert.equal(status.controlPlaneHttpStatus, httpStatus);
    assert.equal(status.controlPlaneProblem, expected);
    if (httpStatus === 403) {
      assert.match(status.operatorGuidance, /provider permissions/i);
      assert.doesNotMatch(status.operatorGuidance, /rotate|expired/i);
    } else if (httpStatus === 429) {
      assert.match(status.operatorGuidance, /rate.limit/i);
      assert.match(status.operatorGuidance, /avoid repeated restarts/i);
    } else if (httpStatus >= 500 || httpStatus === 418) {
      assert.equal(status.operatorGuidance, null);
    }
  }

  const stale = structuredClone(example);
  stale.components['control-plane'] = {
    status: 'ok', reason_code: null, details: { consecutive_failures: 0, http_status: 401 },
  };
  const healthy = parseTunnelFunctionalHealth(stale);
  assert.equal(healthy.controlPlaneHttpStatus, null);
  assert.equal(healthy.controlPlaneProblem, 'none');
  assert.equal(healthy.operatorGuidance, null);

  for (const malformed of ['401', -1, 0, 999, 1.5]) {
    const invalid = structuredClone(example);
    invalid.components['control-plane'] = {
      status: 'degraded', reason_code: 'http_error',
      details: { consecutive_failures: 1, http_status: malformed },
    };
    const result = parseTunnelFunctionalHealth(invalid);
    assert.equal(result.controlPlaneHttpStatus, null);
    assert.equal(result.controlPlaneProblem, 'unverified');
  }
});

// Official tunnel-client v0.0.21 resets the passive catalog to this shape.
// See pkg/healthstate/mcp.go and pkg/mcpclient/protocol_observation.go.
test('a reset official catalog is unobserved, not an incomplete traversal', () => {
  const snapshot = structuredClone(example);
  snapshot.components.mcp.details.tools_list = {
    ok: false, complete: false, partial: false, limited: false,
    retained_count: 0, tool_names: [],
  };
  const found = parseTunnelFunctionalHealth(snapshot);
  assert.equal(found.toolDiscovery, 'unverified');
  assert.equal(found.operability.remoteRoundTrip, 'not_observed');
});

test('an explicitly invalidated official catalog remains incomplete', () => {
  const snapshot = structuredClone(example);
  snapshot.components.mcp.details.tools_list = {
    ok: false, complete: false, partial: true, limited: false,
    retained_count: 0, tool_names: [],
  };
  assert.equal(parseTunnelFunctionalHealth(snapshot).toolDiscovery, 'observed_incomplete');
});

test('official complete catalog requires consistent bounded traversal evidence', () => {
  const snapshot = structuredClone(example);
  const details = snapshot.components.mcp.details;
  details.evidence = 'same_child';
  details.tools_list = { ok: true, complete: true, partial: false, limited: false,
    observed_at: '2026-12-03T12:00:00.123456789Z', retained_count: 1, tool_names: ['read_file'] };
  assert.equal(parseTunnelFunctionalHealth(snapshot).toolDiscovery, 'observed_complete');
  for (const patch of [
    { partial: true }, { limited: true }, { retained_count: 2 },
    { observed_at: undefined }, { observed_at: 'invalid' },
    { tool_names: [null] }, { partial: undefined }, { limited: undefined },
  ]) {
    const invalid = structuredClone(snapshot);
    Object.assign(invalid.components.mcp.details.tools_list, patch);
    assert.equal(parseTunnelFunctionalHealth(invalid).toolDiscovery, 'unverified');
  }
  const unknown = structuredClone(snapshot);
  delete unknown.components.mcp.details.evidence;
  assert.equal(parseTunnelFunctionalHealth(unknown).toolDiscovery, 'unverified');
});

test('unsupported transport and unconfigured channel never attest passive discovery', () => {
  for (const evidence of ['unsupported_transport', 'not_configured']) {
    const snapshot = structuredClone(example);
    Object.assign(snapshot.components.mcp.details, { evidence,
      initialize: { ok: true }, tools_list: { ok: true, complete: true, partial: false,
        limited: false, observed_at: '2026-12-03T12:00:00Z', retained_count: 1, tool_names: ['read_file'] } });
    const actual = parseTunnelFunctionalHealth(snapshot);
    assert.equal(actual.mcpInitializeObserved, null);
    assert.equal(actual.toolDiscovery, 'unverified');
    assert.equal(actual.operability.remoteRoundTrip, 'not_observed');
  }
});
