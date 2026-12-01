import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chmod, mkdtemp, mkdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  LINUX_TUNNEL_UNIT, buildLinuxTunnelUnit, runLinuxTunnelCommand,
} from '../dist/platform/linux/tunnel-lifecycle.js';

test('Linux preserves official unhealthy exit-2 reports without granting readiness or disclosing private output', async () => {
  const { observeLinuxTunnelHealth } = await import('../dist/platform/linux/tunnel-lifecycle.js');
  const secret = 'JDC_PRIVATE_HEALTH_CANARY';
  const report = (result, poll, ready = true) => JSON.stringify({
    result, healthz: { ok: true }, readyz: { ok: ready },
    control_plane_poll: { ok: poll, error: secret }, locator: { url_file: secret },
  });
  const observe = run => observeLinuxTunnelHealth('/verified/tunnel-client', '/verified/health.url', run);
  const failed = (stdout, details = {}) => async () => {
    throw Object.assign(new Error(secret), { code: 2, stdout, ...details });
  };
  assert.deepEqual(await observe(async () => report('ok', true)), { healthy: true, controlPlanePoll: true });
  assert.deepEqual(await observe(failed(report('fail', false))), { healthy: false, controlPlanePoll: false });
  assert.deepEqual(await observe(failed(report('fail', true, false))), { healthy: false, controlPlanePoll: true });
  for (const run of [
    failed(report('ok', true)), failed(report('fail', true)), failed(secret),
    failed(report('fail', false), { code: 1 }),
    failed(report('fail', false), { killed: true }),
    failed(report('fail', false), { signal: 'SIGTERM' }),
    failed(' '.repeat(65537) + report('fail', false)),
    failed(JSON.stringify({ result: 'fail', control_plane_poll: { ok: false } })),
    async () => report('ok', false), async () => report('fail', false),
  ]) {
    await assert.rejects(observe(run), error => {
      assert.doesNotMatch(JSON.stringify(error) + error.message, new RegExp(secret));
      assert.equal(error.cause, undefined);
      return true;
    });
  }
});

test('Linux unit generation rejects systemd expansion and invalid names', () => {
  const unit = buildLinuxTunnelUnit('/usr/bin/tunnel-client', '/home/test/secure profiles', 'jdc');
  assert.match(unit, /Restart=on-failure/);
  assert.match(unit, /NoNewPrivileges=yes/);
  assert.match(unit, /ExecStart="\/usr\/bin\/tunnel-client" run --profile-dir "\/home\/test\/secure profiles"/);
  assert.ok(!unit.includes('ExecStart=/bin/sh'));
  for (const value of ['/tmp/%n', '/tmp/$HOME', '/tmp/\"inject', 'relative', '/tmp/a\nb']) {
    assert.throws(() => buildLinuxTunnelUnit(value, '/tmp/profiles', 'jdc'));
  }
  assert.throws(() => buildLinuxTunnelUnit('/bin/true', '/tmp/profiles', 'a;evil'));
});

test('Linux tunnel denies untrusted executable custody before doctor or activation', {
  skip: process.platform !== 'linux',
}, async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'jdc-linux-executable-custody-'));
  const client = path.join(home, 'tunnel-client');
  const profiles = path.join(home, 'profiles');
  const unit = path.join(home, '.config', 'systemd', 'user', LINUX_TUNNEL_UNIT);
  const calls = [];
  const run = async (bin, args) => {
    calls.push([bin, ...args]);
    if (bin === 'systemctl' && args[1] === 'show' && args.includes('--property=FragmentPath')) {
      return 'FragmentPath=' + unit + '\nDropInPaths=\nLoadState=loaded\nNeedDaemonReload=no\n';
    }
    return '';
  };
  const deps = { platform: 'linux', home, run };
  const args = ['--tunnel-client-bin', client, '--profile-dir', profiles, '--profile', 'jdc'];
  try {
    await mkdir(profiles);
    await writeFile(client, 'fixture only: never executed by injected runner\n', { mode: 0o700 });
    for (const mode of [0o777, 0o770]) {
      await chmod(client, mode);
      calls.length = 0;
      await assert.rejects(runLinuxTunnelCommand(['doctor', ...args], deps), /executable.*(writ|custod|trust)/i);
      assert.ok(!calls.some(c => c[0] === client), 'Untrusted client must not be executed for doctor');
      await assert.rejects(stat(unit), { code: 'ENOENT' }, 'Doctor must not install a unit');
    }
    await chmod(client, 0o700);
    await chmod(home, 0o777);
    calls.length = 0;
    await assert.rejects(runLinuxTunnelCommand(['install', ...args], deps), /executable.*(writ|custod|trust)/i);
    assert.ok(!calls.some(c => c[0] === client), 'Writable ancestor must reject before client execution');
    await assert.rejects(stat(unit), { code: 'ENOENT' });
    await chmod(home, 0o700);
    await runLinuxTunnelCommand(['install', ...args], deps);
    await chmod(client, 0o777);
    calls.length = 0;
    await assert.rejects(runLinuxTunnelCommand(['start'], deps), /executable.*(writ|custod|trust)/i);
    assert.ok(!calls.some(c => c[0] === 'systemctl' && c[2] === 'enable'),
      'Untrusted installed executable must not be activated');
    assert.equal((await runLinuxTunnelCommand(['stop'], deps)).action, 'stop',
      'Emergency stop must remain available after executable custody is lost');
    assert.equal((await runLinuxTunnelCommand(['uninstall'], deps)).action, 'uninstall',
      'Owned unit must remain removable after executable custody is lost');
  } finally {
    await chmod(home, 0o700).catch(() => {});
    await rm(home, { recursive: true, force: true });
  }
});

test('Linux tunnel redacts subprocess diagnostic details from user-manager failures', {
  skip: process.platform !== 'linux',
}, async () => {
  const sensitive = '/private/user-path/tunnel-client bearer SECRET_VALUE';
  const dependencies = {
    platform: 'linux',
    home: '/nonexecuted/fixture/home',
    run: async () => { throw new Error(sensitive); },
  };
  await assert.rejects(
    runLinuxTunnelCommand(['status'], dependencies),
    (error) => {
      assert.equal(error.message, 'Linux tunnel user manager command failed.');
      assert.ok(!error.message.includes(sensitive));
      return true;
    },
  );
});

test('Linux user-manager failures retain only actionable structured subprocess reasons', async () => {
  const secret = 'private path and bearer CANARY_SECRET';
  const cases = [
    [{ code: 'ENOENT' }, 'ENOENT'],
    [{ code: 'EACCES' }, 'EACCES'],
    [{ code: 'EPERM' }, 'EPERM'],
    [{ code: 'ETIMEDOUT' }, 'ETIMEDOUT'],
    [{ code: 1 }, 'E_TUNNEL_USER_MANAGER_NONZERO'],
    [{ code: null, signal: 'SIGTERM' }, 'E_TUNNEL_SUBPROCESS_TERMINATED'],
    [{ code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }, 'E_TUNNEL_SUBPROCESS_OUTPUT_LIMIT'],
    [{ code: secret }, 'E_TUNNEL_USER_MANAGER_FAILED'],
  ];
  for (const [details, expected] of cases) {
    await assert.rejects(runLinuxTunnelCommand(['status'], {
      platform: 'linux', uid: () => 1000, home: '/nonexecuted/fixture/home',
      run: async () => { throw Object.assign(new Error(secret), details); },
    }), error => {
      assert.equal(error.code, expected);
      assert.equal(error.message, 'Linux tunnel user manager command failed.');
      assert.equal(error.cause, undefined);
      assert.ok(!JSON.stringify(error).includes(secret));
      return true;
    });
  }
});

test('Linux tunnel redacts client doctor subprocess errors', {
  skip: process.platform !== 'linux',
}, async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'jdc-linux-redacted-doctor-'));
  const client = path.join(home, 'test-tunnel-client');
  const profiles = path.join(home, 'profiles');
  const sensitive = 'bearer SECRET_VALUE ' + client;
  try {
    await mkdir(profiles, { mode: 0o700 });
    await writeFile(client, 'No execution: injected runner only.\n', { mode: 0o700 });
    const calls = [];
    const dependencies = {
      platform: 'linux',
      home,
      run: async (executable, args) => {
        calls.push([executable, ...args]);
        if (executable === 'systemctl') return '';
        throw Object.assign(new Error(sensitive), { code: 1 });
      },
    };
    await assert.rejects(runLinuxTunnelCommand([
      'doctor', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'jdc',
    ], dependencies), (error) => {
      assert.equal(error.message, 'Linux tunnel client command failed.');
      assert.equal(error.code, 'E_TUNNEL_CLIENT_NONZERO');
      assert.equal(error.cause, undefined);
      assert.ok(!error.message.includes(client));
      assert.ok(!error.message.includes('SECRET_VALUE'));
      return true;
    });
    assert.ok(calls.some(c => c[0] === client && c[1] === 'doctor'),
      'The injected official-client doctor must have been reached');
  } finally {
    await rm(home, { recursive: true, force: true });
  }
});

test('Linux tunnel rejects other platforms and root before external calls', async () => {
  let count = 0;
  const dep = { home: '/tmp', run: async () => { count++; return ''; } };
  await assert.rejects(runLinuxTunnelCommand(['start'], { ...dep, platform: 'win32' }), /unprivileged Linux/);
  await assert.rejects(runLinuxTunnelCommand(['start'], { ...dep, platform: 'linux', uid: () => 0 }), /unprivileged Linux/);
  assert.equal(count, 0);
});

test('Linux diagnose rejects caller-selected endpoints before any health lookup', async () => {
  const invoked = [];
  const dependencies = {
    platform: 'linux', uid: () => 1000, home: '/tmp',
    run: async (bin, args) => { invoked.push([bin, ...args]); return ''; },
  };
  await assert.rejects(runLinuxTunnelCommand([
    'diagnose', '--endpoint', 'http://127.0.0.1:1234/',
  ], dependencies), /no extra arguments/);
  assert.deepEqual(invoked, [['systemctl', '--user', 'show-environment']]);
});

test('Linux systemd user lifecycle and actual health are fail-closed and preserve operator stop', {
  skip: process.platform !== 'linux',
}, async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'jdc-linux-tunnel-'));
  const client = path.join(home, 'test-tunnel-client');
  const profiles = path.join(home, 'profiles');
  const profilePath = path.join(profiles, 'profile.yaml');
  const profileUrl = path.join(home, 'health.url');
  await mkdir(profiles);
  await writeFile(profilePath,
    'control_plane:\n  api_key: file:/private/runtime.key\nhealth:\n  url_file: ' + profileUrl + '\n');
  const calls = [];
  let alive = true;
  let healthy = true;
  let stopBetweenCheckAndRestart = false;
  let unintendedStarts = 0;
  let injectedDropIn = '';
  let injectedFragment = '';
  let injectedReload = 'no';
  let injectedActivation = null;
  let profileListOverride = null;
  let profileListRaw = null;
  let healthRaw = null;
  const run = async (bin, args) => {
    calls.push([bin, ...args]);
    if (bin === 'systemctl') {
      if (args[1] === 'show' && args.includes('--property=FragmentPath')) {
        return [
          'FragmentPath=' + injectedFragment,
          'DropInPaths=' + injectedDropIn,
          'LoadState=loaded',
          'NeedDaemonReload=' + injectedReload,
        ].join('\n') + '\n';
      }
      if (args[1] === 'show') {
        const state = injectedActivation ?? (alive ? 'ActiveState=active\nUnitFileState=enabled\n' :
          'ActiveState=inactive\nUnitFileState=disabled\n');
        if (stopBetweenCheckAndRestart) {
          // A separate operator can complete STOP after this read.
          alive = false;
          stopBetweenCheckAndRestart = false;
        }
        return state;
      }
      if (args[1] === 'try-restart') {
        // Model systemd's documented conditional behavior, not a bespoke
        // daemon or a mocked successful restart of an inactive unit.
        if (!alive) return '';
        return '';
      }
      if (args[1] === 'restart') {
        if (!alive) { unintendedStarts++; alive = true; }
        return '';
      }
      return '';
    }
    if (args[0] === 'profiles') return profileListRaw ?? JSON.stringify(profileListOverride ?? [{ name: 'jdc', path: profilePath }]);
    if (args[0] === 'health') {
      const stdout = healthRaw ?? JSON.stringify({
        result: healthy ? 'ok' : 'fail',
        healthz: { ok: true }, readyz: { ok: true },
        control_plane_poll: { ok: healthy },
      });
      if (!healthy) throw Object.assign(new Error('official unhealthy report'), { code: 2, stdout });
      return stdout;
    }
    return '';
  };
  const deps = { platform: 'linux', home, run };
  const file = path.join(home, '.config', 'systemd', 'user', LINUX_TUNNEL_UNIT);
  injectedFragment = file;
  try {
    // Only the injected run delegate observes this file; it is never launched.
    // Keep its owner and modes under the test fixture rather than trusting
    // the hosted runner's Node executable layout and permissions.
    await writeFile(client, 'Non-executed test tunnel client fixture\n', { mode: 0o700 });
    await assert.rejects(runLinuxTunnelCommand(['install', '--invalid', '/tmp'], deps), /option/i);
    assert.equal(calls.length, 1, 'Only user-manager availability checked for invalid inputs');
    // The public CLI preflight verifies the same client/profile contract as
    // install without registering or mutating a systemd unit.
    const doctorResult = await runLinuxTunnelCommand([
      'doctor', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'jdc',
    ], deps);
    assert.deepEqual(doctorResult, { action: 'doctor', unit: LINUX_TUNNEL_UNIT });
    await assert.rejects(stat(file), { code: 'ENOENT' },
      'Doctor must not install any unit');
    assert.ok(calls.some(c => c[0] === client && c[1] === 'doctor'),
      'Doctor must call the official tunnel client');
    await assert.rejects(runLinuxTunnelCommand([
      'doctor', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'invalid;name',
    ], deps), /valid --profile/,
      'Doctor must reject untrusted profile names');
    const configDir = path.join(home, '.config');
    await mkdir(configDir, { mode: 0o700 });
    await chmod(configDir, 0o777);
    await assert.rejects(runLinuxTunnelCommand([
      'install', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'jdc',
    ], deps), /configuration directory.*writable/i,
    'Installation must reject directories writable by another principal');
    await assert.rejects(stat(file), { code: 'ENOENT' },
      'Unsafe parent must be rejected before installing any unit');
    await chmod(configDir, 0o700);
    await runLinuxTunnelCommand([
      'install', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'jdc',
    ], deps);
    const saved = await readFile(file, 'utf8');
    assert.match(saved, /Managed by JameDesktopCommander/);
    assert.equal((await stat(file)).mode & 0o077, 0, 'Unit must not be group/world readable');
    await assert.rejects(runLinuxTunnelCommand([
      'install', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'jdc',
    ], deps), { code: 'EEXIST' }, 'Never overwrite an existing managed unit');
    // A JDC marker and valid ExecStart must not authorize additional
    // directives (including ones that can spawn unrelated commands).
    const originalUnit = await readFile(file, 'utf8');
    await writeFile(file, originalUnit + 'ExecStartPre=/usr/bin/true\n', { mode: 0o600 });
    const beforeMutation = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /differs from the managed template/i);
    await assert.rejects(runLinuxTunnelCommand(['status'], deps),
      /differs from the managed template/i);
    assert.equal(calls.length, beforeMutation + 2,
      'Tampered unit may only trigger non-mutating user-manager preflights');
    await writeFile(file, originalUnit, { mode: 0o600 });
    // The manager can load extra directives even when the JDC .service file
    // matches its byte-for-byte template. All execution routes must deny it.
    injectedDropIn = path.join(home, 'untrusted-override.conf');
    const beforeDropInStart = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /effective systemd unit/i);
    assert.ok(!calls.slice(beforeDropInStart).some(c => c[2] === 'enable'),
      'A manager-loaded drop-in must block service activation');
    injectedDropIn = '';
    injectedReload = 'yes';
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /effective systemd unit/i, 'Stale systemd manager state must fail closed');
    injectedReload = 'no';
    injectedFragment = path.join(home, 'unrelated.service');
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /effective systemd unit/i, 'Unexpected loaded unit fragment must be denied');
    injectedFragment = file;
    const unitParent = path.dirname(file);
    await chmod(unitParent, 0o777);
    const beforeUnsafeStart = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /configuration directory.*writable/i,
      'Start must reject a writable service parent');
    await assert.rejects(runLinuxTunnelCommand(['status'], deps),
      /configuration directory.*writable/i,
      'Status must not claim health for a writable service parent');
    await assert.rejects(runLinuxTunnelCommand(['restart'], deps),
      /configuration directory.*writable/i,
      'Restart must reject a writable service parent');
    assert.ok(!calls.slice(beforeUnsafeStart).some(c =>
      ['enable', 'start', 'restart', 'try-restart'].includes(c[2])),
    'No activating systemd command is permitted on a writable parent');
    // Emergency STOP remains available even if the owner cannot immediately
    // repair the compromised parent permissions.
    assert.equal((await runLinuxTunnelCommand(['stop'], deps)).action, 'stop');
    await assert.rejects(runLinuxTunnelCommand(['uninstall'], deps),
      /configuration directory.*writable/i,
      'Do not unlink units from directories writable by another principal');
    assert.equal((await stat(file)).isFile(), true);
    await chmod(unitParent, 0o700);
    await runLinuxTunnelCommand(['start'], deps);
    assert.ok(calls.some(c => c[0] === 'systemctl' && c[2] === 'enable' && c[3] === '--now'));
    // A manager response containing conflicting activation properties must
    // not authorize status or trigger a restart, even if the first value is
    // the desired active/enabled pair.
    for (const contradictory of [
      'ActiveState=active\nUnitFileState=enabled\nActiveState=inactive\n',
      'ActiveState=active\nUnitFileState=enabled\nUnitFileState=disabled\n',
      'ActiveState=active\nActiveState=active\nUnitFileState=enabled\n',
      'ActiveState=active\nUnitFileState=enabled\nUnknownField=yes\n',
      'ActiveState=unknown\nUnitFileState=enabled\n',
      'ActiveState=active\nUnitFileState=unknown\n',
      'ActiveState=active\nUnitFileState=enabled-but-not-really\n',
    ]) {
      injectedActivation = contradictory;
      const beforeMalformed = calls.length;
      await assert.rejects(runLinuxTunnelCommand(['status'], deps), /invalid.*state/i);
      await assert.rejects(runLinuxTunnelCommand(['restart'], deps), /invalid.*state/i);
      assert.ok(!calls.slice(beforeMalformed).some(c => c[2] === 'try-restart'),
        'Malformed state must not restart the service');
    }
    // systemd documents these non-ready states; they are valid reports,
    // unlike unknown values, and must not turn into fabricated readiness.
    for (const [value, active, enabled] of [
      ['ActiveState=failed\nUnitFileState=enabled\n', false, true],
      ['ActiveState=activating\nUnitFileState=disabled\n', false, false],
      ['ActiveState=active\nUnitFileState=enabled-runtime\n', true, false],
    ]) {
      injectedActivation = value;
      const status = (await runLinuxTunnelCommand(['status'], deps)).status;
      assert.equal(status.active, active);
      assert.equal(status.enabled, enabled);
      if (!active) assert.equal(status.credentialSource, 'unverified');
    }
    injectedActivation = null;
    injectedDropIn = path.join(home, 'untrusted-override.conf');
    await assert.rejects(runLinuxTunnelCommand(['status'], deps),
      /effective systemd unit/i);
    const beforeDropInRestart = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['restart'], deps),
      /effective systemd unit/i);
    assert.ok(!calls.slice(beforeDropInRestart).some(c => c[2] === 'try-restart'),
      'Drop-in must block restart before any executable transition');
    injectedDropIn = '';
    // A registered profile exceeding the observational budget must not reach
    // YAML parsing or leak its pathname in a status failure.
    const originalProfile = await readFile(profilePath, 'utf8');
    await writeFile(profilePath, Buffer.alloc(1024 * 1024 + 1, 0x61));
    try {
      await assert.rejects(runLinuxTunnelCommand(['status'], deps), (error) => {
        assert.equal(error.message, 'Linux tunnel status profile custody cannot be verified.');
        assert.ok(!error.message.includes('profile.yaml'));
        assert.ok(!error.message.includes('private/runtime.key'));
        return true;
      });
    } finally {
      await writeFile(profilePath, originalProfile);
    }
    const healthyStatus = (await runLinuxTunnelCommand(['status'], deps)).status;
    assert.equal(healthyStatus.healthy, true);
    assert.equal(healthyStatus.credentialSource, 'file_reference');
    assert.doesNotMatch(JSON.stringify(healthyStatus), /private\/runtime\.key/);
    assert.deepEqual(healthyStatus.lifecycleObservation, {
      kind: 'local_lifecycle_only', state: 'unverified',
      reasonCode: 'REMOTE_ROUND_TRIP_UNVERIFIED', remoteRoundTrip: 'not_observed',
    });
    // The local admin endpoint is selected only from the installed,
    // validated profile; callers cannot supply a URL on the command line.
    await writeFile(profileUrl, 'http://127.0.0.1:17543/\n', { mode: 0o600 });
    let diagnosticRequests = 0;
    deps.fetchFn = async (url, init) => {
      diagnosticRequests++;
      assert.equal(url.toString(), 'http://127.0.0.1:17543/health?details=true');
      assert.equal(init.method, 'GET');
      assert.equal(init.redirect, 'error');
      return Response.json({
        live: true, ready: true,
        components: {
          mcp: { details: { initialize: { ok: false }, tools_list: { complete: false } } },
          dispatcher: { details: { active: 0 } },
          queue: { details: { depth: 0 } },
          'control-plane': {
            status: 'degraded', reason_code: 'http_error',
            details: { consecutive_failures: 5, http_status: 401,
              last_error: 'PRIVATE_BEARER_NEVER_REPORT' },
          },
        },
      });
    };
    const diagnosis = await runLinuxTunnelCommand(['diagnose'], deps);
    assert.equal(diagnosis.action, 'diagnose');
    assert.equal(diagnosis.diagnostics.operability.reasonCode, 'CONTROL_PLANE_CREDENTIAL_REJECTED');
    assert.match(diagnosis.diagnostics.operatorGuidance, /official provider.*credential/i);
    assert.equal(diagnosis.diagnostics.operability.remoteRoundTrip, 'not_observed');
    assert.doesNotMatch(JSON.stringify(diagnosis), /PRIVATE_BEARER_NEVER_REPORT/);
    assert.equal(diagnosticRequests, 1);
    const beforeOverview = calls.length;
    // The real official client emits JSON and exits 2 when no poll succeeded.
    // Preserve the service observation so overview can explain the 401.
    healthy = false;
    const overview = await runLinuxTunnelCommand(['overview'], deps);
    healthy = true;
    assert.equal(overview.overview.kind, 'tunnel_operator_linux_overview_v1');
    assert.equal(overview.overview.verdict.reasonCode, 'CONTROL_PLANE_CREDENTIAL_REJECTED');
    assert.equal(overview.overview.remoteDelivery, 'not_observed');
    assert.equal(overview.overview.serviceRegistration, 'observed');
    assert.doesNotMatch(JSON.stringify(overview), /PRIVATE_BEARER_NEVER_REPORT|private\/runtime\.key/i);
    assert.equal(diagnosticRequests, 2, 'Overview uses the registered loopback diagnostic');
    assert.ok(!calls.slice(beforeOverview).some(c => ['enable','disable','start','restart','try-restart'].includes(c[2])),
      'Overview must never change service lifecycle');
    await writeFile(profileUrl, 'http://untrusted-host:17543/\n');
    await assert.rejects(runLinuxTunnelCommand(['diagnose'], deps),
      /local HTTP endpoint/, 'Non-loopback diagnostic endpoints must deny before network I/O');
    assert.equal(diagnosticRequests, 2);
    const blockedOverview = await runLinuxTunnelCommand(['overview'], deps);
    assert.equal(blockedOverview.overview.verdict.reasonCode, 'LOCAL_DIAGNOSTICS_UNAVAILABLE');
    assert.equal(blockedOverview.overview.remoteDelivery, 'not_observed');
    assert.equal(diagnosticRequests, 2, 'Untrusted endpoint cannot be queried by overview');
    await writeFile(profileUrl, 'http://127.0.0.1:17543/\n');
    await chmod(profileUrl, 0o666);
    await assert.rejects(runLinuxTunnelCommand(['diagnose'], deps),
      /URL file custody/, 'Unsafe permissions must reject without fetching');
    assert.equal(diagnosticRequests, 2);
    await chmod(profileUrl, 0o600);
    const unsafeUrl = path.join(home, 'health-forged.url');
    await writeFile(unsafeUrl, 'http://127.0.0.1:17543/\n', { mode: 0o600 });
    await rm(profileUrl);
    await symlink(unsafeUrl, profileUrl);
    await assert.rejects(runLinuxTunnelCommand(['diagnose'], deps),
      /URL file custody/, 'A symlink URL file must never select a diagnostic endpoint');
    assert.equal(diagnosticRequests, 2);
    await rm(profileUrl);
    await writeFile(profileUrl, 'http://127.0.0.1:17543/\n', { mode: 0o600 });
    deps.fetchFn = async () => new Response('SENSITIVE_BEARER_NEVER_REPORT', { status: 500 });
    await assert.rejects(runLinuxTunnelCommand(['diagnose'], deps), error => {
      assert.equal(error.message, 'Linux tunnel local HTTP endpoint is unavailable or invalid.');
      assert.doesNotMatch(error.message, /SENSITIVE_BEARER_NEVER_REPORT/);
      return true;
    });
    deps.fetchFn = undefined;
    // A client reporting two entries for one configured profile is ambiguous.
    // Do not select the first entry and claim authenticated readiness.
    for (const duplicate of [
      [{ name: 'jdc', path: profilePath }, { name: 'jdc', path: profilePath }],
      [{ name: 'jdc', path: profilePath },
        { name: 'jdc', path: path.join(home, 'alternate-profile.yaml') }],
    ]) {
      profileListOverride = duplicate;
      const beforeAmbiguous = calls.length;
      await assert.rejects(runLinuxTunnelCommand(['status'], deps),
        /profile.*ambiguous/i, 'Duplicate profile names must be rejected');
      assert.ok(!calls.slice(beforeAmbiguous).some(c => c[1] === 'health'),
        'Ambiguous profiles must not trigger a health check');
    }
    profileListOverride = null;
    // A unique name does not prove the client's resolved profile belongs to
    // the explicitly registered --profile-dir. Use real disk fixtures:
    // a sibling whose textual prefix matches and an in-root symlink outside.
    const sibling = path.join(home, 'profiles-unregistered');
    await mkdir(sibling);
    const externalProfile = path.join(sibling, 'external.yaml');
    await writeFile(externalProfile, 'health:\n  url_file: ' + profileUrl + '\n');
    const symlinkProfile = path.join(profiles, 'alias.yaml');
    await symlink(externalProfile, symlinkProfile);
    for (const filePath of [externalProfile, symlinkProfile]) {
      profileListOverride = [{ name: 'jdc', path: filePath }];
      const beforeOutOfRoot = calls.length;
      await assert.rejects(runLinuxTunnelCommand(['status'], deps),
        /profile.*outside.*directory/i,
        'Unregistered and symlink-escaped profiles must fail closed');
      assert.ok(!calls.slice(beforeOutOfRoot).some(c => c[1] === 'health'),
        'An out-of-root profile must never trigger health');
    }
    profileListOverride = null;
    assert.equal((await runLinuxTunnelCommand(['status'], deps)).status.healthy, true,
      'The registered in-root profile must remain usable');

    // A protected directory does not protect an existing world-writable file.
    await chmod(profilePath, 0o666);
    const beforeWritableProfile = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['status'], deps), /profile.*custody/i);
    assert.ok(!calls.slice(beforeWritableProfile).some(c => c[1] === 'health'),
      'A profile writable by another principal must not select a health endpoint');
    await chmod(profilePath, 0o600);
    assert.equal((await runLinuxTunnelCommand(['status'], deps)).status.healthy, true);
    const nested = path.join(profiles, 'nested');
    const nestedProfile = path.join(nested, 'profile.yaml');
    await mkdir(nested, { mode: 0o700 });
    await writeFile(nestedProfile, 'health:\n  url_file: ' + profileUrl + '\n', { mode: 0o600 });
    profileListOverride = [{ name: 'jdc', path: nestedProfile }];
    assert.equal((await runLinuxTunnelCommand(['status'], deps)).status.healthy, true,
      'A profile in a protected subdirectory remains usable');
    await chmod(nested, 0o777);
    const beforeWritableParent = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['status'], deps), /profile.*custody/i);
    assert.ok(!calls.slice(beforeWritableParent).some(c => c[1] === 'health'),
      'An attacker-writable intermediate directory must not select a health endpoint');
    await chmod(nested, 0o700);
    profileListOverride = null;

    // Parser exceptions can include the offending source line or JSON text.
    // A malformed profile or client response must never expose its contents.
    const marker = 'JDC_SYNTHETIC_SECRET_MARKER';
    const assertRedacted = expected => error => {
      assert.equal(error.message, expected);
      assert.doesNotMatch(error.message, new RegExp(marker));
      assert.equal(error.cause, undefined);
      return true;
    };
    await writeFile(profilePath, `bearer: ${marker}: invalid\n`);
    await assert.rejects(runLinuxTunnelCommand(['status'], deps), assertRedacted('Invalid tunnel status profile.'));
    await writeFile(profilePath, 'health:\n  url_file: ' + profileUrl + '\n');
    profileListOverride = [{ name: 'jdc', path: path.join(profiles, marker) }];
    await assert.rejects(runLinuxTunnelCommand(['status'], deps), assertRedacted('Linux tunnel status profile is unavailable.'));
    profileListOverride = null;
    profileListRaw = marker;
    await assert.rejects(runLinuxTunnelCommand(['status'], deps), assertRedacted('Invalid tunnel profiles list response.'));
    profileListRaw = null;
    healthRaw = marker;
    await assert.rejects(runLinuxTunnelCommand(['status'], deps), assertRedacted('Invalid tunnel health response.'));
    healthRaw = null;
    assert.equal((await runLinuxTunnelCommand(['status'], deps)).status.healthy, true,
      'Valid profile and client JSON still report health');

    const beforeRestart = calls.length;
    assert.equal((await runLinuxTunnelCommand(['restart'], deps)).action, 'restart');
    assert.ok(calls.slice(beforeRestart).some(c =>
      c[0] === 'systemctl' && c[2] === 'try-restart' && c[3] === LINUX_TUNNEL_UNIT),
      'Use systemd try-restart to preserve STOP under interleaving');
    stopBetweenCheckAndRestart = true;
    const beforeInterleaved = calls.length;
    assert.equal((await runLinuxTunnelCommand(['restart'], deps)).action, 'restart');
    assert.ok(calls.slice(beforeInterleaved).some(c => c[2] === 'try-restart'),
      'Interleaved STOP must reach conditional restart only');
    assert.equal(unintendedStarts, 0, 'Interleaved STOP may not revive the tunnel');
    assert.equal(alive, false, 'Stop between state check and restart must remain effective');
    alive = true;
    healthy = false;
    const degradedStatus = (await runLinuxTunnelCommand(['status'], deps)).status;
    assert.equal(degradedStatus.healthy, false);
    assert.equal(degradedStatus.lifecycleObservation.state, 'unverified');
    assert.equal(degradedStatus.lifecycleObservation.reasonCode,
      'CONTROL_PLANE_POLL_UNVERIFIED');
    await assert.rejects(runLinuxTunnelCommand(['restart', '--force'], deps),
      /no extra arguments/, 'Unrecognized restart options must fail closed');
    alive = false;
    const inactiveStatus = (await runLinuxTunnelCommand(['status'], deps)).status;
    const beforeInactiveDiagnosis = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['diagnose'], deps),
      /local diagnostics unavailable.*inactive/,
      'An inactive service has no verified live diagnostic endpoint');
    assert.ok(!calls.slice(beforeInactiveDiagnosis).some(c => c[1] === 'health' ||
      c[1] === 'profiles'), 'Inactive diagnosis must not invoke client health or profile commands');
    assert.equal(inactiveStatus.active, false);
    assert.deepEqual(inactiveStatus.lifecycleObservation, {
      kind: 'local_lifecycle_only', state: 'inactive',
      reasonCode: 'SERVICE_INACTIVE', remoteRoundTrip: 'not_observed',
    });
    const beforeRejectedRestart = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['restart'], deps), /enabled, active/);
    assert.ok(!calls.slice(beforeRejectedRestart).some(c => c[2] === 'try-restart' || c[2] === 'restart'),
      'Inactive service must not restart');
    await runLinuxTunnelCommand(['stop'], deps);
    const afterStop = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['restart'], deps), /enabled, active/);
    assert.ok(!calls.slice(afterStop).some(c => c[2] === 'try-restart' || c[2] === 'restart'),
      'Explicit operator stop must persist');
    assert.ok(calls.some(c => c[0] === 'systemctl' && c[2] === 'disable' && c[3] === '--now'));
    await runLinuxTunnelCommand(['uninstall'], deps);
    await assert.rejects(stat(file), { code: 'ENOENT' });
    assert.ok(calls.filter(c => c[0] === 'systemctl' && c[2] === 'daemon-reload').length >= 2);
  } finally {
    await rm(home, { recursive: true, force: true });
  }
});

test('Linux rejects mutable ancestors above HOME before install or activation', {
  skip: process.platform !== 'linux',
}, async () => {
  const parent = await mkdtemp(path.join(tmpdir(), 'jdc-tunnel-parent-'));
  const binaryHome = await mkdtemp(path.join(tmpdir(), 'jdc-tunnel-bin-'));
  const home = path.join(parent, 'private-home');
  const client = path.join(binaryHome, 'tunnel-client');
  const profiles = path.join(home, 'profiles');
  const unit = path.join(home, '.config', 'systemd', 'user', LINUX_TUNNEL_UNIT);
  const calls = [];
  const deps = { platform: 'linux', home, run: async (bin, args) => {
    calls.push([bin, ...args]);
    return '';
  } };
  try {
    await mkdir(home, { mode: 0o700 });
    await mkdir(profiles, { mode: 0o700 });
    await writeFile(client, 'Not executed; run() intercepts it.\n', { mode: 0o700 });
    const install = ['install', '--tunnel-client-bin', client,
      '--profile-dir', profiles, '--profile', 'jdc'];
    await chmod(parent, 0o777);
    await assert.rejects(runLinuxTunnelCommand(install, deps), /ancestor.*writable/i);
    await assert.rejects(stat(unit), { code: 'ENOENT' });
    await chmod(parent, 0o700);
    await runLinuxTunnelCommand(install, deps);
    assert.equal((await stat(unit)).isFile(), true);
    await chmod(parent, 0o777);
    calls.length = 0;
    await assert.rejects(runLinuxTunnelCommand(['start'], deps), /ancestor.*writable/i);
    assert.ok(!calls.some(c => c[0] === 'systemctl' && c[2] === 'enable'),
      'Unsafe ancestor must prevent activation');
    assert.equal((await runLinuxTunnelCommand(['stop'], deps)).action, 'stop',
      'Emergency stop must remain available for an unsafe ancestor');
    await assert.rejects(runLinuxTunnelCommand(['uninstall'], deps), /ancestor.*writable/i);
    assert.equal((await stat(unit)).isFile(), true, 'Unsafe parent must not be unlinked');
    await chmod(parent, 0o700);
    assert.equal((await runLinuxTunnelCommand(['uninstall'], deps)).action, 'uninstall');
    await assert.rejects(stat(unit), { code: 'ENOENT' });
  } finally {
    await chmod(parent, 0o700).catch(() => {});
    await rm(parent, { recursive: true, force: true });
    await rm(binaryHome, { recursive: true, force: true });
  }
});

test('Linux recovery disables and removes an owned altered JDC unit without running it', {
  skip: process.platform !== 'linux',
}, async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'jdc-linux-recovery-'));
  const unitFile = path.join(home, '.config', 'systemd', 'user', LINUX_TUNNEL_UNIT);
  const calls = [];
  const run = async (bin, args) => {
    calls.push([bin, ...args]);
    return '';
  };
  const deps = { home, platform: 'linux', run };
  try {
    await mkdir(path.dirname(unitFile), { recursive: true, mode: 0o700 });
    const clean = buildLinuxTunnelUnit('/usr/bin/tunnel-client', '/tmp/jdc-ci-profile', 'ci');
    await writeFile(unitFile, clean + 'ExecStartPre=/usr/bin/true\n', { mode: 0o600 });
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /differs from the managed template/);
    await assert.rejects(runLinuxTunnelCommand(['restart'], deps),
      /differs from the managed template/);
    await assert.rejects(runLinuxTunnelCommand(['status'], deps),
      /differs from the managed template/);
    const beforeRecovery = calls.length;
    assert.deepEqual(await runLinuxTunnelCommand(['stop'], deps),
      { action: 'stop', unit: LINUX_TUNNEL_UNIT });
    assert.deepEqual(await runLinuxTunnelCommand(['uninstall'], deps),
      { action: 'uninstall', unit: LINUX_TUNNEL_UNIT });
    await assert.rejects(stat(unitFile), { code: 'ENOENT' });
    const recovery = calls.slice(beforeRecovery);
    assert.equal(recovery.filter(c =>
      c[0] === 'systemctl' && c[2] === 'disable' && c[3] === '--now').length, 2);
    assert.ok(!recovery.some(c => ['enable', 'start', 'restart', 'try-restart'].includes(c[2])),
      'Recovery must not execute an altered unit');
    await writeFile(unitFile, '# unrelated user-owned service\n', { mode: 0o600 });
    const beforeUnrelated = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['uninstall'], deps),
      /not JDC-managed/, 'Never delete an unrelated unit');
    assert.equal(calls.length, beforeUnrelated + 1,
      'Unrelated units permit only non-mutating user-manager preflight');
    assert.equal((await stat(unitFile)).isFile(), true);
  } finally {
    await rm(home, { recursive: true, force: true });
  }
});

test('Linux profile directory custody denies foreign writes before doctor, activation and health', {
  skip: process.platform !== 'linux',
}, async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'jdc-tunnel-profile-custody-'));
  const client = path.join(home, 'verified-client');
  const profiles = path.join(home, 'profiles');
  const file = path.join(home, '.config', 'systemd', 'user', LINUX_TUNNEL_UNIT);
  const profileFile = path.join(profiles, 'jdc.yaml');
  const calls = [];
  const run = async (bin, args) => {
    calls.push([bin, ...args]);
    if (bin === 'systemctl' && args[1] === 'show' &&
        args.includes('--property=FragmentPath')) {
      return 'FragmentPath=' + file + '\nDropInPaths=\nLoadState=loaded\nNeedDaemonReload=no\n';
    }
    if (bin === 'systemctl' && args[1] === 'show') {
      return 'ActiveState=active\nUnitFileState=enabled\n';
    }
    if (bin === client && args[0] === 'profiles') {
      return JSON.stringify([{ name: 'jdc', path: profileFile }]);
    }
    if (bin === client && args[0] === 'health') {
      return JSON.stringify({ result: 'ok', healthz: { ok: true },
        readyz: { ok: true }, control_plane_poll: { ok: true } });
    }
    return '';
  };
  const deps = { platform: 'linux', home, run };
  const options = ['--tunnel-client-bin', client, '--profile-dir', profiles, '--profile', 'jdc'];
  try {
    await mkdir(profiles, { mode: 0o700 });
    await writeFile(client, 'Non-executed fixture\n', { mode: 0o700 });
    await writeFile(profileFile, 'health:\n  url_file: /tmp/fixture-url\n', { mode: 0o600 });
    await chmod(profiles, 0o777);
    const beforeDoctor = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['doctor', ...options], deps),
      /profile directory.*(writ|custod|trust)/i);
    assert.ok(!calls.slice(beforeDoctor).some(call => call[0] === client),
      'Doctor must not execute a client using an attacker-writable profile directory');
    await assert.rejects(runLinuxTunnelCommand(['install', ...options], deps),
      /profile directory.*(writ|custod|trust)/i);
    await assert.rejects(stat(file), { code: 'ENOENT' },
      'Unsafe profile custody must be rejected before unit creation');

    await chmod(profiles, 0o700);
    assert.equal((await runLinuxTunnelCommand(['doctor', ...options], deps)).action, 'doctor');
    await runLinuxTunnelCommand(['install', ...options], deps);
    await chmod(profiles, 0o777);
    const activationStart = calls.length;
    await assert.rejects(runLinuxTunnelCommand(['start'], deps),
      /profile directory.*(writ|custod|trust)/i);
    await assert.rejects(runLinuxTunnelCommand(['status'], deps),
      /profile directory.*(writ|custod|trust)/i);
    assert.ok(!calls.slice(activationStart).some(call => call[0] === 'systemctl' &&
        ['enable', 'start', 'try-restart'].includes(call[2])),
    'A mutable credential directory must never authorize activation');
    assert.equal((await runLinuxTunnelCommand(['stop'], deps)).action, 'stop',
      'Emergency stop remains available even with compromised profile custody');
    assert.equal((await runLinuxTunnelCommand(['uninstall'], deps)).action, 'uninstall');
  } finally {
    await chmod(home, 0o700).catch(() => {});
    await rm(home, { recursive: true, force: true });
  }
});

test('Linux no user systemd session must fail before writing a service', {
  skip: process.platform !== 'linux',
}, async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'jdc-linux-no-bus-'));
  try {
    const privateDiagnostic = 'User bus unavailable: bearer SECRET_VALUE /private/session';
    await assert.rejects(runLinuxTunnelCommand(['install'], {
      home, platform: 'linux',
      run: async () => { throw new Error(privateDiagnostic); },
    }), (error) => {
      assert.equal(error.message, 'Linux tunnel user manager command failed.');
      assert.ok(!error.message.includes('SECRET_VALUE'));
      assert.ok(!error.message.includes('/private/session'));
      return true;
    });
    await assert.rejects(stat(path.join(home, '.config')), { code: 'ENOENT' });
  } finally {
    await rm(home, { recursive: true, force: true });
  }
});
