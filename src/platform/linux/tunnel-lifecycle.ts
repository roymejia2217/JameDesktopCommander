import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import { access, lstat, mkdir, open, readFile, realpath, stat, unlink, writeFile } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import path from 'node:path';
import YAML from 'yaml';
import {
  classifyTunnelCredentialSource,
  type TunnelCredentialSource,
} from '../tunnel-credential-source.js';
import { readTunnelFunctionalDiagnostics, type TunnelFunctionalDiagnostics } from '../tunnel-functional-diagnostics.js';
import {
  assessTunnelLocalLifecycle,
  type TunnelLocalLifecycleObservation,
} from '../tunnel-local-operability.js';
import {
  projectLinuxOperatorOverview, type LinuxTunnelOperatorOverviewV1,
} from './tunnel-operator-overview.js';

export const LINUX_TUNNEL_UNIT = 'jame-desktop-commander-tunnel.service';
const marker = '# Managed by JameDesktopCommander Linux tunnel lifecycle v1';
const namePattern = /^[A-Za-z0-9._-]+$/;
const unitExec = /^ExecStart="([^"]+)" run --profile-dir "([^"]+)" --profile "([A-Za-z0-9._-]+)"$/m;

export interface LinuxTunnelDependencies {
  platform?: NodeJS.Platform;
  uid?: () => number;
  home?: string;
  run?: (executable: string, args: readonly string[]) => Promise<string>;
  fetchFn?: typeof fetch;
}

/** An OS custody observation, never a grant to rotate credentials. */
export interface LinuxTunnelCredentialCheck {
  kind: 'registered_credential_custody_v1';
  source: TunnelCredentialSource;
  custody: 'verified_point_in_time' | 'not_checked';
  rotationAuthorized: false;
  remoteAuthentication: 'not_checked';
}

export interface LinuxTunnelStatus {
  unit: string;
  active: boolean;
  enabled: boolean;
  healthy: boolean;
  controlPlanePoll: boolean;
  /** Reference syntax only; not authorization to rotate a credential. */
  credentialSource: TunnelCredentialSource;
  lifecycleObservation: TunnelLocalLifecycleObservation;
}

const defaultRun = (executable: string, args: readonly string[]): Promise<string> =>
  new Promise((resolve, reject) => {
    execFile(executable, [...args], {
      shell: false, encoding: 'utf8', timeout: 10000, maxBuffer: 65536,
    }, (error, stdout) => {
      // The pinned official health CLI exits 2 after emitting a complete
      // unhealthy report. Retain only its bounded stdout for the health
      // observer; no other command gets a recoverable nonzero result.
      if (error && args[0] === 'health' && error.code === 2 &&
          !error.killed && !error.signal) {
        reject({ code: 2, stdout });
      } else if (error) {
        reject(error);
      } else {
        resolve(stdout);
      }
    });
  });

/** Preserve a finite set of machine-readable reasons, never child output or paths. */
function sanitizedCommandFailure(executable: string, error: unknown): Error {
  const manager = executable === 'systemctl';
  const prefix = manager ? 'E_TUNNEL_USER_MANAGER' : 'E_TUNNEL_CLIENT';
  let reason = prefix + '_FAILED';
  try {
    if (error !== null && typeof error === 'object') {
      const code = 'code' in error ? error.code : undefined;
      if (code === 'ENOENT' || code === 'EACCES' || code === 'EPERM' || code === 'ETIMEDOUT') {
        reason = code;
      } else if (code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        reason = 'E_TUNNEL_SUBPROCESS_OUTPUT_LIMIT';
      } else if (typeof code === 'number' && Number.isSafeInteger(code) && code !== 0) {
        reason = prefix + '_NONZERO';
      } else if ('signal' in error && typeof error.signal === 'string' &&
          /^SIG[A-Z0-9]+$/.test(error.signal)) {
        reason = 'E_TUNNEL_SUBPROCESS_TERMINATED';
      }
    }
  } catch {
    // Untrusted exception accessors cannot introduce a second failure.
    reason = prefix + '_FAILED';
  }
  return Object.assign(new Error(manager
    ? 'Linux tunnel user manager command failed.'
    : 'Linux tunnel client command failed.'), { code: reason });
}

function safePath(value: string): string {
  if (!path.posix.isAbsolute(value) || /[%$"\\\u0000-\u001f\u007f]/.test(value)) {
    throw new Error('Linux tunnel paths must be absolute and contain no systemd substitutions or control characters.');
  }
  return path.posix.normalize(value);
}

function requireLinux(deps: LinuxTunnelDependencies): void {
  if ((deps.platform ?? process.platform) !== 'linux' || (deps.uid ?? process.getuid)?.() === 0) {
    throw new Error('Linux tunnel requires an unprivileged Linux user.');
  }
}

function parseOptions(args: readonly string[]): { executable: string; profileDir: string; profile: string } {
  let executable: string | undefined;
  let profileDir: string | undefined;
  let profile: string | undefined;
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i];
    const value = args[i + 1];
    if (!value || value.startsWith('--')) throw new Error('Missing Linux tunnel option value.');
    if (key === '--tunnel-client-bin' && !executable) executable = value;
    else if (key === '--profile-dir' && !profileDir) profileDir = value;
    else if (key === '--profile' && !profile) profile = value;
    else throw new Error('Unsupported or duplicated Linux tunnel option.');
  }
  if (!executable || !profileDir || !profile || !namePattern.test(profile)) {
    throw new Error('Linux install requires --tunnel-client-bin, --profile-dir and a valid --profile.');
  }
  return { executable: safePath(executable), profileDir: safePath(profileDir), profile };
}

export function buildLinuxTunnelUnit(executable: string, profileDir: string, profile: string): string {
  const bin = safePath(executable);
  const directory = safePath(profileDir);
  if (!namePattern.test(profile)) throw new Error('Invalid Linux tunnel profile name.');
  return [
    marker, '[Unit]', 'Description=JameDesktopCommander authenticated user tunnel',
    'After=network-online.target', 'Wants=network-online.target', '',
    '[Service]', 'Type=exec',
    'ExecStart="' + bin + '" run --profile-dir "' + directory + '" --profile "' + profile + '"',
    'Restart=on-failure', 'RestartSec=10s',
    'NoNewPrivileges=yes', 'UMask=0077', 'PrivateTmp=yes',
    'StandardOutput=journal', 'StandardError=journal', '',
    '[Install]', 'WantedBy=default.target', '',
  ].join('\n');
}

/**
 * Pure, secret-free inspection of the USER systemd manager environment.
 * Official tunnel-client uses flags > environment > YAML. A registered
 * file: reference is NOT the effective runtime key if an inherited direct
 * API key is set in the user manager; even empty assignments are ambiguous.
 * This is point-in-time only and NEVER permission to rotate a key.
 */
export function inspectLinuxManagerRuntimeKeyEnvironment(value: unknown):
  'no_override_observed' | 'override_present' | 'unverified' {
  if (typeof value !== 'string' || value.length > 65_536) return 'unverified';
  const lines = value.replace(/\r\n/g, '\n');
  if (/\r|[\u0000-\u0009\u000b-\u001f\u007f]/.test(lines)) return 'unverified';
  const items = lines.endsWith('\n') ? lines.slice(0, -1).split('\n') : lines.split('\n');
  if (items.length === 1 && items[0] === '') return 'no_override_observed';
  const names = new Set<string>();
  let override = false;
  for (const line of items) {
    const idx = line.indexOf('=');
    const name = line.slice(0, idx);
    if (idx <= 0 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ||
        names.has(name)) return 'unverified';
    names.add(name);
    if (name === 'CONTROL_PLANE_API_KEY' || name === 'OPENAI_API_KEY') {
      override = true;
    }
  }
  return override ? 'override_present' : 'no_override_observed';
}

// Point-in-time custody check against different-UID path mutation. All
// executable launches use the canonical path, never the original symlink.
// This cannot prevent same-UID replacement or a race before systemd exec;
// those require a separately approved deployment identity and attestation.
async function resolveTrustedExecutable(executable: string): Promise<string> {
  try {
    const canonical = await realpath(executable);
    const uid = process.getuid?.();
    if (uid === undefined) throw new Error('Missing Linux identity');
    let current = canonical;
    let leaf = true;
    for (;;) {
      const info = await lstat(current);
      if (info.isSymbolicLink() ||
          (leaf ? !info.isFile() : !info.isDirectory()) ||
          (info.uid !== 0 && info.uid !== uid)) {
        throw new Error('Untrusted executable component');
      }
      // A root-owned sticky directory such as /tmp prevents *other* users
      // from replacing an existing entry, but is not a same-UID boundary.
      const trustedSticky = !leaf && info.uid === 0 &&
        (info.mode & 0o1000) !== 0;
      if ((info.mode & 0o022) !== 0 && !trustedSticky) {
        throw new Error('Writable executable component');
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
      leaf = false;
    }
    await access(canonical, constants.X_OK);
    return canonical;
  } catch {
    // Do not leak absolute executable paths or host filesystem errors.
    throw new Error('Linux tunnel executable custody cannot be verified.');
  }
}

// A verified client binary must never consume an attacker-writable profile.
// Inspect the canonical directory *and every ancestor*, not just the leaf:
// an untrusted parent can replace the entire profile tree before activation.
// Root-owned sticky parents (for example /tmp) are supported, but not when
// the profile directory itself is writable by a different principal.
// These point-in-time checks do not defeat same-UID changes; the official
// tunnel client must still authenticate the selected profile independently.
async function resolveTrustedProfileDirectory(profileDir: string): Promise<string> {
  try {
    const canonical = await realpath(profileDir);
    const uid = process.getuid?.();
    if (uid === undefined) throw new Error('Missing Linux identity');
    let current = canonical;
    for (;;) {
      const info = await lstat(current);
      const rootOwnedStickyAncestor = current !== canonical && info.uid === 0 &&
        (info.mode & 0o1000) !== 0;
      if (!info.isDirectory() || info.isSymbolicLink() ||
          (info.uid !== 0 && info.uid !== uid) ||
          ((info.mode & 0o022) !== 0 && !rootOwnedStickyAncestor)) {
        throw new Error('Unsafe tunnel profile component');
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
    return canonical;
  } catch {
    throw new Error('Linux tunnel profile directory custody cannot be verified.');
  }
}

// Profile parsing is observational: never allocate or parse unbounded input.
// Read only through the already-opened descriptor, not a re-resolved pathname.
export async function readBoundedStatusProfileFile(file: FileHandle): Promise<string> {
  const maxBytes = 1024 * 1024;
  const info = await file.stat();
  if (!info.isFile() || !Number.isSafeInteger(info.size) ||
      info.size < 0 || info.size > maxBytes) {
    throw new Error('Linux tunnel status profile exceeds allowed size.');
  }
  // The file can grow after stat(): cap the actual read as well.
  const bytes = Buffer.alloc(maxBytes + 1);
  let offset = 0;
  while (offset < bytes.length) {
    const result = await file.read(bytes, offset, bytes.length - offset, offset);
    if (result.bytesRead === 0) break;
    offset += result.bytesRead;
  }
  if (offset > maxBytes) {
    throw new Error('Linux tunnel status profile exceeds allowed size.');
  }
  return bytes.toString('utf8', 0, offset);
}

// A trusted parent does not protect an existing file with unsafe permissions.
// Read and check the same opened regular file. This is a point-in-time check,
// not protection against same-user writes or concurrent ancestor replacement.
async function readTrustedStatusProfile(profileFile: string): Promise<string> {
  try {
    await resolveTrustedProfileDirectory(path.dirname(profileFile));
    const file = await open(profileFile, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      const uid = process.getuid?.();
      if (uid === undefined || !info.isFile() || (info.uid !== 0 && info.uid !== uid) ||
          (info.mode & 0o022) !== 0) {
        throw new Error('Untrusted profile file');
      }
      return await readBoundedStatusProfileFile(file);
    } finally {
      await file.close();
    }
  } catch {
    throw new Error('Linux tunnel status profile custody cannot be verified.');
  }
}

function unitPath(home: string): string {
  return path.join(safePath(home), '.config', 'systemd', 'user', LINUX_TUNNEL_UNIT);
}

// Recovery is authorized by a JDC marker and protected user-owned file.
// It does NOT grant permission to execute altered service content.
async function readOwnedManagedUnit(home: string): Promise<string> {
  const file = unitPath(home);
  const metadata = await lstat(file);
  if (!metadata.isFile() || metadata.isSymbolicLink() ||
      metadata.uid !== (process.getuid?.() ?? -1) || (metadata.mode & 0o022)) {
    throw new Error('Linux tunnel unit has unsafe ownership, file type or permissions.');
  }
  const content = await readFile(file, 'utf8');
  if (!content.startsWith(marker + '\n')) throw new Error('Linux tunnel unit is not JDC-managed.');
  return content;
}

async function unitRegistration(home: string): Promise<{ executable: string; profileDir: string; profile: string }> {
  const content = await readOwnedManagedUnit(home);
  const match = unitExec.exec(content);
  if (!match || content.match(/^ExecStart=/gm)?.length !== 1) {
    throw new Error('Linux tunnel unit has an invalid execution contract.');
  }
  // A marker and one plausible ExecStart are insufficient: extra systemd
  // directives could execute additional programs under this user account.
  // Only the exact versioned template written by this lifecycle is trusted.
  if (content !== buildLinuxTunnelUnit(match[1], match[2], match[3])) {
    throw new RejectedLinuxTunnelLifecycleError('E_TUNNEL_UNIT_TEMPLATE_MISMATCH');
  }
  const recordedExecutable = safePath(match[1]);
  const executable = await resolveTrustedExecutable(recordedExecutable);
  if (executable !== recordedExecutable) {
    throw new Error('Linux tunnel executable registration changed.');
  }
  const profileDir = await resolveTrustedProfileDirectory(safePath(match[2]));
  if (profileDir !== match[2]) {
    throw new Error('Linux tunnel registered profile directory changed.');
  }
  return { executable, profileDir, profile: match[3] };
}

// Strictly typed, static lifecycle denials preserve operator actionability
// without forwarding systemctl output, service contents or private paths.
class RejectedLinuxTunnelLifecycleError extends Error {
  readonly code: 'E_TUNNEL_UNIT_TEMPLATE_MISMATCH' | 'E_TUNNEL_RESTART_NOT_ACTIVE';

  constructor(code: 'E_TUNNEL_UNIT_TEMPLATE_MISMATCH' | 'E_TUNNEL_RESTART_NOT_ACTIVE') {
    super(code === 'E_TUNNEL_UNIT_TEMPLATE_MISMATCH'
      ? 'Linux tunnel unit differs from the managed template.'
      : 'Linux tunnel restart requires an enabled, active user service.');
    this.code = code;
    this.name = 'RejectedLinuxTunnelLifecycleError';
  }
}

// Only a fixed, trusted reason can cross from effective systemd metadata
// validation into the user-facing CLI. Never expose manager-provided paths.
class UntrustedEffectiveSystemdUnitError extends Error {
  readonly code = 'E_TUNNEL_EFFECTIVE_UNIT_UNVERIFIED';

  constructor(reason: 'metadata' | 'definition') {
    super(reason === 'metadata'
      ? 'Linux tunnel effective systemd unit metadata is invalid.'
      : 'Linux tunnel effective systemd unit differs from the managed definition.');
    this.name = 'UntrustedEffectiveSystemdUnitError';
  }
}

// systemd merges manager-selected fragments and drop-ins across its entire
// unit search path. Trust the *loaded* manager metadata, not a file scan.
async function assertTrustedLoadedUnit(
  home: string,
  systemctl: (args: readonly string[]) => Promise<string>,
): Promise<void> {
  const output = await systemctl([
    'show', LINUX_TUNNEL_UNIT,
    '--property=FragmentPath',
    '--property=DropInPaths',
    '--property=LoadState',
    '--property=NeedDaemonReload',
    '--no-pager',
  ]);
  const expectedKeys = new Set(['FragmentPath', 'DropInPaths', 'LoadState', 'NeedDaemonReload']);
  const props = new Map<string, string>();
  for (const line of output.trimEnd().split('\n')) {
    const idx = line.indexOf('=');
    const key = line.slice(0, idx);
    if (idx < 1 || !expectedKeys.has(key) || props.has(key)) {
      throw new UntrustedEffectiveSystemdUnitError('metadata');
    }
    props.set(key, line.slice(idx + 1));
  }
  const fragment = await realpath(unitPath(home));
  // Fail closed if configuration is stale or another fragment/drop-in is
  // loaded. No untrusted manager paths are copied to logs or CLI errors.
  if (props.size !== expectedKeys.size ||
      props.get('FragmentPath') !== fragment ||
      props.get('DropInPaths') !== '' ||
      props.get('LoadState') !== 'loaded' ||
      props.get('NeedDaemonReload') !== 'no') {
    throw new UntrustedEffectiveSystemdUnitError('definition');
  }
}

// Read-only preflight: reject mutable HOME ancestors before asking the
// authenticated tunnel client to consume any profiles, and before creating
// managed systemd files. The same check is enforced during installation.
async function assertTrustedHomeAncestors(home: string): Promise<void> {
  const resolvedHome = await realpath(home);
  if (resolvedHome !== home) throw new Error('HOME must be its canonical directory.');
  // Validate directories ABOVE HOME before creating any managed config.
  // Ownership of HOME itself does not prevent another user from replacing a
  // component of an unprotected parent path. Root-owned sticky /tmp is a
  // supported exception; the final HOME and its children remain private.
  for (let ancestor = path.dirname(home); ; ancestor = path.dirname(ancestor)) {
    const metadata = await lstat(ancestor);
    const owner = process.getuid?.();
    const rootOwnedSticky = metadata.uid === 0 && (metadata.mode & 0o1000) !== 0;
    if (!metadata.isDirectory() || metadata.isSymbolicLink() ||
        (metadata.uid !== 0 && metadata.uid !== owner) ||
        ((metadata.mode & 0o022) !== 0 && !rootOwnedSticky)) {
      throw new Error('Linux tunnel configuration ancestor is writable or untrusted.');
    }
    if (path.dirname(ancestor) === ancestor) break;
  }
}

async function ensureUserDirectory(home: string, create = true): Promise<void> {
  await assertTrustedHomeAncestors(home);
  for (const dir of [home, path.join(home, '.config'), path.join(home, '.config', 'systemd'),
    path.join(home, '.config', 'systemd', 'user')]) {
    if (create && dir !== home) await mkdir(dir, { mode: 0o700 }).catch((e: NodeJS.ErrnoException) => {
      if (e.code !== 'EEXIST') throw e;
    });
    const st = await lstat(dir);
    if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== process.getuid?.()) {
      throw new Error('Linux tunnel configuration directory is not owned by the current user.');
    }
    // Ownership alone does not protect an OS unit from a different principal
    // allowed to write to one of its ancestor directories.
    if ((st.mode & 0o022) !== 0) {
      throw new Error('Linux tunnel configuration directory is writable by another principal.');
    }
  }
}

// Parse the manager's exact two-property response once. A regex presence
// check could accept contradictory or duplicated state declarations and
// wrongly report health or authorize try-restart.
function parseActivationState(response: string): { active: boolean; enabled: boolean } {
  const expected = new Set(['ActiveState', 'UnitFileState']);
  const entries = new Map<string, string>();
  const lines = (response.endsWith('\n') ? response.slice(0, -1) : response).split('\n');
  for (const line of lines) {
    const index = line.indexOf('=');
    const key = line.slice(0, index);
    const value = line.slice(index + 1);
    if (index < 1 || !expected.has(key) || entries.has(key) ||
        !value || value.trim() !== value) {
      throw new Error('Invalid Linux tunnel systemd activation state response.');
    }
    entries.set(key, value);
  }
  if (entries.size !== expected.size) {
    throw new Error('Invalid Linux tunnel systemd activation state response.');
  }
  // Values come from systemd's documented high-level activation and unit
  // installation states. Unknown output must not be silently interpreted as
  // a valid "inactive" or "disabled" service. New systemd values fail closed
  // until this contract is independently reviewed.
  const activeStates = new Set([
    'active', 'inactive', 'failed', 'activating', 'deactivating',
    'maintenance', 'reloading', 'refreshing',
  ]);
  const unitFileStates = new Set([
    'enabled', 'enabled-runtime', 'disabled', 'linked', 'linked-runtime',
    'masked', 'masked-runtime', 'static', 'invalid', 'alias', 'indirect',
    'generated', 'transient', 'bad', 'not-found',
  ]);
  const activeState = entries.get('ActiveState') ?? '';
  const unitFileState = entries.get('UnitFileState') ?? '';
  if (!activeStates.has(activeState) || !unitFileStates.has(unitFileState)) {
    throw new Error('Invalid Linux tunnel systemd activation state response.');
  }
  return { active: activeState === 'active', enabled: unitFileState === 'enabled' };
}

// JSON/YAML parser diagnostics may quote sensitive input. Keep parse errors
// distinct by source without forwarding messages, source snippets or causes.
function parseClientJson(value: string, label: string): unknown {
  try {
    return JSON.parse(value) as unknown;
  } catch {
    throw new Error('Invalid tunnel ' + label + ' response.');
  }
}

function healthFromJson(value: string, exitCode: 0 | 2): { healthy: boolean; controlPlanePoll: boolean } {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 65536) {
    throw new Error('Invalid tunnel health response.');
  }
  const parsed = parseClientJson(value, 'health');
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('Invalid tunnel health response.');
  const obj = parsed as Record<string, unknown>;
  function checked(key: string): boolean {
    const entry = obj[key];
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry) ||
        typeof (entry as Record<string, unknown>).ok !== 'boolean') throw new Error('Invalid health field ' + key);
    return (entry as { ok: boolean }).ok;
  }
  const live = checked('healthz');
  const ready = checked('readyz');
  const poll = checked('control_plane_poll');
  const healthy = live && ready && poll;
  if (obj.result !== (exitCode === 0 ? 'ok' : 'fail') || healthy !== (exitCode === 0)) {
    throw new Error('Invalid tunnel result.');
  }
  return { healthy, controlPlanePoll: poll };
}

/** Read the registered client's documented health exit/report pair, not raw errors. */
export async function observeLinuxTunnelHealth(
  executable: string,
  urlFile: string,
  run: NonNullable<LinuxTunnelDependencies['run']> = defaultRun,
): Promise<{ healthy: boolean; controlPlanePoll: boolean }> {
  let stdout: string;
  let exitCode: 0 | 2 = 0;
  try {
    stdout = await run(executable, ['health', '--json', '--url-file', urlFile, '--require-control-plane-poll']);
  } catch (error) {
    // Exit 2 with a complete report means observed unhealthy, not missing
    // service registration. All other subprocess failures remain errors.
    let report: string | undefined;
    try {
      if (error !== null && typeof error === 'object' &&
          'code' in error && error.code === 2 &&
          (!('killed' in error) || error.killed === false) &&
          (!('signal' in error) || error.signal === null || error.signal === undefined) &&
          'stdout' in error && typeof error.stdout === 'string') {
        report = error.stdout;
      }
    } catch {
      // Accessors must not leak an exception.
    }
    if (report === undefined) throw sanitizedCommandFailure(executable, error);
    stdout = report;
    exitCode = 2;
  }
  return healthFromJson(stdout, exitCode);
}

// Resolve only the registered, custody-checked official-client profile.
// A caller-provided endpoint or a neighboring/symlinked profile cannot
// select another local service. This remains a point-in-time check.
async function selectedRegisteredHealthUrlFile(
  registration: { executable: string; profileDir: string; profile: string },
  run: (executable: string, args: readonly string[]) => Promise<string>,
): Promise<{
  urlFile: string;
  credentialSource: TunnelCredentialSource;
  /** Internal only: never return this raw reference to a CLI or status response. */
  credentialFile: string | null;
}> {
  const list = parseClientJson(await run(registration.executable,
    ['profiles', 'list', '--profile-dir', registration.profileDir, '--json']), 'profiles list');
  if (!Array.isArray(list)) throw new Error('Invalid tunnel profiles list.');
  const matches = list.filter((item) => typeof item === 'object' && item !== null &&
    !Array.isArray(item) && (item as { name?: unknown }).name === registration.profile);
  if (matches.length !== 1) throw new Error('Tunnel profile missing or ambiguous.');
  const entry = matches[0] as { path?: unknown };
  if (typeof entry.path !== 'string') throw new Error('Tunnel profile not found.');
  const canonicalProfileDir = await resolveTrustedProfileDirectory(registration.profileDir);
  if (canonicalProfileDir !== registration.profileDir) {
    throw new Error('Tunnel registered profile directory changed.');
  }
  const profileFile = await realpath(safePath(entry.path)).catch(() => {
    throw new Error('Linux tunnel status profile is unavailable.');
  });
  const relativeProfile = path.relative(canonicalProfileDir, profileFile);
  if (!relativeProfile || relativeProfile === '..' ||
      relativeProfile.startsWith('..' + path.sep) ||
      path.isAbsolute(relativeProfile)) {
    throw new Error('Tunnel profile is outside registered profile directory.');
  }
  const profileText = await readTrustedStatusProfile(profileFile);
  let profile: {
    health?: { url_file?: unknown };
    control_plane?: { api_key?: unknown };
  };
  try {
    profile = YAML.parse(profileText) as { health?: { url_file?: unknown } };
  } catch {
    throw new Error('Invalid tunnel status profile.');
  }
  if (typeof profile?.health?.url_file !== 'string') {
    throw new Error('Missing tunnel health URL reference.');
  }
  const credentialSource = classifyTunnelCredentialSource(profile);
  const rawReference = profile.control_plane?.api_key;
  const credentialFile = credentialSource === 'file_reference' &&
    typeof rawReference === 'string' && rawReference.startsWith('file:/')
    ? rawReference.slice(5) : null;
  return {
    urlFile: safePath(profile.health.url_file),
    credentialSource,
    credentialFile,
  };
}

// Point-in-time proof only: an installed unit's registered profile refers to
// a regular private file owned by the operator. This MUST NOT authorize a
// subsequent write: same-UID replacement and changes after close are possible.
async function verifyRegisteredCredentialFile(filePath: string): Promise<void> {
  try {
    const target = safePath(filePath);
    const parent = path.dirname(target);
    // Reject symlinked ancestry: canonicalization alone hides replacement.
    if (await resolveTrustedProfileDirectory(parent) !== parent) {
      throw new Error('Credential parent is not canonical');
    }
    const handle = await open(target,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await handle.stat();
      const uid = process.getuid?.();
      if (uid === undefined || uid === 0 ||
          !info.isFile() || info.isSymbolicLink() ||
          info.uid !== uid || info.nlink !== 1 ||
          (info.mode & 0o777) !== 0o600 ||
          info.size < 1 || info.size > 8192) {
        throw new Error('Credential file is not private and regular');
      }
    } finally {
      await handle.close();
    }
  } catch {
    // Never return a credential path, filesystem message or token bytes.
    throw new Error('Linux tunnel credential file custody cannot be verified.');
  }
}

// The local admin URL file may live outside profileDir, but only a
// regular file in OS-principal-controlled ancestry may select a loopback
// diagnostic endpoint. Handle acquisition and bounded reading prevent
// final-component symlink substitution and unbounded FIFO blocking.
async function readTrustedHealthUrlFile(urlFile: string): Promise<string> {
  try {
    await resolveTrustedProfileDirectory(path.dirname(urlFile));
    const file = await open(urlFile, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      const uid = process.getuid?.();
      if (uid === undefined || !info.isFile() || (info.uid !== 0 && info.uid !== uid) ||
          (info.mode & 0o022) !== 0 || info.size === 0 || info.size > 2048) {
        throw new Error('Untrusted URL file');
      }
      const buffer = Buffer.alloc(2049);
      const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
      if (bytesRead === 0 || bytesRead > 2048) throw new Error('Invalid URL file size');
      return new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, bytesRead)).trim();
    } finally {
      await file.close();
    }
  } catch {
    throw new Error('Linux tunnel health URL file custody cannot be verified.');
  }
}

export async function runLinuxTunnelCommand(
  args: readonly string[],
  dependencies: LinuxTunnelDependencies = {},
): Promise<{
  action: string;
  unit: string;
  status?: LinuxTunnelStatus;
  diagnostics?: TunnelFunctionalDiagnostics;
  overview?: LinuxTunnelOperatorOverviewV1;
  credentialCheck?: LinuxTunnelCredentialCheck;
}> {
  requireLinux(dependencies);
  const home = safePath(dependencies.home ?? process.env.HOME ?? '');
  const externalRun = dependencies.run ?? defaultRun;
  // External command diagnostics can include executable paths, profile data,
  // or bearer material. Never forward their message/cause to the CLI.
  // Preserve command category so operators can distinguish service failures
  // from official client failures without disclosing sensitive values.
  const run = async (executable: string, parts: readonly string[]): Promise<string> => {
    try {
      return await externalRun(executable, parts);
    } catch (error) {
      throw sanitizedCommandFailure(executable, error);
    }
  };
  const systemctl = (parts: readonly string[]) => run('systemctl', ['--user', ...parts]);
  const [action, ...options] = args;
  if (!['doctor', 'install', 'start', 'stop', 'restart', 'status', 'overview', 'diagnose', 'credential-check', 'uninstall'].includes(action ?? '')) {
    throw new Error('Linux tunnel supports doctor, install, start, stop, restart, status, overview, diagnose, credential-check and uninstall.');
  }
  // The observer reuses already reviewed status and diagnostic readers.
  // Each OS observation is point-in-time; disagreement cannot imply remote success.
  if (action === 'overview') {
    if (options.length) throw new Error('Linux tunnel action accepts no extra arguments.');
    let status: LinuxTunnelStatus | null = null;
    try {
      status = (await runLinuxTunnelCommand(['status'], dependencies)).status ?? null;
    } catch {
      // Preserve a fixed unavailable reason, never raw provider/OS details.
    }
    let diagnostics: TunnelFunctionalDiagnostics | null = null;
    if (status?.active && status.enabled) {
      try {
        diagnostics = (await runLinuxTunnelCommand(['diagnose'], dependencies)).diagnostics ?? null;
      } catch {
        // An interrupted or unavailable local probe remains unverified.
      }
    }
    return { action, unit: LINUX_TUNNEL_UNIT,
      overview: projectLinuxOperatorOverview(status, diagnostics) };
  }
  // Do not mutate files when the user manager or DBus session is absent.
  const managerEnvironment = await systemctl(['show-environment']);
  const unit = LINUX_TUNNEL_UNIT;
  if (action === 'install' || action === 'doctor') {
    const parsed = parseOptions(options);
    // Preserve the existing HOME-ancestor denial before validating a
    // profile nested below it. This preflight does not create any unit.
    if (action === 'install') await assertTrustedHomeAncestors(home);
    const executable = await resolveTrustedExecutable(parsed.executable);
    const profileDir = await resolveTrustedProfileDirectory(parsed.profileDir);
    if (!(await stat(profileDir)).isDirectory()) throw new Error('Tunnel profile directory unavailable.');
    await run(executable, ['doctor', '--profile-dir', profileDir, '--profile', parsed.profile, '--explain']);
    // A read-only JDC preflight must never create a unit or change its state.
    // The official client doctor owns its own diagnostic behavior.
    if (action === 'doctor') return { action, unit };
    await ensureUserDirectory(home);
    const unitFile = unitPath(home);
    await writeFile(unitFile, buildLinuxTunnelUnit(executable, profileDir, parsed.profile),
      { flag: 'wx', mode: 0o600 });
    // A failed reload leaves a disabled, JDC-managed unit for explicit uninstall.
    await systemctl(['daemon-reload']);
  } else {
    if (options.length) throw new Error('Linux tunnel action accepts no extra arguments.');
    const recovery = action === 'stop' || action === 'uninstall';
    // Verify every ancestor on executable/health paths before trusting the
    // owned unit. UNINSTALL also requires a protected parent to unlink safely.
    // STOP deliberately remains available when the parent is compromised:
    // disabling the fixed systemd unit name must not require deleting files.
    if (action !== 'stop') {
      await ensureUserDirectory(home, false);
    }
    // STOP/UNINSTALL must be available for an altered but still user-owned
    // JDC-marked unit. START/RESTART/STATUS require the exact executable
    // template and reject it if modified.
    const registration = recovery
      ? (await readOwnedManagedUnit(home), null)
      : await unitRegistration(home);
    // Never activate, conditionally restart, or claim health for a unit whose
    // manager-loaded definition differs from the sole JDC-owned fragment.
    // STOP and UNINSTALL remain available to recover a compromised service.
    if (action === 'start' || action === 'restart' || action === 'status' ||
        action === 'diagnose' || action === 'credential-check') {
      await assertTrustedLoadedUnit(home, systemctl);
    }
    if (action === 'start') {
      await systemctl(['enable', '--now', unit]);
    } else if (action === 'restart') {
      // First reject an inactive/disabled unit; also use try-restart so
      // the systemd manager cannot revive a unit stopped after this check.
      const state = parseActivationState(await systemctl(['show', unit,
        '--property=ActiveState', '--property=UnitFileState', '--no-pager']));
      if (!state.active || !state.enabled) {
        throw new RejectedLinuxTunnelLifecycleError('E_TUNNEL_RESTART_NOT_ACTIVE');
      }
      // A successful restart does not establish remote control-plane readiness.
      await systemctl(['try-restart', unit]);
    } else if (action === 'stop' || action === 'uninstall') {
      await systemctl(['disable', '--now', unit]);
      if (action === 'uninstall') {
        await unlink(unitPath(home));
        await systemctl(['daemon-reload']);
      }
    } else if (action === 'credential-check') {
      if (!registration) throw new Error('Linux tunnel registration unavailable.');
      const observed = await selectedRegisteredHealthUrlFile(registration, run);
      if (observed.credentialSource === 'file_reference') {
        if (inspectLinuxManagerRuntimeKeyEnvironment(managerEnvironment) !==
            'no_override_observed') {
          // Never echo the actual manager environment or its secret values.
          throw new Error('Linux tunnel effective credential source cannot be verified.');
        }
        if (!observed.credentialFile) {
          throw new Error('Linux tunnel file credential reference is unsupported.');
        }
        await verifyRegisteredCredentialFile(observed.credentialFile);
      }
      return {
        action, unit,
        credentialCheck: {
          kind: 'registered_credential_custody_v1',
          source: observed.credentialSource,
          custody: observed.credentialSource === 'file_reference'
            ? 'verified_point_in_time' : 'not_checked',
          rotationAuthorized: false,
          remoteAuthentication: 'not_checked',
        },
      };
    } else if (action === 'status') {
      const { active, enabled } = parseActivationState(
        await systemctl(['show', unit, '--property=ActiveState', '--property=UnitFileState', '--no-pager']),
      );
      let health = { healthy: false, controlPlanePoll: false };
      let credentialSource: TunnelCredentialSource = 'unverified';
      if (active) {
        if (!registration) throw new Error('Linux tunnel registration unavailable.');
        const observed = await selectedRegisteredHealthUrlFile(registration, run);
        credentialSource = observed.credentialSource;
        health = await observeLinuxTunnelHealth(registration.executable, observed.urlFile, externalRun);
      }
      return { action, unit, status: {
        unit, active, enabled, ...health, credentialSource,
        lifecycleObservation: assessTunnelLocalLifecycle({ active, enabled, ...health }),
      } };
    } else if (action === 'diagnose') {
      const { active } = parseActivationState(await systemctl([
        'show', unit, '--property=ActiveState', '--property=UnitFileState', '--no-pager',
      ]));
      if (!active) {
        throw new Error('Linux tunnel local diagnostics unavailable: user service is inactive.');
      }
      if (!registration) throw new Error('Linux tunnel registration unavailable.');
      const observed = await selectedRegisteredHealthUrlFile(registration, run);
      const baseUrl = await readTrustedHealthUrlFile(observed.urlFile);
      try {
        const diagnostics = await readTunnelFunctionalDiagnostics(baseUrl, dependencies.fetchFn);
        return { action, unit, diagnostics };
      } catch {
        // A malformed local endpoint, refused connection, or JSON parser error
        // may contain untrusted source text; the CLI reports a fixed category.
        throw new Error('Linux tunnel local HTTP endpoint is unavailable or invalid.');
      }
    }
  }
  return { action, unit };
}
