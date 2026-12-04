import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

const repo = path.resolve(import.meta.dirname, '..');
const workflow = fs.readFileSync(path.join(repo,
  '.github/workflows/t011-capability-feasibility.yml'), 'utf8');
const linux = 'test/security/t011-linux-storage-domain-acceptance.sh';
const windows = 'test/security/t011-windows-storage-domain-acceptance.ps1';

test('cross-volume custody exercises real OS fixtures on both hosted platforms', () => {
  for (const [script, invocation] of [
    [linux, 'bash test/security/t011-linux-storage-domain-acceptance.sh'],
    [windows, 'pwsh -NoProfile -File test/security/t011-windows-storage-domain-acceptance.ps1'],
  ]) {
    assert.ok(fs.existsSync(path.join(repo, script)), `missing ${script}`);
    assert.ok(workflow.includes(invocation), `native CI must execute ${invocation}`);
  }
});
test('cross-volume proof includes positive links, genuine denials and outside integrity', () => {
  for (const source of [linux, windows]) {
    const content = fs.readFileSync(path.join(repo, source), 'utf8');
    assert.match(content, /RUNNER_ENVIRONMENT/);
    assert.match(content, /SAME_VOLUME_HARDLINK_PASS/);
    assert.match(content, /CROSS_VOLUME_HARDLINK_DENIED/);
    assert.match(content, /EXTERIOR_BYTES_UNCHANGED/);
    assert.doesNotMatch(content, /continue-on-error/);
  }
});

test('hosted SDK state is private to the issued mount namespace for all three real SDK paths', () => {
  const harness = fs.readFileSync(path.join(repo, linux), 'utf8');
  const issuer = fs.readFileSync(path.join(repo,
    'native/authority-service/examples/linux_peered_read_proof.rs'), 'utf8');
  assert.match(harness, /install -d -o root -g root -m 0700 -- "\$base\/client-state"/);
  const launch = issuer.slice(issuer.indexOf('fn launch_sdk('), issuer.indexOf('fn verify_sdk_process_custody('));
  assert.ok(launch.indexOf('mount_sdk_state(') >= 0);
  assert.ok(launch.indexOf('mount_sdk_state(') < launch.indexOf('libc::unshare(libc::CLONE_NEWUSER)'));
  assert.match(issuer, /libc::CLONE_NEWNS/);
  assert.match(issuer, /libc::MS_PRIVATE/);
  // Pathname sockets must retain their real mount identity under AppArmor.
  // Each trusted authority starts in a fresh private mount namespace; the
  // client joins that exact pinned namespace before creating its user ns.
  assert.equal((harness.match(/unshare --mount --propagation private --/g) || []).length, 3);
  assert.match(issuer, /libc::SO_PEERPIDFD/);
  assert.match(issuer, /receive_fixture_descriptor\(&channel\)/);
  assert.match(issuer, /libc::setns\(namespace\.as_raw_fd\(\), libc::CLONE_NEWNS\)/);
  assert.doesNotMatch(launch, /libc::unshare\(libc::CLONE_NEWNS\)/);
  assert.match(issuer, /same_namespace\(&mount_namespace, &authority\.namespace\)/);
  assert.match(issuer, /T011_LINUX_SDK_SHARED_AUTHORITY_MOUNT_PASS_NONRELEASE/);
  assert.equal((harness.match(/grep -Fxq .*T011_LINUX_SDK_SHARED_AUTHORITY_MOUNT_PASS_NONRELEASE/g) || []).length, 3);
  assert.doesNotMatch(harness, /attach_disconnected|apparmor_parser\s+-C/);
  assert.match(issuer, /libc::MS_NOEXEC/);
  assert.match(issuer, /NS_GET_USERNS/);
  assert.match(issuer, /verify_sdk_state/);
  assert.match(issuer, /\/root\/|\/root\{/);
  assert.match(issuer, /T011_LINUX_SDK_PRIVATE_STATE_PASS_NONRELEASE/);
  assert.equal((harness.match(/grep -Fxq .*T011_LINUX_SDK_PRIVATE_STATE_PASS_NONRELEASE/g) || []).length, 3);
  for (const fixture of ['t011-issued-sdk-native-read.mjs', 't011-issued-sdk-native-mutations.mjs']) {
    const source = fs.readFileSync(path.join(repo, 'test/security/support', fixture), 'utf8');
    const canary = source.indexOf('sdk-state-proof');
    const ready = source.indexOf("writeSync(0, 'R')");
    assert.ok(canary >= 0 && ready > canary, 'real SDK must prove private write before release');
  }
});

test('hosted Linux SDK issuance requires enforced process custody before native attestation', () => {
  const script = fs.readFileSync(path.join(repo, linux), 'utf8');
  const issuer = fs.readFileSync(path.join(repo,
    'native/authority-service/examples/linux_peered_read_proof.rs'), 'utf8');
  assert.match(script, /apparmor_parser -a -K/);
  assert.match(script, /apparmor_parser -R -K/);
  assert.match(script, /deny ptrace \(readby, tracedby\),/); // codespell:ignore readby
  assert.match(script, /node_binary="\$base\/sdk-node"/);
  assert.match(script, /\/sys\/kernel\/security\/apparmor\/profiles/);
  const custody = issuer.indexOf('verify_sdk_process_custody(',
    issuer.indexOf('fn issue('));
  const attestation = issuer.indexOf('send_attestation(&channel', custody);
  assert.ok(custody >= 0 && attestation > custody);
  assert.match(issuer, /\/attr\/apparmor\/current/);
  // The target profile alone cannot exclude an unconfined same-UID peer.
  // A root-created user namespace must precede the credential drop and exec.
  assert.match(issuer, /libc::unshare\(libc::CLONE_NEWUSER\)/);
  assert.match(issuer, /NS_GET_OWNER_UID/);
  assert.match(issuer, /NS_GET_PARENT/);
  assert.match(issuer, /uid_map/);
  assert.match(issuer, /gid_map/);
  assert.match(issuer, /PR_SET_NO_NEW_PRIVS/);
  assert.match(issuer, /verify_sdk_namespace/);
  assert.match(issuer, /launch-sdk/);
  for (const fixture of ['t011-issued-sdk-native-read.mjs', 't011-issued-sdk-native-mutations.mjs']) {
    const source = fs.readFileSync(path.join(repo, 'test/security/support', fixture), 'utf8');
    assert.match(source, /writeSync\(0, /);
    assert.match(source, /readSync\(0, /);
  }
  assert.match(issuer, /SYS_pidfd_getfd/);
  assert.match(issuer, /Some\(libc::EACCES\) \| Some\(libc::EPERM\)/);
  assert.match(issuer, /inspect-control/);
  assert.match(issuer, /inspect-protected/);
  assert.match(issuer, /T011_LINUX_SDK_POST_EXEC_CUSTODY_PASS_NONRELEASE/);
  assert.equal((script.match(/grep -Fxq T011_LINUX_SDK_POST_EXEC_CUSTODY_PASS_NONRELEASE/g) || []).length, 2);
  assert.match(script, /grep -Fxq 'T011_LINUX_SDK_POST_EXEC_CUSTODY_PASS_NONRELEASE'[\s\\]+<<<"\$sdk_issuer_output"/);
});

test('hosted SDK executable is non-readable at exec and kernel dump policy is checked', () => {
  const script = fs.readFileSync(path.join(repo, linux), 'utf8');
  const issuer = fs.readFileSync(path.join(repo,
    'native/authority-service/examples/linux_peered_read_proof.rs'), 'utf8');
  assert.match(script, /install -o root -g "\$client_gid" -m 0510 -- "\$node_source" "\$node_binary"/);
  assert.match(issuer, /image\.mode\(\) & 0o7777 != 0o510/);
  assert.match(issuer, /\/proc\/sys\/fs\/suid_dumpable/);
  assert.match(script, /-u jdc-mcp-client -- test ! -r "\$node_binary"/);
  assert.match(script, /-u jdc-mcp-client -- test -x "\$node_binary"/);
});

test('managed Windows host starts only after its issued SDK binds the HTTPS endpoint', () => {
  const controller = fs.readFileSync(path.join(repo,
    'test/security/t011-windows-scm-acceptance.ps1'), 'utf8');
  const sdk = fs.readFileSync(path.join(repo,
    'test/security/support/t011-windows-scm-managed-client.mjs'), 'utf8');
  const scenario = controller.slice(controller.indexOf('$record = Join-Path $handoff $recordName'));
  const startBroker = scenario.indexOf('& $sc start $serviceName');
  const ready = scenario.indexOf('Wait-ManagedSdkReady $sdkManagedState $issuerSid');
  const startHost = scenario.indexOf('& $sc start $hostName');
  assert.ok(startBroker >= 0 && ready > startBroker && startHost > ready);
  const start = sdk.indexOf('await runtime.startManagedMcpListener(endpoint.server, port)');
  assert.ok(start >= 0 && sdk.indexOf('renameSync(') > start);
  const runtime = fs.readFileSync(path.join(repo, 'src/security/managed-mcp-http.ts'), 'utf8');
  const owner = runtime.slice(runtime.indexOf('export async function startManagedMcpListener('));
  const subscribe = owner.indexOf("once(server, 'listening'");
  const bind = owner.indexOf("server.listen({ host: '127.0.0.1', port, exclusive: true })");
  const listening = owner.indexOf('await listening;');
  const publish = owner.indexOf('return Object.freeze({ port: address.port, close });');
  assert.ok(subscribe >= 0 && bind > subscribe && listening > bind && publish > listening);
});

test('managed Linux host credentials are exposed only by a private read-only mount', () => {
  const source = fs.readFileSync(path.join(repo,
    'test/security/managed_tunnel_native_read_test.go'), 'utf8');
  assert.match(source, /--property=BindReadOnlyPaths=/);
  assert.doesNotMatch(source, /--property=LoadCredential=host\.key:/);
  assert.match(source, /root\(t, "install", "-d", "-o", "root", "-g", "root", "-m", "0700", privateParent\)/);
  assert.match(source, /root\(t, "install", "-o", "root", "-g", account, "-m", "0440",/);
  assert.match(source, /root\(t, "-u", user, "--", "test", "!", "-r", credentialSource/);
  assert.match(source, /root\(t, "-u", user, "--", "test", "!", "-r", credentials\+"\/host\.key"\)/);
  assert.match(source, /root\(t, "-u", user, "--", "test", "!", "-r", hostKey\)/);
  assert.match(source, /copied host configuration unexpectedly authenticated/);
});

test('Linux journaled storage survives a real unmount and remount of the same protected ext4 volume', () => {
  const script = fs.readFileSync(path.join(repo, linux), 'utf8');
  assert.match(script, /mkfs\.ext4 -F -q -m 0 "\$volume_image"/);
  assert.match(script, /losetup --find --show --nooverlap "\$volume_image"/);
  assert.match(script, /mount -t ext4 -o rw,nosuid,nodev "\$volume_device" "\$isolated"/);
  assert.doesNotMatch(script, /mount -t tmpfs .*"\$isolated"/);
  const restart = script.indexOf('T011_LINUX_PERSISTENT_VOLUME_REATTACH_PASS_NONRELEASE');
  assert.ok(restart > script.indexOf('T011_LINUX_ADMITTED_JOURNALED_MUTATIONS_PASS_NONRELEASE'));
  assert.ok(restart < script.indexOf('T011_LINUX_ROOT_ISSUED_SDK_MUTATION_CLIENT_PASS_NONRELEASE'));
  assert.match(script, /umount -- "\$isolated"\s+if mountpoint -q "\$isolated"/);
  assert.match(script, /losetup --detach "\$volume_device"/);
});
