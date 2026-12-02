#!/usr/bin/env bash
# T011 #148: disposable Linux mount/device isolation proof. NON-RELEASE.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_OS:-}" != Linux ||
      "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$(id -u)" -eq 0 ]]; then
  echo 'E_STORAGE_DOMAIN_HOSTED_LINUX_REQUIRED' >&2
  exit 1
fi
command -v mountpoint >/dev/null
command -v findmnt >/dev/null
command -v setpriv >/dev/null
command -v unshare >/dev/null
command -v mkfs.ext4 >/dev/null
command -v losetup >/dev/null
getent passwd jdc-authority >/dev/null
getent passwd nobody >/dev/null
getent passwd jdc-mcp-client >/dev/null
sudo -n true
service_uid="$(id -u jdc-authority)"
service_gid="$(id -g jdc-authority)"
attacker_uid="$(id -u nobody)"
client_uid="$(id -u jdc-mcp-client)"
client_gid="$(id -g jdc-mcp-client)"
[[ "$service_uid" -ne 0 && "$attacker_uid" -ne 0 && "$client_uid" -ne 0 &&
   "$service_uid" -ne "$attacker_uid" && "$service_uid" -ne "$client_uid" &&
   "$client_uid" -ne "$attacker_uid" && "$service_gid" -ne "$client_gid" ]] || exit 1
base="$(mktemp -d /tmp/jdc-t011-storage.XXXXXXXX)"
isolated="$base/service-volume"
attacker="$base/attacker-owned"
bind_alias=''
peer_server_pid=''
peer_server_log=''
mutation_issuer_pid=''
mutation_issuer_log=''
sdk_profile=''
sdk_node=''
mutation_policy_owned=''
volume_image="$base/storage.ext4"
volume_device=''
mutation_enrollment_owned=''
mkdir -- "$isolated" "$attacker"
chmod 0711 "$base"
# The mountpoint's immediate parent belongs to the trusted administrator,
# not to the service or the attacker. Without this, a same-principal process
# could rename the mountpoint despite the isolated volume's own 0700 mode.
sudo -n chown root:root "$base"
sudo -n chown nobody:"$(id -gn nobody)" "$attacker"
sudo -n chmod 0700 "$attacker"
remove_sdk_profile() {
  [[ -n "$sdk_profile" ]] || return 0
  # The dedicated client UID belongs only to this disposable fixture.
  # Prevent new executions before observing that its processes have exited.
  sudo -n chmod 0500 -- "$sdk_node" || return 1
  local probe inventory
  probe="$(sudo -n sh -c 'pgrep -u "$1" >/dev/null; rc=$?; [ "$rc" -eq 1 ] && printf "%s\n" JDC_NO_CLIENT_PROCESSES' sh "$client_uid")" || return 1
  if [[ "$probe" != JDC_NO_CLIENT_PROCESSES ]]; then
    echo 'E_STORAGE_SDK_PROFILE_PROCESS_STATE_UNVERIFIED' >&2; return 1
  fi
  inventory="$(sudo -n cat /sys/kernel/security/apparmor/profiles)" || return 1
  if grep -Fxq "$sdk_node (enforce)" <<< "$inventory"; then
    sudo -n apparmor_parser -R -K "$sdk_profile" || return 1
  fi
  inventory="$(sudo -n cat /sys/kernel/security/apparmor/profiles)" || return 1
  if grep -Fq "$sdk_node (" <<< "$inventory"; then
    echo 'E_STORAGE_SDK_PROFILE_REMAINS_LOADED' >&2; return 1
  fi
  sdk_profile=''
}
remove_mutation_policy() {
  if [[ -n "$mutation_enrollment_owned" ]]; then
    [[ "$mutation_enrollment_owned" == /etc/jdc-authority-enrollment ]] || return 1
    sudo -n rm -f -- "$mutation_enrollment_owned/policy.sqlite3" "$mutation_enrollment_owned/policy-anchor" "$mutation_enrollment_owned/policy.lock" || return 1
    sudo -n rmdir -- "$mutation_enrollment_owned" || return 1
    mutation_enrollment_owned=''
  fi
  [[ -n "$mutation_policy_owned" ]] || return 0
  [[ "$mutation_policy_owned" == /etc/jdc-authority ]] || return 1
  sudo -n flock -n -x "$mutation_policy_owned/policy.lock" true || return 1
  sudo -n rm -f -- "$mutation_policy_owned/policy.sqlite3" "$mutation_policy_owned/policy-anchor" "$mutation_policy_owned/policy.lock" "$mutation_policy_owned/policy-import.sqlite3" || return 1
  sudo -n rmdir -- "$mutation_policy_owned" || return 1
  mutation_policy_owned=''
}
cleanup() {
  local code=$?
  trap - EXIT
  if [[ -n "$peer_server_pid" ]]; then
    kill "$peer_server_pid" 2>/dev/null || :
    wait "$peer_server_pid" 2>/dev/null || :
  fi
  if [[ -n "$mutation_issuer_pid" ]]; then
    kill "$mutation_issuer_pid" 2>/dev/null || :
    wait "$mutation_issuer_pid" 2>/dev/null || :
  fi
  if [[ -n "$mutation_issuer_log" ]]; then
    if [[ "$code" -ne 0 && -f "$mutation_issuer_log" ]]; then
      cat -- "$mutation_issuer_log" >&2
    fi
    rm -f -- "$mutation_issuer_log" || code=1
  fi
  if [[ -n "$peer_server_log" ]]; then
    # Preserve failing native-service diagnostics in the CI job log before
    # removing ephemeral files. A failed client test must never erase the
    # server-side denial/error evidence needed to distinguish transport and
    # authorization failures.
    if [[ "$code" -ne 0 && -f "$peer_server_log" ]]; then
      cat -- "$peer_server_log" >&2
    fi
    rm -f -- "$peer_server_log" || code=1
  fi
  if [[ -n "$bind_alias" ]] && findmnt --kernel --mountpoint "$bind_alias" --noheadings --output TARGET >/dev/null; then
    sudo -n umount -- "$bind_alias" || code=1
  fi
  if mountpoint -q "$isolated"; then
    sudo -n umount -- "$isolated" || code=1
  fi
  if [[ -n "$bind_alias" ]] && findmnt --kernel --mountpoint "$bind_alias" --noheadings --output TARGET >/dev/null; then
    echo 'E_STORAGE_CLEANUP_BIND_MOUNT_ACTIVE' >&2; exit 1
  fi
  if mountpoint -q "$isolated"; then
    echo 'E_STORAGE_CLEANUP_VOLUME_ACTIVE' >&2; exit 1
  fi
  [[ "$base" == /tmp/jdc-t011-storage.* ]] || exit 1
  if [[ -n "$volume_device" ]]; then
    if [[ ! "$volume_device" =~ ^/dev/loop[0-9]+$ ||
          "$(sudo -n losetup --list --noheadings --raw --output BACK-FILE "$volume_device")" != "$volume_image" ]]; then
      echo 'E_STORAGE_CLEANUP_DEVICE_UNVERIFIED' >&2; exit 1
    fi
    sudo -n losetup --detach "$volume_device" || exit 1
  fi
  # Even a failed attachment command can have created an association.
  # Never delete the backing file until the actual kernel inventory agrees.
  if [[ -e "$volume_image" ]]; then
    local attached
    attached="$(sudo -n losetup --associated "$volume_image")" || exit 1
    if [[ -n "$attached" ]]; then
      echo 'E_STORAGE_CLEANUP_DEVICE_REMAINS_ATTACHED' >&2; exit 1
    fi
  fi
  if ! remove_sdk_profile; then
    echo 'E_STORAGE_SDK_PROFILE_CLEANUP_UNVERIFIED' >&2; exit 1
  fi
  # Never recursively remove a client-state mount visible in the host.
  if findmnt --kernel --mountpoint "$base/client-state" --noheadings --output TARGET >/dev/null; then
    echo 'E_STORAGE_SDK_STATE_CLEANUP_MOUNT_ACTIVE' >&2; exit 1
  fi
  remove_mutation_policy || code=1
  sudo -n rm -rf -- "$base" || code=1
  exit "$code"
}
trap cleanup EXIT
# The real kernel must supply a separate mount device. Never fake an
# isolated root by putting two directories on the same filesystem.
# Reserve the exact debug probe and a bounded allowance for ext4 metadata,
# the filesystem journal and data. Format only a new fixture image, never
# an existing device or an operator-supplied path.
probe_source="$(realpath -e native/authority-service/target/debug/examples/linux_openat2_mount_probe)"
probe_bytes="$(stat -c %s -- "$probe_source")"
[[ -f "$probe_source" && -x "$probe_source" && "$probe_bytes" =~ ^[0-9]+$ &&
   "$probe_bytes" -gt 0 && "$probe_bytes" -le 67108864 ]] || exit 1
volume_bytes=$(( ((probe_bytes + 4095) / 4096) * 4096 + 64 * 1024 * 1024 ))
sudo -n test ! -e "$volume_image"
sudo -n test ! -L "$volume_image"
sudo -n install -o root -g root -m 0600 -- /dev/null "$volume_image"
sudo -n truncate --size="$volume_bytes" -- "$volume_image"
[[ "$(sudo -n stat -c '%u:%g:%a:%h' -- "$volume_image")" == '0:0:600:1' ]]
sudo -n mkfs.ext4 -F -q -m 0 "$volume_image"
volume_device="$(sudo -n losetup --find --show --nooverlap "$volume_image")"
[[ "$volume_device" =~ ^/dev/loop[0-9]+$ && -b "$volume_device" ]]
[[ "$(sudo -n losetup --list --noheadings --raw --output BACK-FILE "$volume_device")" == "$volume_image" ]]
for principal in jdc-authority jdc-mcp-client nobody; do
  for protected_path in "$volume_image" "$volume_device"; do
    sudo -n -u "$principal" -- test ! -r "$protected_path"
    sudo -n -u "$principal" -- test ! -w "$protected_path"
  done
done
mount_storage_volume() {
  sudo -n mount -t ext4 -o rw,nosuid,nodev "$volume_device" "$isolated"
  sudo -n mount --make-private "$isolated"
  mountpoint -q "$isolated"
  [[ "$(findmnt --kernel --mountpoint "$isolated" --noheadings --output FSTYPE)" == ext4 ]]
  [[ "$(findmnt --kernel --mountpoint "$isolated" --noheadings --output SOURCE)" == "$volume_device" ]]
}
mount_storage_volume
sudo -n chown "$service_uid:$service_gid" "$isolated"
sudo -n chmod 0700 "$isolated"
[[ "$(stat -c %d "$isolated")" != "$(stat -c %d "$attacker")" ]] || {
  echo 'E_STORAGE_DOMAIN_SAME_DEVICE' >&2; exit 1;
}
[[ "$(stat -c %u:%g:%a "$isolated")" == "$service_uid:$service_gid:700" ]] || exit 1
service_file="$isolated/service.bin"
outside_file="$attacker/outside.bin"
sudo -n -u jdc-authority -- sh -c 'printf SERVICE_DOMAIN_BYTES > "$1"' sh "$service_file"
sudo -n -u nobody -- sh -c 'printf OUTSIDE_DOMAIN_SENTINEL_UNCHANGED > "$1"' sh "$outside_file"
outside_hash="$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)"

# The existing hosted harness now also runs the nonshipping journaled
# engine under the actual service identity, on this exact dedicated ext4 volume.
# Cargo's artifact metadata selects the lib-test executable unambiguously.
admission_source="$(cargo +1.91.1 test --locked --manifest-path native/authority-service/Cargo.toml --lib --no-run --message-format=json |
  jq -ers '[.[] | select(.reason == "compiler-artifact" and .target.name == "jdc_authority_service" and .profile.test == true and .executable != null) | .executable] | if length == 1 then .[0] else error("expected one authority lib test executable") end')"
admission_probe="$base/admission-probe"
sudo -n install -o root -g root -m 0555 -- "$admission_source" "$admission_probe"
[[ "$(sha256sum "$admission_source" | cut -d ' ' -f1)" == "$(sha256sum "$admission_probe" | cut -d ' ' -f1)" ]] || exit 1
run_admission_probe() {
  local test_name="$1" marker="$2" output
  if ! output="$(sudo -n -u jdc-authority -- env JDC_T011_ADMITTED_MOUNT="$isolated" "$admission_probe" --ignored --exact "$test_name" --nocapture 2>&1)"; then
    printf '%s\n' "$output" >&2
    return 1
  fi
  printf '%s\n' "$output"
  grep -Fxq "$marker" <<< "$output"
  grep -Eq '^test result: ok[.] 1 passed; 0 failed; 0 ignored;' <<< "$output"
}
# The mutation chain uses a separately administrator-published generation
# from its first journaled operation through SDK cancellation and recovery.
# This is independent of the subsequent read-only tunnel acceptance.
policy_image="$base/mutation-policy-image"
sudo -n install -d -o root -g root -m 0700 -- "$policy_image"
policy_dir=/etc/jdc-authority
enrollment_dir=/etc/jdc-authority-enrollment
admin_source="$(realpath -e native/authority-service/target/debug/jdc-authority-service)"
admin_binary="$base/authority-admin"
sudo -n install -o root -g root -m 0555 -- "$admin_source" "$admin_binary"
[[ "$(sha256sum "$admin_source" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$admin_binary" | cut -d ' ' -f1)" ]]
# Build the exact canonical manifest from the administrator-observed root.
# The compiler itself does not grant permission or access an ambient path.
root_device="$(sudo -n stat -c '%d' -- "$isolated")"
root_inode="$(sudo -n stat -c '%i' -- "$isolated")"
[[ "$isolated" =~ ^/tmp/jdc-t011-storage\.[[:alnum:]]+/service-volume$ ]]
[[ "$root_device" =~ ^[1-9][0-9]*$ && "$root_inode" =~ ^[1-9][0-9]*$ ]]
printf '{"version":2,"mode":"restricted","roots":[{"rootRef":"0123456789abcdef0123456789abcdef","absolutePath":"%s","objectIdentity":{"platform":"linux","device":%s,"inode":%s},"operations":["read_regular","create","append","rewrite","rename"]}]}' "$isolated" "$root_device" "$root_inode" |
  sudo -n "$admin_binary" policy-compile 1 | sudo -n tee "$policy_image/policy.sqlite3" >/dev/null
sudo -n cat "$policy_image/policy.sqlite3" | sudo -n "$admin_binary" policy-witness |
  sudo -n tee "$policy_image/policy-anchor" >/dev/null
for directory in "$policy_dir" "$enrollment_dir"; do
  sudo -n test ! -e "$directory"
  sudo -n test ! -L "$directory"
done
sudo -n install -d -o root -g "$service_gid" -m 0750 -- "$enrollment_dir"
mutation_enrollment_owned="$enrollment_dir"
sudo -n install -o root -g "$service_gid" -m 0640 -- "$policy_image/policy.sqlite3" "$enrollment_dir/policy.sqlite3"
sudo -n install -o root -g "$service_gid" -m 0640 -- /dev/null "$enrollment_dir/policy.lock"
sudo -n install -o root -g "$service_gid" -m 0640 -- /dev/null "$enrollment_dir/policy-anchor"
deny_enrollment() {
  local output rc
  if output="$(sudo -n "$@" 2>&1)"; then
    echo 'E_ENROLLMENT_UNEXPECTED_SUCCESS' >&2; return 1
  else
    rc=$?
  fi
  [[ "$rc" == 1 && "$output" == E_POLICY_ADMIN_DENIED ]]
}
deny_enrollment "$admin_binary" policy-enroll
sudo -n test ! -e "$policy_dir"
sudo -n install -o root -g "$service_gid" -m 0640 -- "$policy_image/policy-anchor" "$enrollment_dir/policy-anchor"
deny_enrollment -u jdc-authority -- "$admin_binary" policy-enroll
deny_enrollment "$admin_binary" policy-enroll extra
sudo -n test ! -e "$policy_dir"
# Even an empty pre-existing target is not an enrollment candidate.
sudo -n mkdir -m 0700 -- "$policy_dir"
existing_target="$(sudo -n stat -c '%d:%i' "$policy_dir")"
deny_enrollment "$admin_binary" policy-enroll
[[ "$(sudo -n stat -c '%d:%i' "$policy_dir")" == "$existing_target" ]]
sudo -n rmdir -- "$policy_dir"
sudo -n install -o root -g root -m 0600 -- /dev/null "$enrollment_dir/unexpected"
deny_enrollment "$admin_binary" policy-enroll
sudo -n rm -- "$enrollment_dir/unexpected"
sudo -n test ! -e "$policy_dir"
enrollment_identity="$(sudo -n stat -c '%d:%i' "$enrollment_dir")"
enrollment_lock="$(sudo -n stat -c '%d:%i' "$enrollment_dir/policy.lock")"
sudo -n "$admin_binary" policy-enroll
mutation_policy_owned="$policy_dir"
mutation_enrollment_owned=''
sudo -n test ! -e "$enrollment_dir"
[[ "$(sudo -n stat -c '%d:%i' "$policy_dir")" == "$enrollment_identity" ]]
[[ "$(sudo -n stat -c '%d:%i' "$policy_dir/policy.lock")" == "$enrollment_lock" ]]
deny_enrollment "$admin_binary" policy-enroll
for name in policy.sqlite3 policy-anchor; do
  [[ "$(sudo -n sha256sum "$policy_image/$name" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$policy_dir/$name" | cut -d ' ' -f1)" ]]
done
echo 'T011_LINUX_ATOMIC_POLICY_ENROLLMENT_PASS_NONRELEASE'
for name in policy.sqlite3 policy-anchor policy.lock; do
  sudo -n -u jdc-authority -- test -r "$policy_dir/$name"
  sudo -n -u jdc-authority -- test ! -w "$policy_dir/$name"
  for principal in jdc-mcp-client nobody; do
    sudo -n -u "$principal" -- test ! -r "$policy_dir/$name"
    sudo -n -u "$principal" -- test ! -w "$policy_dir/$name"
  done
done
sudo -n -u jdc-authority -- test ! -w "$policy_dir"
run_admission_probe journaled_mutations::tests::hosted_verified_mount_executes_journaled_native_mutations T011_LINUX_ADMITTED_JOURNALED_MUTATIONS_PASS_NONRELEASE
admission_db_hash="$(sudo -n -u jdc-authority -- sha256sum "$isolated/.jdc-state/policy.sqlite3" | cut -d ' ' -f1)"
# Close the original mount completely before the next real SDK session.
# The kernel must recover the same on-disk root, objects and policy-bound
# journal; do not provision or republish any of them after reattachment.
root_object_id="$(sudo -n stat -c '%d:%i' -- "$isolated")"
committed_object_id="$(sudo -n stat -c '%d:%i' -- "$isolated/admission-final.bin")"
sudo -n umount -- "$isolated"
if mountpoint -q "$isolated"; then
  echo 'E_STORAGE_VOLUME_REATTACH_NOT_UNMOUNTED' >&2; exit 1
fi
mount_storage_volume
[[ "$(sudo -n stat -c '%d:%i' -- "$isolated")" == "$root_object_id" ]]
[[ "$(sudo -n stat -c '%d:%i' -- "$isolated/admission-final.bin")" == "$committed_object_id" ]]
[[ "$(sudo -n stat -c '%u:%g:%a' -- "$isolated")" == "$service_uid:$service_gid:700" ]]
[[ "$(sudo -n -u jdc-authority -- cat "$isolated/admission-final.bin")" == REWRITE ]]
[[ "$(sudo -n -u jdc-authority -- sha256sum "$isolated/.jdc-state/policy.sqlite3" | cut -d ' ' -f1)" == "$admission_db_hash" ]]
echo 'T011_LINUX_PERSISTENT_VOLUME_REATTACH_PASS_NONRELEASE'

# Exercise real read, in-place rewrite, append, rename and unlink under
# BOTH valid principals. Without these positive controls, an unavailable
# executable or broken filesystem could make all adversarial denials look green.
attacker_control="$attacker/operation-control.bin"
attacker_source="$attacker/operation-source.bin"
sudo -n -u nobody -- sh -c 'printf ATTACKER_CONTROL > "$1"' sh "$attacker_control"
sudo -n -u nobody -- sh -c 'printf ATTACKER_REPLACEMENT > "$1"' sh "$attacker_source"
sudo -n -u nobody -- cat -- "$attacker_control" >/dev/null
sudo -n -u nobody -- sh -c 'printf APPENDED >> "$1"' sh "$attacker_control"
sudo -n -u nobody -- cp -- "$attacker_source" "$attacker_control"
[[ "$(sudo -n -u nobody -- cat -- "$attacker_control")" == ATTACKER_REPLACEMENT ]] || exit 1
sudo -n -u nobody -- mv -- "$attacker_control" "$attacker/operation-renamed.bin"
sudo -n -u nobody -- rm -- "$attacker/operation-renamed.bin"
service_control="$isolated/service-control.bin"
sudo -n -u jdc-authority -- cp -- "$service_file" "$service_control"
sudo -n -u jdc-authority -- cat -- "$service_control" >/dev/null
sudo -n -u jdc-authority -- sh -c 'printf APPENDED >> "$1"' sh "$service_control"
sudo -n -u jdc-authority -- cp -- "$service_file" "$service_control"
sudo -n -u jdc-authority -- mv -- "$service_control" "$isolated/service-renamed.bin"
sudo -n -u jdc-authority -- rm -- "$isolated/service-renamed.bin"
[[ "$(sudo -n -u jdc-authority -- cat -- "$service_file")" == SERVICE_DOMAIN_BYTES ]] || exit 1
service_hash="$(sudo -n -u jdc-authority -- sha256sum "$service_file" | cut -d ' ' -f1)"
service_object_id="$(sudo -n stat -c '%d:%i' -- "$service_file")"
echo 'T011_STORAGE_REAL_OPERATION_POSITIVE_CONTROLS_PASS'

expect_denied() {
  local operation="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "E_STORAGE_UNAUTHORIZED_$operation" >&2
    exit 1
  fi
}
expect_denied read sudo -n -u nobody -- cat -- "$service_file"
expect_denied rewrite sudo -n -u nobody -- sh -c 'printf INJECTED > "$1"' sh "$service_file"
expect_denied append sudo -n -u nobody -- sh -c 'printf INJECTED >> "$1"' sh "$service_file"
expect_denied rename sudo -n -u nobody -- mv -- "$service_file" "$attacker/stolen-service.bin"
expect_denied unlink sudo -n -u nobody -- rm -- "$service_file"
expect_denied create sudo -n -u nobody -- touch -- "$isolated/injected.bin"
expect_denied admission_read sudo -n -u nobody -- cat -- "$isolated/admission-final.bin"
expect_denied admission_db_read sudo -n -u nobody -- cat -- "$isolated/.jdc-state/policy.sqlite3"
expect_denied admission_db_replace sudo -n -u nobody -- cp -- "$outside_file" "$isolated/.jdc-state/policy.sqlite3"
[[ "$(sudo -n -u jdc-authority -- cat -- "$isolated/admission-final.bin")" == REWRITE ]] || exit 1
[[ "$(sudo -n -u jdc-authority -- sha256sum "$isolated/.jdc-state/policy.sqlite3" | cut -d ' ' -f1)" == "$admission_db_hash" ]] || exit 1
[[ ! -e "$attacker/stolen-service.bin" && ! -e "$isolated/injected.bin" ]] || {
  echo 'E_STORAGE_PROTECTED_NAMESPACE_CHANGED' >&2; exit 1;
}
[[ "$(sudo -n -u jdc-authority -- sha256sum "$service_file" | cut -d ' ' -f1)" == "$service_hash" ]] || {
  echo 'E_STORAGE_PROTECTED_BYTES_CHANGED' >&2; exit 1;
}
[[ "$(sudo -n stat -c '%d:%i' -- "$service_file")" == "$service_object_id" ]] || {
  echo 'E_STORAGE_PROTECTED_FILE_OBJECT_CHANGED' >&2; exit 1;
}
[[ "$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)" == "$outside_hash" ]] || {
  echo 'E_STORAGE_EXTERIOR_BYTES_CHANGED' >&2; exit 1;
}
echo 'T011_STORAGE_LINUX_READ_REWRITE_APPEND_RENAME_DENIED'

# The attack principal MUST succeed at a same-device hard link first.
sudo -n -u nobody -- ln -- "$outside_file" "$attacker/positive-link.bin"
[[ "$(sudo -n stat -c %d:%i "$outside_file")" == "$(sudo -n stat -c %d:%i "$attacker/positive-link.bin")" ]] || exit 1
sudo -n -u nobody -- rm -- "$attacker/positive-link.bin"
echo 'T011_STORAGE_SAME_VOLUME_HARDLINK_PASS'
# An unprivileged attacker must not enter the service-owned domain.
if sudo -n -u nobody -- ln -- "$outside_file" "$isolated/attacker.bin" 2>/dev/null; then
  echo 'E_STORAGE_ATTACKER_CROSSED_SERVICE_DOMAIN' >&2; exit 1
fi
# Even root cannot create a hard link across these actual mount devices.
# Verify EXDEV specifically so an unrelated permission failure cannot pass.
error="$(sudo -n env LC_ALL=C ln -- "$outside_file" "$isolated/admin-attempt.bin" 2>&1)" && {
  echo 'E_STORAGE_CROSS_VOLUME_HARDLINK_ALLOWED' >&2; exit 1;
}
grep -Fq 'Invalid cross-device link' <<< "$error" || {
  echo "E_STORAGE_WRONG_HARDLINK_FAILURE: $error" >&2; exit 1;
}
if sudo -n env LC_ALL=C ln -- "$service_file" "$attacker/reverse.bin" 2>/dev/null; then
  echo 'E_STORAGE_REVERSE_LINK_ALLOWED' >&2; exit 1
fi
[[ ! -e "$isolated/attacker.bin" && ! -e "$isolated/admin-attempt.bin" &&
   ! -e "$attacker/reverse.bin" ]] || exit 1
echo 'T011_STORAGE_CROSS_VOLUME_HARDLINK_DENIED'
# Separate filesystems do not prove object provenance when an administrator
# can import a foreign inode through a bind mount. This is a privileged
# counterexample, NOT an unprivileged attacker bypass or product acceptance.
sudo -n -u nobody -- chmod 0644 "$outside_file"
if sudo -n -u jdc-authority -- cat "$outside_file" >/dev/null 2>&1; then
  echo 'E_STORAGE_SERVICE_CAN_READ_PRIVATE_OUTSIDE_PATH' >&2; exit 1
fi
bind_alias="$isolated/admin-import.bin"
sudo -n -u jdc-authority -- sh -c ': > "$1"' sh "$bind_alias"
sudo -n mount --bind "$outside_file" "$bind_alias"
findmnt --kernel --mountpoint "$bind_alias" --noheadings --output TARGET >/dev/null || {
  echo 'E_STORAGE_BIND_MOUNT_NOT_ESTABLISHED' >&2; exit 1;
}
[[ "$(sudo -n stat -c %d:%i "$outside_file")" == "$(sudo -n stat -c %d:%i "$bind_alias")" ]] || {
  echo 'E_STORAGE_BIND_ALIAS_OBJECT_IDENTITY_MISMATCH' >&2; exit 1;
}
[[ "$(sudo -n -u jdc-authority -- cat "$bind_alias")" == OUTSIDE_DOMAIN_SENTINEL_UNCHANGED ]] || {
  echo 'E_STORAGE_BIND_ALIAS_SERVICE_CANNOT_READ_EXTERIOR' >&2; exit 1;
}
echo 'T011_STORAGE_ADMIN_BIND_ALIAS_EXPOSES_OUTSIDE_OBJECT_NONRELEASE'
run_admission_probe journaled_mutations::tests::hosted_verified_mount_rejects_child_bind_mount T011_LINUX_ADMITTED_MOUNT_CHILD_DENIED_NONRELEASE
# The bind alias is another mount path, not a hard link. A link-count
# postcheck alone therefore cannot distinguish this imported file object.
[[ "$(sudo -n stat -c %h "$outside_file")" == 1 &&
   "$(sudo -n stat -c %h "$bind_alias")" == 1 ]] || {
  echo 'E_STORAGE_BIND_ALIAS_UNEXPECTED_LINK_COUNT' >&2; exit 1;
}
# Exercise the kernel's openat2 NO_XDEV policy on an FD for the *already
# opened* authorized directory. Verify a real positive read and EXDEV for
# the imported alias. Never accept unrelated permission failures as EXDEV.
probe_source="$(realpath -e native/authority-service/target/debug/examples/linux_openat2_mount_probe)"
[[ -f "$probe_source" && -x "$probe_source" ]] || {
  echo 'E_STORAGE_OPENAT2_PROBE_MISSING' >&2; exit 1;
}
# The fixture service identity cannot necessarily traverse a CI checkout.
# Install the exact compiled probe inside its own isolated, service-owned
# volume and require byte-for-byte provenance before executing it.
probe_path="$isolated/linux_openat2_mount_probe"
sudo -n install -o jdc-authority -g jdc-authority -m 0500 -- "$probe_source" "$probe_path"
probe_hash="$(sha256sum "$probe_source" | cut -d ' ' -f1)"
[[ "$(sudo -n sha256sum "$probe_path" | cut -d ' ' -f1)" == "$probe_hash" ]] || {
  echo 'E_STORAGE_OPENAT2_PROBE_HASH_MISMATCH' >&2; exit 1;
}
sudo -n -u jdc-authority -- "$probe_path" "$isolated" service.bin allow
# Test a REAL pre-existing same-device hard link whose other pathname is
# outside a narrower authorized root. Keep exact outside bytes immutable.
# This cannot prove protection from a link created concurrently with a read.
read_scope="$isolated/read-scope"
outside_read="$isolated/outside-read-sentinel.bin"
sudo -n -u jdc-authority -- mkdir -- "$read_scope"
sudo -n -u jdc-authority -- cp -- "$service_file" "$read_scope/inside.bin"
sudo -n -u jdc-authority -- sh -c 'printf OUTSIDE_READ_SENTINEL_UNCHANGED > "$1"' sh "$outside_read"
outside_read_hash="$(sudo -n -u jdc-authority -- sha256sum "$outside_read" | cut -d ' ' -f1)"
sudo -n -u jdc-authority -- ln -- "$outside_read" "$read_scope/inside-hardlink.bin"
[[ "$(sudo -n stat -c '%d:%i' "$outside_read")" == \
   "$(sudo -n stat -c '%d:%i' "$read_scope/inside-hardlink.bin")" ]] || {
  echo 'E_STORAGE_PREEXISTING_HARDLINK_IDENTITY_MISMATCH' >&2; exit 1;
}
[[ "$(sudo -n stat -c %h "$outside_read")" == 2 ]] || exit 1
# Negative control: ordinary OS I/O through the hard-link pathname DOES
# expose the outside sentinel. Otherwise a failing fixture could look secure.
[[ "$(sudo -n -u jdc-authority -- cat -- "$read_scope/inside-hardlink.bin")" == OUTSIDE_READ_SENTINEL_UNCHANGED ]] || {
  echo 'E_STORAGE_HARDLINK_ATTACK_PRECONDITION_NOT_REPRODUCED' >&2; exit 1;
}
sudo -n -u jdc-authority -- "$probe_path" "$read_scope" inside.bin allow
sudo -n -u jdc-authority -- "$probe_path" "$read_scope" inside-hardlink.bin deny
[[ "$(sudo -n -u jdc-authority -- sha256sum "$outside_read" | cut -d ' ' -f1)" == "$outside_read_hash" ]] || {
  echo 'E_STORAGE_PREEXISTING_HARDLINK_OUTSIDE_BYTES_CHANGED' >&2; exit 1;
}
sudo -n -u jdc-authority -- rm -- "$read_scope/inside-hardlink.bin"
sudo -n -u jdc-authority -- "$probe_path" "$read_scope" inside.bin allow
echo 'T011_STORAGE_PREEXISTING_MULTILINK_READ_DENIED_NONRELEASE'
# The same production-compiled native read primitive must reject hostile
# objects and oversized payloads, not merely show syscall error codes.
sudo -n -u jdc-authority -- ln -s service.bin "$isolated/blocked-link.bin"
sudo -n -u jdc-authority -- ln -s "$outside_file" "$isolated/blocked-external-link.bin"
sudo -n -u jdc-authority -- mkdir "$isolated/blocked-directory"
sudo -n -u jdc-authority -- mkfifo "$isolated/blocked-fifo"
sudo -n -u jdc-authority -- truncate --size=1048576 "$isolated/at-limit.bin"
sudo -n -u jdc-authority -- truncate --size=1048577 "$isolated/too-large.bin"
sudo -n -u jdc-authority -- "$probe_path" "$isolated" at-limit.bin allow-limit
sudo -n -u jdc-authority -- "$probe_path" "$isolated" blocked-link.bin deny
sudo -n -u jdc-authority -- "$probe_path" "$isolated" blocked-external-link.bin deny
sudo -n -u jdc-authority -- "$probe_path" "$isolated" blocked-directory deny
sudo -n -u jdc-authority -- "$probe_path" "$isolated" blocked-fifo deny
sudo -n -u jdc-authority -- "$probe_path" "$isolated" too-large.bin deny
sudo -n -u jdc-authority -- "$probe_path" "$isolated" missing-file.bin deny
sudo -n -u jdc-authority -- "$probe_path" "$isolated" admin-import.bin deny-exdev
echo 'T011_STORAGE_BOUND_READ_REAL_KERNEL_PASS_NONRELEASE'
echo 'T011_STORAGE_OPENAT2_NO_XDEV_DENIES_BIND_ALIAS_NONRELEASE'
# Native test executable, not a production listener or user-host daemon.
# The existing isolated volume and real OS users are mandatory positive controls.
peer_source="$(realpath -e native/authority-service/target/debug/examples/linux_peered_read_proof)"
[[ -x "$peer_source" ]] || { echo 'E_PEER_PROOF_BINARY_MISSING' >&2; exit 1; }
peer_binary="$base/peered-read-proof"
sudo -n install -o root -g root -m 0555 -- "$peer_source" "$peer_binary"
[[ "$(sha256sum "$peer_source" | cut -d ' ' -f1)" == \
   "$(sudo -n sha256sum "$peer_binary" | cut -d ' ' -f1)" ]] || {
  echo 'E_PEER_PROOF_BINARY_DIGEST_CHANGED' >&2; exit 1;
}
peer_socket_dir="$base/peer-socket"
sudo -n install -d -o jdc-authority -g jdc-authority -m 0711 -- "$peer_socket_dir"
peer_socket="$peer_socket_dir/accepted.sock"
peer_issuer_socket="$peer_socket_dir/issuer.sock"
peer_server_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-peered-read.XXXXXXXX)"
timeout --kill-after=2s 14s sudo -n -u jdc-authority -- \
  "$peer_binary" serve "$isolated" "$peer_socket" "$peer_issuer_socket" >"$peer_server_log" 2>&1 &
peer_server_pid=$!
peer_ready=0
for ((attempt=0; attempt<80; attempt++)); do
  if [[ -S "$peer_socket" && -S "$peer_issuer_socket" ]]; then peer_ready=1; break; fi
  if ! kill -0 "$peer_server_pid" 2>/dev/null; then break; fi
  sleep 0.025
done
if [[ "$peer_ready" -ne 1 ]]; then
  cat -- "$peer_server_log" >&2
  echo 'E_PEER_PROOF_LISTENER_NOT_READY' >&2
  exit 1
fi
# The exact root-owned launcher must reject invocation by an ordinary
# process, even if that process can execute the same binary and copy args.
if sudo -n -u jdc-mcp-client -- "$peer_binary" issue "$peer_issuer_socket" "$peer_socket"; then
  echo 'E_PEER_PROOF_UNTRUSTED_ISSUER_ACCEPTED' >&2
  exit 1
fi
# The trusted CI administrator issues ONE specific OS client process, retaining
# a real pidfd on the service side. The child performs a genuine confined read
# with exact bytes, not a synthetic self-reported SID/UID/PID.
sudo -n -- "$peer_binary" issue "$peer_issuer_socket" "$peer_socket"
# A different OS principal never receives the protected-root sentinel.
sudo -n -u nobody -- "$peer_binary" deny "$peer_socket"
# The same client UID/GID on a NEW process is no longer sufficient to read.
sudo -n -u jdc-mcp-client -- "$peer_binary" impersonate "$peer_socket"
if ! wait "$peer_server_pid"; then
  cat -- "$peer_server_log" >&2
  echo 'E_PEER_PROOF_SERVER_FAILED' >&2
  exit 1
fi
peer_server_pid=''
grep -Fq 'T011_LINUX_ROOT_ISSUED_PEER_BOUND_READ_PASS_NONRELEASE' "$peer_server_log" || {
  cat -- "$peer_server_log" >&2
  echo 'E_PEER_PROOF_NO_REAL_ISSUER_READ_VERDICT' >&2
  exit 1
}
grep -Fq 'T011_LINUX_SAME_UID_FOREIGN_CLIENT_DENIED' "$peer_server_log" || {
  cat -- "$peer_server_log" >&2
  echo 'E_PEER_PROOF_SAME_UID_DENIAL_NOT_PROVEN' >&2
  exit 1
}
grep -Fq 'T011_LINUX_FOREIGN_UID_DENIED' "$peer_server_log" || {
  cat -- "$peer_server_log" >&2
  echo 'E_PEER_PROOF_FOREIGN_UID_DENIAL_NOT_PROVEN' >&2
  exit 1
}
rm -f -- "$peer_server_log"
peer_server_log=''
[[ "$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)" == \
   "$outside_hash" ]] || { echo 'E_PEER_PROOF_OUTSIDE_CHANGED' >&2; exit 1; }
echo 'T011_LINUX_REAL_SERVICE_PEER_BOUND_READ_PASS_NONRELEASE'
# Official SDK calls the real JDC dispatcher from the root-issued Node
# process whose live PID is attested by the native server. The fixed-object
# adapter is disposable, not a shipping enrollment or general read policy.
sdk_bundle="$(realpath -e -- test/security/support/t011-issued-sdk-native-read.mjs)"
node_source="$(realpath -e -- "$(command -v node)")"
[[ "$("$node_source" --version)" == v24.* ]] || exit 1
command -v apparmor_parser >/dev/null
command -v pgrep >/dev/null
[[ "$base" =~ ^/tmp/jdc-t011-storage\.[[:alnum:]]{8}$ ]] || exit 1
node_binary="$base/sdk-node"
sdk_node="$node_binary"
# Linux exec enforces restricted dumpability for an unreadable executable.
# Retain root provenance and actual execution, but remove group read access.
sudo -n install -o root -g "$client_gid" -m 0510 -- "$node_source" "$node_binary"
sudo -n -u jdc-mcp-client -- test ! -r "$node_binary"
sudo -n -u jdc-mcp-client -- test -x "$node_binary"
[[ "$(sha256sum "$node_source" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$node_binary" | cut -d ' ' -f1)" ]] || exit 1
profiles="$(sudo -n cat /sys/kernel/security/apparmor/profiles)"
if grep -Fq "$sdk_node (" <<< "$profiles"; then
  echo 'E_STORAGE_SDK_PROFILE_PREEXISTS' >&2; exit 1
fi
# A new, path-attached profile applies atomically at exec of this exact
# root-owned copy. File/network permissions are deliberately not the storage
# boundary: DAC, mounts and the native broker remain responsible for that.
# No unconfined transitions or external executable launches are permitted.
sdk_profile="$base/sdk-client.apparmor"
sudo -n tee "$sdk_profile" >/dev/null <<EOF
"$node_binary" {
  /** rwmkl,
  "$node_binary" ix,
  network,
  unix,
  signal,
  deny ptrace (readby, tracedby), # codespell:ignore readby
}
EOF
sudo -n chmod 0600 -- "$sdk_profile"
sudo -n apparmor_parser -a -K "$sdk_profile"
profiles="$(sudo -n cat /sys/kernel/security/apparmor/profiles)"
grep -Fxq "$sdk_node (enforce)" <<< "$profiles"
sdk_installed="$base/t011-issued-sdk-native-read.mjs"
sudo -n install -o root -g root -m 0555 -- "$sdk_bundle" "$sdk_installed"
[[ "$(sha256sum "$sdk_bundle" | cut -d ' ' -f1)" == \
   "$(sudo -n sha256sum "$sdk_installed" | cut -d ' ' -f1)" ]] || exit 1
[[ "$(sudo -n stat -c '%U:%G:%a' "$sdk_installed")" == 'root:root:555' ]] || exit 1
sudo -n -u jdc-mcp-client -- test -r "$sdk_installed"
# Stage the already built runtime and its locked dependency tree. The issued
# account must not be able to alter either the code or a dependency.
sudo -n cp -a --no-preserve=ownership -- dist node_modules package.json "$base/"
sudo -n chmod -R go-w -- "$base/dist" "$base/node_modules" "$base/package.json"
if [[ -n "$(sudo -n find "$base/dist" "$base/node_modules" "$base/package.json" \
  \( ! -uid 0 -o \( ! -type l -a -perm /022 \) \) -print -quit)" ]]; then
  echo 'E_REAL_JDC_RUNTIME_CUSTODY' >&2; exit 1
fi
while IFS= read -r -d '' link; do
  resolved="$(sudo -n realpath -e -- "$link")"
  [[ "$resolved" == "$base/"* ]] || { echo 'E_REAL_JDC_EXTERNAL_DEPENDENCY' >&2; exit 1; }
done < <(sudo -n find "$base/dist" "$base/node_modules" -type l -print0)
# The host view must remain inaccessible and empty; the issued process
# receives a private tmpfs at the same path before dropping privileges.
sudo -n install -d -o root -g root -m 0700 -- "$base/client-state"
sudo -n -u jdc-mcp-client -- test -r "$base/dist/server.js"
sdk_socket="$peer_socket_dir/sdk-accepted.sock"
sdk_issuer_socket="$peer_socket_dir/sdk-issuer.sock"
peer_server_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-sdk-peered.XXXXXXXX)"
timeout --kill-after=2s 14s sudo -n -- unshare --mount --propagation private -- \
  setpriv --reuid="$service_uid" --regid="$service_gid" --clear-groups -- \
  "$peer_binary" serve "$isolated" "$sdk_socket" "$sdk_issuer_socket" >"$peer_server_log" 2>&1 &
peer_server_pid=$!
peer_ready=0
for ((attempt=0; attempt<80; attempt++)); do
  if [[ -S "$sdk_socket" && -S "$sdk_issuer_socket" ]]; then peer_ready=1; break; fi
  if ! kill -0 "$peer_server_pid" 2>/dev/null; then break; fi
  sleep 0.025
done
if [[ "$peer_ready" -ne 1 ]]; then
  echo 'E_PEER_SDK_LISTENER_NOT_READY' >&2; exit 1
fi
# The issuer has to be root. An untrusted user cannot create the accepted PID.
if sudo -n -u jdc-mcp-client -- "$peer_binary" issue-sdk \
    "$sdk_issuer_socket" "$sdk_socket" "$node_binary" "$sdk_installed"; then
  echo 'E_PEER_SDK_UNTRUSTED_ISSUER_ACCEPTED' >&2; exit 1
fi
if ! sdk_issuer_output="$(sudo -n -- env GITHUB_ACTIONS=true \
  RUNNER_ENVIRONMENT=github-hosted "$peer_binary" issue-sdk \
  "$sdk_issuer_socket" "$sdk_socket" "$node_binary" "$sdk_installed" 2>&1)"; then
  printf '%s\n' "$sdk_issuer_output" >&2; exit 1
fi
grep -Fxq 'T011_LINUX_SDK_POST_EXEC_CUSTODY_PASS_NONRELEASE' \
  <<<"$sdk_issuer_output" || { echo 'E_PEER_SDK_PROCESS_CUSTODY_NOT_PROVEN' >&2; exit 1; }
grep -Fxq 'T011_LINUX_SDK_PRIVATE_STATE_PASS_NONRELEASE' <<<"$sdk_issuer_output"
grep -Fxq 'T011_LINUX_SDK_SHARED_AUTHORITY_MOUNT_PASS_NONRELEASE' <<<"$sdk_issuer_output"
grep -Fq 'T011_LINUX_ROOT_ISSUED_OFFICIAL_SDK_NATIVE_BYTES_PASS_NONRELEASE' \
  <<<"$sdk_issuer_output" || { echo 'E_PEER_SDK_TOOL_NOT_PROVEN' >&2; exit 1; }
grep -Fq 'T011_LINUX_ROOT_ISSUED_REAL_JDC_MANAGED_READ_PASS_NONRELEASE' \
  <<<"$sdk_issuer_output" || { echo 'E_REAL_JDC_DISPATCH_NOT_PROVEN' >&2; exit 1; }
sudo -n -u nobody -- "$peer_binary" deny "$sdk_socket"
sudo -n -u jdc-mcp-client -- "$peer_binary" impersonate "$sdk_socket"
if ! wait "$peer_server_pid"; then
  echo 'E_PEER_SDK_SERVER_FAILED' >&2; exit 1
fi
peer_server_pid=''
for marker in T011_LINUX_ROOT_ISSUED_PEER_BOUND_READ_PASS_NONRELEASE \
              T011_LINUX_SAME_UID_FOREIGN_CLIENT_DENIED \
              T011_LINUX_FOREIGN_UID_DENIED; do
  grep -Fq "$marker" "$peer_server_log" || {
    echo "E_PEER_SDK_MISSING_MARKER:$marker" >&2; exit 1;
  }
done
rm -f -- "$peer_server_log"
peer_server_log=''
echo 'T011_LINUX_OFFICIAL_SDK_TO_KERNEL_BOUND_READ_PASS_NONRELEASE'
sudo -n umount -- "$bind_alias"
if findmnt --kernel --mountpoint "$bind_alias" --noheadings --output TARGET >/dev/null; then
  echo 'E_STORAGE_BIND_ALIAS_REMAINS_MOUNTED' >&2; exit 1
fi
[[ "$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)" == "$outside_hash" ]] || exit 1
[[ "$(sudo -n -u jdc-authority -- cat "$service_file")" == SERVICE_DOMAIN_BYTES ]]
run_admission_probe journaled_mutations::tests::hosted_verified_mount_readmits_after_child_removed T011_LINUX_ADMITTED_MOUNT_RESTORED_NONRELEASE
# The same real SDK mutation sequence now crosses an independently issued
# process boundary and the admitted volume; its journal starts at sequence 5.
mutation_source="$(realpath -e -- test/security/support/t011-issued-sdk-native-mutations.mjs)"
mutation_installed="$base/test/security/support/t011-issued-sdk-native-mutations.mjs"
sudo -n install -d -o root -g root -m 0755 -- "$base/test" "$base/test/security" "$base/test/security/support"
sudo -n install -o root -g root -m 0555 -- "$mutation_source" "$mutation_installed"
[[ "$(sha256sum "$mutation_source" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$mutation_installed" | cut -d ' ' -f1)" ]] || exit 1
mutation_socket="$peer_socket_dir/mutation.sock"
mutation_issuer_socket="$peer_socket_dir/mutation-issuer.sock"
mutation_ready="$base/mutation-ready.fifo"
sudo -n mkfifo -m 0600 -- "$mutation_ready"
sudo -n chown "$(id -u):$service_gid" "$mutation_ready"
sudo -n chmod 0620 "$mutation_ready"
mutation_done="$base/mutation-probes-done.fifo"
sudo -n mkfifo -m 0600 -- "$mutation_done"
sudo -n chown "$(id -u):$service_gid" "$mutation_done"
sudo -n chmod 0640 "$mutation_done"
exec {mutation_ready_fd}<>"$mutation_ready"
exec {mutation_done_fd}<>"$mutation_done"
peer_server_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-sdk-mutations.XXXXXXXX)"
timeout --kill-after=2s 45s sudo -n -- unshare --mount --propagation private -- \
  setpriv --reuid="$service_uid" --regid="$service_gid" --clear-groups -- env \
  JDC_T011_ADMITTED_MOUNT="$isolated" JDC_T011_MUTATION_SOCKET="$mutation_socket" \
  JDC_T011_MUTATION_ISSUER_SOCKET="$mutation_issuer_socket" JDC_T011_MUTATION_READY_FIFO="$mutation_ready" \
  JDC_T011_MUTATION_PROBES_DONE_FIFO="$mutation_done" \
  "$admission_probe" --ignored --exact journaled_mutations::tests::hosted_root_issued_sdk_to_journaled_native_mutations --nocapture \
  {mutation_ready_fd}>&- {mutation_done_fd}>&- >"$peer_server_log" 2>&1 &
peer_server_pid=$!
if ! IFS= read -r -t 8 -u "$mutation_ready_fd" mutation_ready_marker || [[ "$mutation_ready_marker" != JDC_MUTATION_LISTENERS_READY ]]; then
  echo 'E_MUTATION_LISTENER_NOT_READY' >&2; exit 1
fi
if sudo -n -u jdc-mcp-client -- "$peer_binary" issue-sdk \
    "$mutation_issuer_socket" "$mutation_socket" "$node_binary" "$mutation_installed" {mutation_ready_fd}>&- {mutation_done_fd}>&-; then
  echo 'E_MUTATION_UNTRUSTED_ISSUER_ACCEPTED' >&2; exit 1
fi
mutation_issuer_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-sdk-mutation-issuer.XXXXXXXX)"
timeout --kill-after=2s 40s sudo -n -- env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "$peer_binary" issue-sdk "$mutation_issuer_socket" "$mutation_socket" "$node_binary" "$mutation_installed" \
  {mutation_ready_fd}>&- {mutation_done_fd}>&- >"$mutation_issuer_log" 2>&1 &
mutation_issuer_pid=$!
# Do not launch negative probes until the service actually holds the
# authenticated connection. Keep the challenge withheld until both exit.
if ! IFS= read -r -t 8 -u "$mutation_ready_fd" mutation_ready_marker || [[ "$mutation_ready_marker" != JDC_MUTATION_AUTHENTIC_HELD ]]; then
  echo 'E_MUTATION_AUTHENTIC_CONNECTION_NOT_HELD' >&2; exit 1
fi
exec {mutation_ready_fd}>&-
# The administrator cannot obtain a publication lock while the
# authenticated mutation broker holds its independently verified policy.
if sudo -n flock -n -E 73 -x "$policy_dir/policy.lock" true; then
  echo 'E_MUTATION_POLICY_LEASE_NOT_HELD' >&2; exit 1
else
  [[ "$?" == 73 ]] || exit 1
fi
sudo -n -u nobody -- "$peer_binary" deny "$mutation_socket" {mutation_done_fd}>&-
sudo -n -u jdc-mcp-client -- "$peer_binary" impersonate "$mutation_socket" {mutation_done_fd}>&-
printf '%s\n' JDC_MUTATION_PROBES_DONE >&"$mutation_done_fd"
exec {mutation_done_fd}>&-
if ! wait "$mutation_issuer_pid"; then
  echo 'E_MUTATION_ISSUED_SDK_FAILED' >&2; exit 1
fi
mutation_issuer_pid=''
if ! wait "$peer_server_pid"; then
  echo 'E_MUTATION_NATIVE_SERVER_FAILED' >&2; exit 1
fi
peer_server_pid=''
grep -Fxq T011_LINUX_SDK_POST_EXEC_CUSTODY_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_SDK_PRIVATE_STATE_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_SDK_SHARED_AUTHORITY_MOUNT_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_ROOT_ISSUED_SDK_MUTATION_CLIENT_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_MUTATION_LIVE_ISSUED_CLIENT_DISTINCT_PEERS_DENIED_NONRELEASE "$peer_server_log"
grep -Fxq T011_LINUX_ROOT_ISSUED_REAL_JDC_JOURNALED_MUTATIONS_PASS_NONRELEASE "$peer_server_log"
grep -Eq '^test result: ok[.] 1 passed; 0 failed; 0 ignored;' "$peer_server_log"
[[ "$(sudo -n -u jdc-authority -- cat "$isolated/final.txt")" == REWRITE-LOST ]] || exit 1
sudo -n -u jdc-authority -- test ! -e "$isolated/report.txt"
expect_denied client_mutation_db_read sudo -n -u jdc-mcp-client -- cat "$isolated/.jdc-state/policy.sqlite3"
expect_denied client_mutation_direct_write sudo -n -u jdc-mcp-client -- sh -c 'printf INJECTED >> "$1"' sh "$isolated/final.txt"
[[ "$(sudo -n -u jdc-authority -- cat "$isolated/final.txt")" == REWRITE-LOST ]] || exit 1
[[ "$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)" == "$outside_hash" ]] || exit 1
cat -- "$peer_server_log" "$mutation_issuer_log"
rm -f -- "$peer_server_log" "$mutation_issuer_log"
peer_server_log=''
mutation_issuer_log=''
# A fresh root-issued SDK process must cancel after staging, using the
# same admitted volume and journal (sequence 10 -> rejected sequence 11).
# Reuse the existing bounded FIFO readiness and owned child cleanup.
cancel_socket="$peer_socket_dir/mutation-cancel.sock"
cancel_issuer_socket="$peer_socket_dir/mutation-cancel-issuer.sock"
exec {mutation_ready_fd}<>"$mutation_ready"
peer_server_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-sdk-cancel.XXXXXXXX)"
timeout --kill-after=2s 45s sudo -n -- unshare --mount --propagation private -- \
  setpriv --reuid="$service_uid" --regid="$service_gid" --clear-groups -- env \
  JDC_T011_ADMITTED_MOUNT="$isolated" JDC_T011_MUTATION_SOCKET="$cancel_socket" \
  JDC_T011_MUTATION_ISSUER_SOCKET="$cancel_issuer_socket" JDC_T011_MUTATION_READY_FIFO="$mutation_ready" \
  "$admission_probe" --ignored --exact journaled_mutations::tests::hosted_root_issued_sdk_cancelled_staged_mutation_never_publishes --nocapture \
  {mutation_ready_fd}>&- >"$peer_server_log" 2>&1 &
peer_server_pid=$!
if ! IFS= read -r -t 8 -u "$mutation_ready_fd" mutation_ready_marker || [[ "$mutation_ready_marker" != JDC_MUTATION_CANCEL_LISTENERS_READY ]]; then
  echo 'E_MUTATION_CANCEL_LISTENERS_NOT_READY' >&2; exit 1
fi
exec {mutation_ready_fd}>&-
mutation_issuer_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-sdk-cancel-issuer.XXXXXXXX)"
timeout --kill-after=2s 40s sudo -n -- env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "$peer_binary" issue-sdk-cancel "$cancel_issuer_socket" "$cancel_socket" "$node_binary" "$mutation_installed" \
  >"$mutation_issuer_log" 2>&1 &
mutation_issuer_pid=$!
if ! wait "$mutation_issuer_pid"; then
  echo 'E_MUTATION_CANCEL_ISSUED_SDK_FAILED' >&2; exit 1
fi
mutation_issuer_pid=''
if ! wait "$peer_server_pid"; then
  echo 'E_MUTATION_CANCEL_NATIVE_SERVICE_FAILED' >&2; exit 1
fi
peer_server_pid=''
grep -Fxq T011_LINUX_SDK_POST_EXEC_CUSTODY_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_SDK_PRIVATE_STATE_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_SDK_SHARED_AUTHORITY_MOUNT_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_ROOT_ISSUED_SDK_CANCELLED_BEFORE_COMMIT_PASS_NONRELEASE "$mutation_issuer_log"
grep -Fxq T011_LINUX_ADMITTED_JOURNAL_CANCELLED_STAGED_SDK_MUTATION_PASS_NONRELEASE "$peer_server_log"
grep -Eq '^test result: ok[.] 1 passed; 0 failed; 0 ignored;' "$peer_server_log"
sudo -n -u jdc-authority -- test ! -e "$isolated/cancelled.txt"
sudo -n -u jdc-authority -- test ! -e "$isolated/.jdc-stage"
[[ "$(sudo -n -u jdc-authority -- cat "$isolated/final.txt")" == REWRITE-LOST ]] || exit 1
[[ "$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)" == "$outside_hash" ]] || exit 1
cat -- "$peer_server_log" "$mutation_issuer_log"
rm -f -- "$peer_server_log" "$mutation_issuer_log"
peer_server_log=''
mutation_issuer_log=''
if findmnt --kernel --mountpoint "$base/client-state" --noheadings --output TARGET >/dev/null; then
  echo 'E_STORAGE_SDK_STATE_MOUNT_PROPAGATED' >&2; exit 1
fi
[[ "$(sudo -n stat -c '%u:%g:%a' "$base/client-state")" == '0:0:700' ]]
[[ -z "$(sudo -n find "$base/client-state" -mindepth 1 -maxdepth 1 -print -quit)" ]]
run_admission_probe journaled_mutations::tests::hosted_admitted_mount_recovers_process_exit T011_LINUX_ADMITTED_PROCESS_EXIT_RECOVERY_PASS_NONRELEASE
# Publish the next explicit deny-all generation with the actual native
# administrator publisher, then prove mutation admission fails on restart
# without changing the journal or committed bytes.
revoked_image="$base/mutation-revoked-image"
sudo -n install -d -o root -g root -m 0700 -- "$revoked_image"
printf '%s' '{"version":2,"mode":"revoked","roots":[]}' |
  sudo -n "$admin_binary" policy-compile 8 | sudo -n tee "$revoked_image/policy.sqlite3" >/dev/null
sudo -n cat "$revoked_image/policy.sqlite3" | sudo -n "$admin_binary" policy-witness |
  sudo -n tee "$revoked_image/policy-anchor" >/dev/null
# Exercise the same administrator executable used for enrollment.
admin_import="$policy_dir/policy-import.sqlite3"
initial_admin_policy="$(sudo -n sha256sum "$policy_dir/policy.sqlite3" "$policy_dir/policy-anchor")"
expect_admin_denied() {
  local output rc
  if output="$(sudo -n "$@" 2>&1)"; then
    echo 'E_ADMIN_UNEXPECTED_SUCCESS' >&2; return 1
  else
    rc=$?
  fi
  [[ "$rc" == 1 && "$output" == E_POLICY_ADMIN_DENIED ]]
  sudo -n test ! -e "$policy_dir/.policy-publish-inflight"
  sudo -n test ! -e "$policy_dir/.policy-next.sqlite3"
  sudo -n test ! -e "$policy_dir/.policy-next-anchor"
}
# Empty and unchanged imports cannot create an admission-blocking intent.
sudo -n install -o root -g "$service_gid" -m 0640 -- /dev/null "$admin_import"
expect_admin_denied "$admin_binary" policy-publish
sudo -n install -o root -g "$service_gid" -m 0640 -- "$policy_dir/policy.sqlite3" "$admin_import"
expect_admin_denied "$admin_binary" policy-publish
sudo -n install -o root -g "$service_gid" -m 0640 -- "$revoked_image/policy.sqlite3" "$admin_import"
expect_admin_denied -u jdc-authority -- "$admin_binary" policy-publish
sudo -n install -o root -g "$service_gid" -m 0640 -- /dev/null "$admin_import-wal"
expect_admin_denied "$admin_binary" policy-publish
sudo -n rm -- "$admin_import-wal"
expect_admin_denied "$admin_binary" policy-publish extra
expect_admin_denied flock -n -x "$policy_dir/policy.lock" "$admin_binary" policy-publish
[[ "$(sudo -n sha256sum "$policy_dir/policy.sqlite3" "$policy_dir/policy-anchor")" == "$initial_admin_policy" ]]
sudo -n "$admin_binary" policy-publish
expect_admin_denied "$admin_binary" policy-publish
[[ "$(sudo -n sha256sum "$policy_dir/policy.sqlite3" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$revoked_image/policy.sqlite3" | cut -d ' ' -f1)" ]]
[[ "$(sudo -n sha256sum "$policy_dir/policy-anchor" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$revoked_image/policy-anchor" | cut -d ' ' -f1)" ]]
sudo -n rm -- "$admin_import"
echo 'T011_LINUX_ADMIN_SINGLE_COMMAND_PUBLICATION_PASS_NONRELEASE'
run_admission_probe journaled_mutations::tests::hosted_revoked_policy_denies_mutation_admission T011_LINUX_REVOKED_MUTATION_ADMISSION_DENIED_NONRELEASE
# End this disposable mutation scenario before the independent tunnel
# read/revocation scenario. No production policy is removed or recreated.
remove_mutation_policy
# Re-establish the exact administrator-created alias for the original
# negative read control. The native mutation domain is no longer serving.
sudo -n mount --bind "$outside_file" "$bind_alias"
findmnt --kernel --mountpoint "$bind_alias" --noheadings --output TARGET >/dev/null
[[ "$(sudo -n stat -c '%d:%i' -- "$outside_file")" == "$(sudo -n stat -c '%d:%i' -- "$bind_alias")" ]]
# Reuse the exact isolated root, root issuer and private Node namespace.
# The real official host is separately provisioned by the hosted Go test.
for fixture in t011-hosted-managed-tunnel-read.mjs t011-official-tunnel-read.mjs t011-pinned-mcp-https.mjs; do
  source="$(realpath -e -- "test/security/support/$fixture")"
  sudo -n install -o root -g root -m 0555 -- "$source" "$base/$fixture"
  [[ "$(sha256sum "$source" | cut -d ' ' -f1)" == "$(sudo -n sha256sum "$base/$fixture" | cut -d ' ' -f1)" ]] || exit 1
done
[[ "${JDC_T011_HOSTED_TUNNEL_BIN:?}" = /* && -x "$JDC_T011_HOSTED_TUNNEL_BIN" ]]
[[ "${JDC_T011_HOSTED_MANAGED_TEST:?}" = /* && -x "$JDC_T011_HOSTED_MANAGED_TEST" ]]
managed_log="$(mktemp -p "${RUNNER_TEMP:?}" jdc-managed-native.XXXXXXXX)"
if ! JDC_T011_HOSTED_MANAGED_READ=1 JDC_T011_HOSTED_BASE="$base" JDC_ACCEPTANCE_SOURCE_ROOT="$PWD" \
    "$JDC_T011_HOSTED_MANAGED_TEST" -test.run '^TestRootIssuedManagedOfficialTunnelRead$' -test.v -test.timeout=3m 2>&1 | tee "$managed_log"; then
  rm -f -- "$managed_log"
  exit 1
fi
for marker in T011_LINUX_SYSTEMD_OFFICIAL_HOST_TO_ISSUED_NATIVE_READ_PASS_NONRELEASE \
              T011_LINUX_MANAGED_POLICY_ROLLBACK_DENIED_NONRELEASE \
              T011_LINUX_MANAGED_POLICY_ROOT_BOUND_NONRELEASE \
              T011_LINUX_MANAGED_POLICY_LEASE_RELEASED_NONRELEASE \
              T011_LINUX_ADMIN_PUBLICATION_REVOKES_RESTARTED_BROKER_NONRELEASE \
              T011_LINUX_MANAGED_TUNNEL_EXACT_BYTES_NONRELEASE \
              T011_LINUX_ROOT_ISSUED_PEER_BOUND_READ_PASS_NONRELEASE \
              T011_LINUX_SAME_UID_FOREIGN_CLIENT_DENIED \
              T011_LINUX_FOREIGN_UID_DENIED; do
  grep -Fxq "$marker" "$managed_log" || { rm -f -- "$managed_log"; exit 1; }
done
grep -Eq '^--- PASS: TestRootIssuedManagedOfficialTunnelRead ' "$managed_log"
rm -f -- "$managed_log"
sudo -n umount -- "$bind_alias"
if findmnt --kernel --mountpoint "$bind_alias" --noheadings --output TARGET >/dev/null; then
  echo 'E_STORAGE_BIND_ALIAS_REMAINS_MOUNTED' >&2; exit 1
fi
remove_sdk_profile
[[ "$(sudo -n -u nobody -- sha256sum "$outside_file" | cut -d ' ' -f1)" == "$outside_hash" ]] || exit 1
echo 'T011_LINUX_OFFICIAL_SDK_TO_ADMITTED_JOURNALED_MUTATIONS_PASS_NONRELEASE'
echo 'T011_STORAGE_EXTERIOR_BYTES_UNCHANGED'
echo 'T011_STORAGE_LINUX_DOMAIN_PASS_NONRELEASE'
