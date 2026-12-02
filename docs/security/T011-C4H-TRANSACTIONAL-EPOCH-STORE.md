# T011-C4h — Isolated SQLite epoch transaction feasibility

**Status:** Non-authorizing experimental backend. No independently protected
storage, service installation, policy trust root, authenticated IPC,
production filesystem handler migration or release acceptance.
Baseline protected main: `841b6e4451fe62ad9be0a5cc64e141a94d3b2482`.

## Managed read integration (nonrelease)

The later protected-host acceptance now consumes the exact policy bytes
instead of constructing a constant epoch. The v2 SQLite format stores
the canonical policy document, SHA-256 and unsigned epoch atomically.
The broker compares an immutable in-memory image with a separately
administrator-protected witness, then checks the policy against a retained
native directory identity and the requested operation. The manifest
version is 2; there is no implicit migration or unrestricted default.
Linux retains a shared kernel flock on a fixed administrator-owned
lock inode; a cooperating publisher must take the exclusive lock and
never replace that inode. Windows SCM acceptance retains read-only
handles with no write or delete sharing, validates exact protected
ACLs, and binds the fixed root to the policy. Both hosted scenarios
require stale-image denial followed by an actual protected MCP read.
These are disposable acceptance paths, not installation or activation
of a production broker.

The managed policy format distinguishes an explicit revoked generation
from an empty unrestricted configuration. On Linux the administrator
publisher holds the same kernel lock exclusively, persists the transition
intent before publishing the database and witness, and supports three
precise forward recovery states. On Windows an existing protected
transition file is held with read-only sharing by the consumer and no
sharing by the elevated administrator. Publication flushes the exact
forward transition, writes and flushes both protected objects, validates
their bytes, then clears and flushes the transition. Recovery requires
the recorded next generation and recognizable old/new objects; ambiguous
or torn records remain denied. The hosted acceptance requires denial
of publication during an active read and denial after a revoked broker
restart. These paths are not production installers or automatic
privileged rollback defenses.

The Linux authority executable accepts an administrator-only
`policy-publish` command without path arguments. The already provisioned
`/etc/jdc-authority/policy-import.sqlite3` must be root-owned, in the
authority group, mode 0640, single-linked, and a bounded canonical SQLite
policy image. The command holds the existing exclusive lock through
preflight, durable intent, both renames and final sync. An invalid,
unchanged or stale import is rejected before intent creation. The
administrator explicitly removes the import after success. Recovery
commands are `policy-recover-before-rename`,
`policy-recover-after-policy` and `policy-recover-after-witness`;
each preserves the original strict state validation.

For initial enrollment, the administrator prepares the fixed directory
`/etc/jdc-authority-enrollment` with owner root, the NSS-resolved service
group, mode 0750, and exactly three root-owned group-readable 0640 files:
`policy.sqlite3`, its matching 40-byte `policy-anchor`, and an empty
`policy.lock`. The `policy-enroll` command accepts only epoch 1 and
holds an exclusive lock through validation, file and directory sync,
and a no-replace atomic rename to `/etc/jdc-authority`. The original
lock inode becomes the permanent policy lock. An existing target is
never replaced; an interrupted or ambiguous outcome requires operator
inspection. The administrator must not edit staging entries concurrently
with enrollment. No generic reset or service activation is provided.
These commands are not yet distributed by the installer.

Offline preparation is available without service or root privileges.
`policy-compile EPOCH` accepts the exact canonical v2 JSON policy on
standard input and emits a bounded SQLite image on standard output.
`policy-witness` reads that image and emits its 40-byte epoch/digest
record. Both reject malformed input and extra arguments. They create
data only, not administrative approval; the administrator must review
the root identities and operations before staging the artifacts with
the ownership and modes specified above. A failed command must not be
used as an artifact; shell redirection can create an empty output file.
Never redirect directly to an installed policy or witness. The compiler
and hosted fixture share the same in-memory SQLite schema writer, with
read-back through the immutable verification API.

The witness does not defeat a privileged offline rollback of both
the database and witness. Production publication and recovery lifecycle,
root re-enrollment when native identities change, and operation-time
revocation across all filesystem handlers remain release requirements. No issue closure or release approval follows from this
increment alone.

## Policy-bound mutation journal (nonrelease)

The mutation journal uses schema v4 with an explicit persistent policy-bound
flag. It rejects v2/v3 images rather than migrating or accepting old
unbound operation history. Once bound, legacy begin/advance entrypoints
cannot bypass the exact epoch and digest check in the same SQLite
transaction that records intent. The shared native engine verifies the
operation permission against its retained root before recording intent;
same-generation recovery remains possible without resetting replay
history. The Linux admitted mount and the Windows SCM admitted NTFS volume
acquire and retain the administrator policy lease through native
operation and recovery. Existing hosted SDK mutation scenarios require
the bound engine, and the administrator publishes an explicit revocation
before checking restart denial. Windows uses the exact volume GUID
root grammar and retained native identity, not a general device path.
The dedicated non-SCM Windows storage fixture remains unbound for
component testing and cannot open a bound journal. These changes do not
enable production startup or migrate a deployed database.

## Persistent Linux storage admission (nonrelease)

The Linux acceptance volume now uses ext4 on a dedicated loop device
backed by a fresh administrator-owned file, rather than a volatile
tmpfs. The native admission checks the complete private mount topology,
the retained root identity, a canonical direct loop device, its kernel
device number, and denial of raw device access to the service identity.
The existing hosted scenario checks backing file and device custody
against all three service/client/attacker principals. It requires a
successful unmount and remount of the same device after committed
mutations, then compares the original directory/file identities, exact
file bytes and journal digest before the existing authenticated SDK
operations and revocation continue. Only the disposable file is ever
formatted, and its device association must be gone before deletion.

This is not a production volume provisioning interface. The trusted
administrator still controls backing storage and other mount namespaces;
re-enrollment after a changed native device identity, recovery from a
whole-host rollback, and a production installation/upgrade lifecycle
remain unresolved. The test does not prove persistence across loss of
the backing device, power failure, or host reboot.

The remainder of this document records the original v1 isolated-store
baseline.

## Engineering decision: maintained SQLite, not a custom journal

The new `native/authority-store` crate uses the maintained `rusqlite`
wrapper with bundled SQLite, pinned dependencies and a committed Cargo.lock.
This avoids an ad hoc crash-recovery log, bespoke write-ahead scheme,
JavaScript lock file or config-hash "replay detection". Rust tests exercise
the real SQLite engine on the developer host; native CI runs with
Rust 1.91.1 on Windows 2025 and Ubuntu 24.04.

Supply-chain license review identified `foldhash 0.1.5` (via
`rusqlite -> hashlink -> hashbrown`), using SPDX `Zlib`. The shared
`cargo-deny` policy now contains an exact-package, exact-version license
exception for only this crate. No blanket Zlib allowance, advisory
exception, unpinned source or lowered license confidence is permitted.
CI must enforce this exception with `cargo-deny 0.20.2`.
Failure blocks integration; no other packages gain licensing permission.

The crate is **NOT linked** to `native/authority-service`, Node MCP,
the native N-API addon or any running JDC service. Its pathname-based
`EpochStore::open_existing` is an **offline test interface only**, never
a trusted permission to open a store. Production must instead use a
separately provisioned, OS-protected state location and pinned storage
handles with verified ownership/ACLs and authenticated administrator
updates. The service executable remains unconditionally deny-only.

## What the tests can demonstrate

- The store does not create a missing database, provision a default
  policy, fall back to JSON or accept a corrupt file.
- The fixture uses one mandatory record keyed by slot 1, strict 8-byte
  big-endian unsigned epoch and 32-byte policy digest. Arbitrary
  64-bit epochs including `u64::MAX` round-trip without signed truncation.
- An exact version-1 schema, SQLite application identifier and
  `user_version=1` are required. Unexpected triggers, tables, schema
  revisions and weakened table constraints cause rejection.
- Existing store connections use rollback-journal `DELETE` mode and
  request SQLite synchronous `EXTRA`. These are SQLite durability
  settings, **not evidence of immunity to physical power loss** on all
  storage controllers or filesystems.
- Every update uses `BEGIN IMMEDIATE`, checks the previous epoch,
  requires a strictly larger new epoch and commits the epoch and digest
  together using parameterized SQL. Failed or racing updates do not
  advance the record.
- Reopening after a completed commit observes the newer epoch, rejects
  an outdated expected epoch and permits only a strictly increasing
  successor. Two concurrent SQLite connections attempting the same
  initial transition yield exactly one successful transaction.
## Deliberate negative security proof: full-store rollback

The test `whole_database_replay_is_still_possible_without_os_protected_custody`
performs an actual adversarial file replacement: commit epoch 1, copy
the database, commit epoch 2, replace the database with the older copy,
reopen, and observe epoch **1** again. The test passes precisely because
this fundamental **vulnerability is still present** when an attacker
controls the database path and its bytes.

SQLite transaction atomicity, synchronous mode, checksums, schema markers
and file signatures held by the same editor principal cannot prove
non-replayability. A privileged store inaccessible to the config editor,
real cross-user ACL and file replacement tests, OS identity checks,
service lifecycle and independently managed update authority are
mandatory before this backend can be trusted.

The SQLite version and schema checks are format guards, not a signature
or security proof; an adversary with write access can forge both and
substitute an old, internally valid SQLite file.

## Release-critical omissions

1. **Provisioned trust principal:** Windows protected service identity,
   SCM/DACL, signed executable and restricted protected state directory;
   Linux dedicated user, systemd hardening, read/write and parent-directory
   ownership/modes and supplementary-group/capability constraints.
2. **Secure storage acquisition:** current offline API uses a pathname
   and therefore has no trusted native handle, reparse/symlink defense,
   inode/file-id pinning or protection against rename while the DB opens.
   A protected broker must perform OS-rooted, anchored file acquisition.
3. **Policy authenticity and administration:** digest is caller-supplied
   and unverified. No authenticated IPC caller, signed policy, rootRef
   binding or epoch installation in the C4f arbiter exists. Runtime
   activation remains forbidden.
4. **Rollback, durability and race acceptance:** independently run
   unauthorized-user replace/unlink/rename/rollback attempts; abrupt
   process termination and power-failure simulations; concurrent
   updates from multiple processes; journal corruption/recovery; schema
   tampering; real Fsync/FlushFileBuffers and filesystem-specific checks.
5. **Operational safety:** enforce bounded I/O, cancellation and
   post-revocation no-unauthorized-byte-mutation native filesystem
   operations on both Windows and Linux. C5/D/E are not ready.

CI additionally performs strict cargo-deny advisory/license/registry
checks for this crate, Clippy `-D warnings`, and full Rust tests, but
passing them does NOT satisfy these unresolved security gates.
