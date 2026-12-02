# T011-C4 - Out-of-process filesystem broker: security design gate

**Status:** TECHNICAL-DIRECTOR REVIEW RECORDED; BOUNDED NONSHIPPING VALIDATION AUTHORIZED; PRODUCTION NOT ACCEPTED.
**Base:** protected `main` at `a2c660aab9b3268ae525ccd1ccb4b2798318de47` (2026-11-13).
**Scope:** #139, subject to independent #148 and #124 gates. No runtime/service/release grant.
**Canonical inventories:** [filesystem handlers](T011-C-HANDLER-CALLGRAPH-DECISION.md),
[object isolation](T011-HARDLINK-OBJECT-ISOLATION-DECISION.md),
[filesystem boundary](T011-FILESYSTEM-CAPABILITY-BOUNDARY.md).

## Accountable review decision (2026-11-26)

The project owner explicitly authorizes the technical director to perform the
adversarial design review and choose the next bounded implementation. There
is no designated external reviewer; do not invent one or block research on
a fictitious approval. The director's review is not independent external
certification. Independent evidence means actual separately executed kernel
and hosted CI acceptance against the exact candidate, with unchanged negative
controls. Record assumptions, failures, limitations and the release verdict.
The owner retains production-release authority; all #124, #139, #148,
postmerge, provenance and fail-closed requirements remain mandatory.

This decision authorizes the specific hosted AppArmor process-custody
experiment below. It also permits technical design and bounded nonshipping
implementation of the Windows issuer without a nonexistent reviewer.
No production activation, privilege change on a developer host, generic
privileged launcher, or automatic P0 closure is approved.

## 1. Evidence versus implementation

- PRs #318 and #319 are merged. The latter proved a real Linux `nobody`
  UID/GID/PID peer observed through `SO_PEERCRED` on a test-owned socket.
  The test runner, not a provisioned `jdc-authority` process, served that socket.
- `native/authority-service/src/main.rs` still exits with `E_POLICY_UNAVAILABLE`.
  `native/authority-store` documents that pathname-open SQLite transactions
  do not establish protected state custody or full-store rollback prevention.
- Existing MCP file handlers still authorize a pathname before separate
  Node/adapter path I/O. The canonical callgraph lists the actual routes.
- Historical draft #207 proved an isolated Linux issuer read through actual
  system principals and a hosted fixture, but was CLOSED UNMERGED as a
  superseded research stack. Its historical PASS does not apply to this main
  tree, establish anti-rollback, or permit cherry-picking the stack unseen.
- #148's real Windows/Linux hard-link tests disproved outside-object isolation
  in the old capability research. #124's historical N-API lifetime model is
  not approved. Neither issue is resolved by the Linux peer test.

## 2. Decision under review: one independently authenticated broker

The only eligible implementation direction is a separately provisioned,
least-privilege OS process retaining its own policy, anchored root handles,
open file handles, and per-request authorization state. The Node MCP process
must receive only bounded bytes or categorical errors. It must never receive
raw descriptors, unrestricted root handles, a pathname grant, or a reusable
capability token. No file operation may fall back to `validatePath()+fs.*`.

The broker must reject startup when its installed identity, authorized client
principal, protected policy source, revision anti-rollback anchor, or root
custody cannot be proved. Neither a local username nor a self-reported PID,
`rootRef`, environment variable, pipe/socket pathname or CLI flag grants
privilege. A failed bootstrap is not permission to run in the user's context.

**Unresolved legitimate-client bootstrap:** today the portable MCP process
runs with the interactive user's ambient identity, not automatically as a
separately provisioned `jdc-mcp-client`. The installation/launch chain must
prove how a genuine client obtains its protected origin and how another
process under the **same** UID/SID is excluded from reusing it. Matching
Unix UID/GID or a Windows user SID, inspecting a client PID/image name, or
passing a nonce through user-readable configuration is insufficient alone.
No automatic identity switch, privileged wrapper or grant is approved here.

The research-only native N-API object remains excluded. Out-of-process IPC
avoids invoking its unproven ownership mechanism but does **not** close #124.
No production listener, file operation, or installed service is enabled by
this proposal.

## 3. Proposed one-read protocol and operation lifetime

This is an **interface review sketch**, not an executable protocol or an
approval of the values below. No implementation may accept these fields as
authority before an independent design disposition.

| Property | Mandatory behavior |
| --- | --- |
| Envelope | Versioned, canonical, length-bounded framing. Unknown version, malformed, duplicate, partial or trailing frames DENY. |
| Scope | Initial eligible operation is `READ_REGULAR` only; no write, append, create, delete, list, search or metadata delegation. |
| Client identity | Verified from the OS on the accepted IPC connection and bound to the connection lifetime. Caller-provided UID/SID/PID is ignored. |
| Root selection | An opaque ID may *reference* an admin-provisioned root, but cannot create, replace or widen a root. Relative child components only. |
| Policy | The broker owns a protected immutable request snapshot, policy epoch and a proven restart-safe anti-rollback source. Client epoch is a stale-request check, never authority. |
| Replay | Unique operation identity plus an atomic server-side consumed/claimed state; replay, crash ambiguity and store disagreement deny. |
| File custody | Resolve relative to the retained root; open and read only an OS-authorized object with validated storage provenance. No pathname reopen. |
| Response | Bounded byte payload after authorization; otherwise one of `DENIED`, `UNAVAILABLE`, `UNSUPPORTED`, `NOT_FOUND` without sensitive path disclosure. |
| Cancellation | Bounded time/bytes and explicit handle cleanup; cancellation cannot leave a detached authorized task. |

Authentication is not authorization. Linux `SO_PEERCRED` reports credentials
at connection time; it does not prove future custody after descriptor transfer.
A real adversarial test must establish that a transferred/reused connection
cannot gain another principal's authority. Reject ancillary descriptor transfer
or other delegation unless a separately reviewed design can prove it safe.

A policy revocation may be acknowledged only after every old-epoch read
has stopped issuing I/O and sending response bytes, with outstanding streams
closed or finished. Already-transmitted bytes cannot be retracted, even if
still buffered in the OS or retained by a client; a broker-side acknowledgement
is **not** proof of their absence at the receiver. Any stronger no-delivery
claim needs a separately verified client-drain/receipt protocol. Timeout,
crash or uncertain transport state must deny a positive acknowledgement.
New reads require the new epoch. Review and test these linearization points
before activation; never infer revocation safety from a cancelled promise.

## 4. Platform and object-isolation dependencies

**Linux:** the initial disposable proof must run the *server* as the real
independently provisioned `jdc-authority` UID/GID and the client as a distinct
approved `jdc-mcp-client` identity. Verify group custody, parent/socket
ownership/modes, root storage provenance, actual kernel peer credentials,
systemd FD custody if inherited, and no unapproved descriptor delegation.
A root-relative `openat2` resolution proof can establish pathname confinement,
not the stronger hard-link invariant by itself.

**Windows:** an equivalent separately authenticated service/SID and named
pipe require an explicit DACL, exclusive local endpoint, token and process
lifetime checks, and checked `ImpersonateNamedPipeClient` / `RevertToSelf`
semantics. A failed impersonation must abort before touching the filesystem.
No Windows production counterpart is currently approved.

**Windows same-SID DACL falsification (2026-11-16, non-shipping):**
`native/authority-service/tests/windows_same_sid_origin.rs` now exercises
an explicit protected `D:P` security descriptor on a real local,
first-instance named pipe. The ACL grants a data-channel right to the
actual interactive user's SID, plus SYSTEM/Administrators; it does not
grant Everyone/Anonymous. Two separately spawned Windows processes have
different kernel PIDs, each completes a real pipe request, and the server
observes each client's token SID by `ImpersonateNamedPipeClient` after the
read. The RED assumption that this per-user ACL distinguishes genuine
client origin was **falsified**: both processes connect with the same SID.
The final negative-security regression records this fact without logging
the raw SID. This extends #330's default-ACL proof; it does **not**
authenticate a trusted installer/launcher, prove unique client custody, or
grant access to a service-held file.

**Disposition of the tempting SID-only design: REJECTED.** Explicit
Windows DACLs remain necessary to exclude other principals, but are not
a same-principal origin mechanism. Linux user/group socket permissions
have the analogous limitation when the interactive process and a foreign
process share the same UID/GID. Do not accept executable name, command-line
markers, self-reported PID, environment-only secrets or a same-user
restricted token as substitutes for independently protected custody.
Review must identify exactly who creates and owns the authorized client
process/token, the allowed MCP host activation path, how its IPC handles
remain protected from another same-user process, and how installer,
restart, update and uninstall preserve that boundary. Until a positive
authorized-client proof and a true same-principal denial both exist
under a stated OS threat model, retain deny-only native authority.

**Windows same-SID private-handle duplication (2026-11-16, non-shipping):**
The real-process test `native/authority-service/tests/windows_same_sid_handle_dup.rs`
starts one child under the interactive user's actual kernel SID holding an
**unnamed, non-inheritable Windows event handle**. A second, independent child
with the same SID uses `OpenProcess(PROCESS_DUP_HANDLE)` against the first
child, then `DuplicateHandle(DUPLICATE_SAME_ACCESS)` into its own process
and `SetEvent`. The first child receives `WAIT_OBJECT_0` on its original
event. The deliberately incorrect RED assertion that a non-inheritable
handle is protected from another same-SID process failed on real Windows;
the final assertion preserves the observed failure of isolation. No
installed service, broker, root, privileged token or user data is accessed.

**Limits:** The test deliberately communicates the numeric handle value to
the attacker via a test-only environment variable. It proves that a default
same-user process security descriptor can permit a real duplicate-and-use
operation **given that value**, not that an attacker can enumerate any
unknown value or that a separately provisioned, protected process would be
openable. Do not replace a trustworthy client-origin design with a private
handle/inheritance flag under the same interactive token. A candidate design
must independently prove the *process object DACL*, required token privileges,
launch custody and negative `PROCESS_DUP_HANDLE` behavior, including a
legitimate MCP client's positive use path. No production remediation or
credential boundary has yet been approved.

**Windows process-owner WRITE_DAC falsification (2026-11-17, non-shipping):**
The extended `windows_same_sid_handle_dup.rs` now tests a second, stricter
condition. A disposable child assigns its **actual process object** a protected
SDDL DACL allowing SYSTEM full access but only limited-query access to its
interactive user SID. The other separately spawned real same-SID child
disables **all its own token privileges**, checks by independent kernel
queries that the process owner SID equals its token's default owner SID,
and first proves `OpenProcess(PROCESS_DUP_HANDLE)` returns exactly
`ERROR_ACCESS_DENIED`. Despite that denial, `OpenProcess(WRITE_DAC)`
**succeeds**. It then calls `SetKernelObjectSecurity` to grant its own
SID process access, reopens the target with `PROCESS_DUP_HANDLE`, and
`DuplicateHandle`/`SetEvent` signal the original non-inheritable event.
A deliberately false RED assertion that `WRITE_DAC` was also denied
failed only *after* the privilege-isolation and initial-denial controls;
the final real-Windows test passes. No unrelated process is accessed.

**Disposition:** REJECT a same-principal process-object DACL as sufficient
client provenance if the hostile process retains the protected process's
effective owner authority. The initial RED execution under the elevated
host had `SeDebugPrivilege` enabled and did **not** prove the necessary
initial `PROCESS_DUP_HANDLE` denial; it was not scored as security evidence.
The corrected fixture changes **only the disposable attacker child's token**,
not the user's installed runtime or other accounts. This demonstration is
conditional on tested process owner rights and the actual DACL; it does
**not** refute independent protection with a different OS principal,
OWNER RIGHTS rules or a privileged trusted launcher. The test deliberately
supplies the numeric event handle through its own fixture. A positive,
independently protected MCP client path and same-user adversarial denial
remain necessary before granting authority.

**Both:** #148's invariant O forbids reading outside-object bytes through
an in-root hard-link alias as well as changing them. A link-count test, a
path-prefix check and a confined open alone are insufficient. An approved
storage-domain and principal boundary must eliminate unauthorized object
aliasing under the explicit threat model, including preexisting aliases and
concurrent modifications. If the host cannot meet that contract, restricted
read must return `UNSUPPORTED` before disclosing bytes.

Explicit `allowedDirectories: []` retains its existing **unrestricted** legacy
meaning; do not relabel it isolated. A configured restricted policy with a
missing native backend must fail closed, but an all-deny prototype is not a
substitute for proven legitimate in-root reads. Process execution, OpenCode,
URL fetches and delegated search remain separate ambient-authority surfaces.

## 5. Original-host activation decision gate (2026-11-21)

**Disposition: REVIEW REQUESTED; no protected-host implementation or shipping
policy change is approved by this addendum.** This distinguishes a real
original-client origin from the unrelated fact that a process can speak MCP.

### Actual compatibility boundary, not a credential

The existing `setup-claude-server.js` writes `node` or `npx` stdio launch
commands to a user-controlled host configuration. The remote-device adapter
uses the official SDK `StdioClientTransport`, and `src/index.ts` starts the
ordinary stdio MCP server. An independent same-user process can invoke the
same command and advertise the same `clientInfo`: the merged #359 SDK
process test verifies that both complete `tools/list` successfully.
Neither a bundled executable, process name, numeric PID, host config entry,
environment flag, nor SDK handshake authenticates a protected issuer.

An administrative service cannot safely turn an ordinary user-invocable
stdio command into a privileged client merely by wrapping it. A same-principal
intruder can invoke that wrapper too. A launch **under an independently
protected principal and issuer** is a materially different product mode,
not a transparent modification of the current setup contract.

| Candidate host mode | Original-origin guarantee | Proposed restricted authority |
| --- | --- | --- |
| Legacy host, current `node`/`npx` stdio setup | Unproven; same-user SDK impostor admitted to public MCP | **Never grant a native restricted capability on this evidence.** Preserve separate review of legacy ambient tool semantics. |
| Managed/provisioned MCP host and separately protected issuer | Conditionally possible with OS custody proven *before execution* and authenticated throughout the operation | Eligible for a non-shipping one-read prototype **only after reviewer-approved principal, launch and storage models**. |
| User-invocable elevated wrapper, shared secret/config, PID/SID/client-name allowlist | Not an issuer; does not exclude same-user caller | **Rejected** as a privileged admission mechanism. |
| No independently supported original-host activation | No origin attestation | Typed refusal for any *future* restricted native capability; never fallback to ambient pathname I/O. |

**Compatibility consequence requiring product review:** Existing MCP hosts
should still be able to initialize and discover public tools. That capability
must not be presented as protected-file access. Turning on managed mode cannot
silently claim support for arbitrary unmodified hosts. If an operator expects
restricted protected reads from such a host, surface a stable
`E_AUTH_REQUIRED`/`E_POLICY_UNAVAILABLE` classification (mapped to the
reviewed `DENIED`/`UNAVAILABLE` user error taxonomy) rather than asking
users to edit undocumented credentials.
The current code has **not** implemented that end-to-end UX behavior.

### Rust crate / JDC-owned policy alternative — evaluated, not a trust substitute

**Decision for this increment: retain existing crates; DO NOT add an
"OS-independent security" dependency or activate a new privilege path.**
A capability engine inside JDC can limit requests reaching a *trusted* broker,
but cannot stop an unrelated same-UID/SID process from accessing the OS
resources available to that principal or from invoking an unprotected issuer.
This is the distinction between **application authorization** and **external
security boundary**. No cryptographic signing of caller-provided metadata,
unprotected bearer token, shared in-process secret, dynamic library or
memory-safe Rust type establishes original host custody.

Current `main@c8c8e07b5b64f2f37c0265990a35041a06a85df8` already pins:
- `cap-std =4.0.3` inside the **non-shipping deny-only**
  `native/capability-probe` research crate. Directory-relative capability
  operations help avoid ambient path reopening, but cannot prove #148's
  absence of outside-object hard-link aliases. The excluded N-API receiver
  issue #124 must not be reintroduced to make this crate available to Node.
- `rustix =1.1.6` (Linux) inside `native/authority-service` and
  `native/capability-probe`. It provides typed wrappers over kernel
  descriptor/lookup primitives; `openat2` resolution can support namespace
  confinement but cannot authenticate the original host or guarantee that
  every hard link targets an in-root object.
- `windows-sys =0.61.2` in the native authority service provides bindings
  to Windows security/process/file operations. It is **not** a Windows
  equivalent of Linux `openat2`; platform-native tests remain mandatory.

Examined additional candidate families, **not selected as release gates**:
- `wasmtime`/WASI: capability-restricted execution of *guest WebAssembly*
  components can help contain future untrusted plugins **only if all host
  imports are explicitly scoped**. Existing Node MCP handlers and the Rust
  broker are *hosts*, not automatically sandboxed WASM guests; a host-side
  ambient file API or external same-user process bypasses this containment.
  Introducing Wasmtime now would widen the architecture without resolving
  the protected-issuer question.
- `landlock`: meaningful Linux defense-in-depth for restricting a process,
  but is implemented by the **Linux kernel** and does not support Windows.
  It cannot authenticate the original MCP client or prove hard-link
  object provenance. It is not an OS-independent cross-platform answer.
- Application-held MAC/signature/opaque capability: can guard protocol
  integrity **only after** a separately protected key/issuer, authoritative
  policy epoch and recipient are established. If same-user adversaries can
  invoke the signer, copy its keys or use the same OS process authority,
  it cannot supply the missing identity boundary.

**What JDC can implement portably in pure Rust once an issuer is trusted:**
strict request parser and length bounds, immutable operation policy,
opaque non-serializable capability IDs confined to broker memory, typed
denials, resource quotas, explicit operation lifetimes and revocation state.
These are valuable defense-in-depth, not authority to open a new root,
read an out-of-scope object or accept an unauthenticated same-user caller.
Even an in-memory database of grants needs kernel-protected process custody
and a replay-safe durable policy source across restarts.

**Reviewer outcome required before any implementation:** identify the exact
adversary that a proposed crate would stop, demonstrate the enforced OS
principal/storage boundary it still relies upon, and reproduce both a valid
SDK->protected-broker read and a denied second same-principal process on
real Windows and Linux. If this cannot be demonstrated, keep restricted
operations unavailable; do not weaken #148's outside-byte invariant or the
legacy-host compatibility contract.

Official references:
- [cap-std capability directory APIs](https://docs.rs/cap-std/latest/cap_std/fs/struct.Dir.html)
- [rustix openat2 API](https://docs.rs/rustix/latest/rustix/fs/fn.openat2.html)
- [Wasmtime security model](https://docs.wasmtime.dev/security.html)
- [Landlock userspace API](https://www.kernel.org/doc/html/latest/userspace-api/landlock.html)

### Protected bootstrap candidate — testable, not accepted

1. **Provision.** An administrator or independently authorized installer
   establishes a least-privilege service principal, a distinct managed-client
   principal and a protected immutable policy root. Ordinary same-user
   processes must be unable to update the issuer, activation rules or root
   mapping. Review update, rollback and uninstall authority before testing.
2. **Launch.** A protected issuer authenticates the operator/host through a
   separately reviewed OS mechanism, chooses a fixed approved executable
   identity, and creates the managed client. The issuer—not `clientInfo` or
   a JS environment variable—retains trustworthy process or PID-handle
   custody before untrusted code runs.
3. **Windows.** Evaluate an explicitly controlled primary token with
   `CreateProcessAsUserW` and process/thread security descriptors supplied
   at creation. Prove actual privilege prerequisites, OWNER RIGHTS handling,
   deny of `PROCESS_DUP_HANDLE` and `WRITE_DAC` to an independent same-SID
   adversary, restricted handle inheritance, named-pipe impersonation and
   service/client token separation. Existing #358 test custody is a component
   proof, **not a trusted host issuer**. No SCM privilege change is approved.
4. **Linux.** Evaluate a root- or independently protected supervisor issuing
   a client under a distinct OS UID/GID. Retain the kernel `pidfd`; use
   OS-verified issuer credentials, socket custody and per-message writer
   credentials. Explicitly reject transferred descriptors and a second
   process with the same managed-client UID/GID. Preserve the existing
   `linux_peered_read_proof.rs` as a **non-MCP** component proof.
5. **Admit each operation.** The broker accepts only the already-provisioned
   client proven against issuer-held process custody and current policy
   epoch. Connection access is insufficient. Root identifiers are references,
   not grants. Untrusted Node receives no handle, global namespace access,
   credential or reusable admission token.
6. **Revoke and recover.** Define the exact linearization points for read,
   policy change, cancellation, restart and disconnect; hold old-epoch reads
   until securely completed or cancelled before acknowledging revocation.
   Neither a client-side timeout nor a broker crash can imply an operation
   committed or that already-sent bytes were recalled.
7. **Isolate objects.** Prior to a protected byte response, satisfy #148's
   outside-object invariant under approved filesystem/principal boundaries,
   including preexisting/concurrent hard links; #124 must retain exclusion
   of the unsafe N-API receiver. A valid issuer alone never grants content
   access.

### Windows preconnected mutation transport — nonshipping experiment

The current-token local experiment passes a connected, bounded duplex pipe
endpoint to the suspended Node process through an explicit process-creation
handle allowlist; its diagnostics use a separate file. Node does not open the
pipe by name. The endpoint is a channel capability, not a filesystem handle,
global namespace grant, reusable admission credential, or proof of the writer's
SID. The fixed SDK request plan is deliberately not a shipping protocol.

A subsequent real Windows local fixture transfers the preconnected server
endpoint to a separate native service process using an explicit inheritance
allowlist. The issuer retains the exact created client process object, and
passes reduced process references (query-limited-information and synchronize)
for itself and the client. The service validates the inherited handle types,
pipe endpoint, connector process, observed primary-token SIDs and liveness;
original inherited handles are made non-inheritable and remain scoped to the
service subprocess lifetime. The environment numbers only locate inherited
handles and do not authorize a caller. The service alone executes the native
mutation plan and owns its SQLite journal. The issuer verifies exact final
bytes and sequence, including a committed operation whose acknowledgement is
lost. Both fixtures use the current token; separate processes are not distinct
security principals. The local CI gate is a prerequisite, not an admission
or anti-delegation proof.

This experiment does not revise the approved admission contract above.
A distinct protected issuer must still establish primary-token provenance,
same-session creation, service-side handle custody and independently verified
attacker denial. The local default pipe DACL and same-token fixture cannot
establish those properties. A retained process handle alone cannot establish
per-message writer identity or prevent an intentionally cooperating issued
client from forwarding its capability. Any production delegation policy or
change to the earlier no-handle requirement needs independent approval.
The hosted NTFS admission and outside-object integrity gates remain mandatory.

#### Required Windows issuer environment preflight (nonrelease)

Before treating the hosted issuer as eligible to launch independent primary
tokens, the existing NTFS acceptance harness now explicitly executes native
observations under the service, client and attacker credentials. Their actual
TokenUser and TokenOwner must match the independently provisioned role, all
four SIDs must differ, the primary token session must match the issuer,
integrity must be medium, and administrator/SYSTEM membership and the
fixture's prohibited privilege inventory must be absent (not merely disabled).
This is a deliberately conservative disposable-fixture contract, not a
production token allowlist.

The issuer is observed separately with its own token, using the bounded native
TokenPrivileges inventory and exact locally resolved LUIDs for
SeAssignPrimaryTokenPrivilege and SeIncreaseQuotaPrivilege. The gate requires
both privileges to be present; their presence alone is not proof of successful
CreateProcessAsUserW or protected custody. The fixture does not enable or
assign privileges, change session IDs, or attempt a less constrained fallback.
On the local Windows validation host the former privilege is absent; the
latter is present but disabled (session 0). The ordinary storage-domain
verdict remains scoped to the original storage proof; the independent issuer
prerequisite has its own mandatory marker and failure path. Hosted execution
is still required, and neither successful prerequisite observation nor the
local same-token handoff replaces the actual cross-principal SDK-to-NTFS
mutation acceptance.

#### Windows distinct SCM principal observation (nonrelease)

The native job on `e13322027b37443102859a48eb0ec7f6191f6b7b`
(run 45933296360, Windows job 140290627251) again rejected the old
CreateProcessAsUserW prerequisite. Do not grant SeAssignPrimaryTokenPrivilege,
SeIncreaseQuotaPrivilege or SeDebugPrivilege to an interactive issuer.

The next bounded SCM experiment provisions the fixed authority and issuer
virtual accounts independently, using restricted service SIDs, protected
service-object DACLs and a RequiredPrivileges list limited to the traversal
privilege. Actual token inspection requires the correct role, primary token,
restricted SID, no elevated group, and no other privilege even disabled.
The issuer creates and retains a suspended child under its own primary
token with process and thread DACLs applied at creation. The only additional
observer ACE is PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE for the
fixed authority SID on the process, never the thread. Before child issuance
the issuer also limits its own process DACL; SCM creation itself is under
trusted administrative provisioning, not a proof against pre-existing
same-account handles.

A disposable protected rendezvous file identifies the two live kernel process
objects by PID and creation time. The observer resolves the fixed SCM service,
matches its live process identity, opens only the reduced process handles,
rejects a stale creation stamp and requires exact access-denied results for
handle duplication, memory access, termination, thread manipulation and ACL
mutation. The issuer, not the independent observer, checks the actual primary
token of its child using the original handle. Microsoft documents separate
token-object access checks and a cross-account privilege limitation for
OpenProcessToken; the observer must not receive debug privilege.
The fixture verifies the observer cannot write the rendezvous file and
requires explicit terminal cleanup of the suspended child and both services.

This is a kernel-object observation experiment, not a production attestation
protocol: the file is only a test rendezvous protected by administrative
provisioning, not a durable or authenticated MCP grant. The trusted issuer's
RUNNING state denotes test readiness only; the separate deny-only SCM binary
is unchanged. No Node child or mutation is executed by this experiment.
Hosted positive and negative results are still required before integrating
the preconnected SDK channel, admitted NTFS journal and cancellation with
these principals. Existing storage and issuer prerequisite gates stay
mandatory; the new proof cannot replace them on the strength of a local
unit-test result.

References:
<https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights>,
<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes>,
<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocesstoken>.

#### Windows creation-time SDK job custody (nonrelease)

The SCM observation experiment protects the issuer process and observes the
suspended child. It does not establish that every issuer thread is protected
against a subsequently executing child with the same virtual-account SID.
Do not infer thread custody from a process DACL or use the writable
rendezvous file as a grant after Node executes.

The next local lifecycle proof strengthens the existing three real SDK
mutation paths, rather than adding another mock transport. The caller owns
an unnamed noninheritable Windows Job Object with exactly
`JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (one process) and
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, with no breakaway flags. The launcher
adds `PROC_THREAD_ATTRIBUTE_JOB_LIST` and
`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` at creation, not after resume;
the job handle never appears in the inherited handle list. It verifies
membership, exact limits, process count and the child's actual mitigation
policy before returning the suspended child. Every real SDK verdict also
requires exact terminal job accounting (one process admitted, zero active).
The Cargo dependency features are test-only; no installed service changes.

RED on physical Windows: the former SDK launcher returned child-process
policy bit 0. The first job experiment retained CREATE_NO_WINDOW and
the native child returned 0xC0000142; real Node also failed before readiness.
The tested job path uses DETACHED_PROCESS with all standard handles
explicitly supplied, retaining the one-process limit and no-child policy.
Tests require a normal child creation positive control, actual descendant
creation denial, and job-close termination of a still-suspended child while
the issuer's original process handle remains open. Closing a job can report
exit code zero; process signaling before issuer Drop, without ResumeThread,
is the termination evidence, not an invented nonzero exit-code requirement.
A job and child-process policy do not by themselves constitute an OS sandbox.

Next integration contract, pending actual distinct-account SCM proof:

- The independent authority owns a protected uniquely named job and local
  first-instance pipe. The fixed SCM issuer receives only temporary job
  assignment access and the exact pipe client rights. Reject existing
  objects, untrusted owners, broad grants, and unavailable kernel state.
- Authenticate the SCM connector before handoff. The issuer creates the
  fixed SDK image suspended with creation-time job membership and explicit
  handle inheritance. Authority pins the exact live process and primary
  thread using the issuer-attested creation identities and kernel relation.
  Only the authority may receive the narrowly scoped resume right on that
  child's primary thread; no context, memory, or handle-duplication grants.
- After verification, revoke the issuer's job-assignment ACE, acknowledge
  the handoff, require the issuer to close all original endpoint, job and
  process/thread handles, and require actual issuer-process termination
  before the authority resumes the child. Never resume on a timeout,
  service-status label alone or an unsigned client assertion. The existing
  same-token live-issuer channel is not this ownership-transfer state.
- The authority retains exclusive job custody and server endpoint; a
  running client must be denied reopening the job or issuer, creating
  descendants, modifying protected state, or obtaining foreign object
  handles. On failed handoff the child remains suspended and job closure
  terminates it. Require explicit real crash/cleanup tests for both owners.
- Only then connect the existing admitted-volume journal and exact real
  SDK read/mutation/cancellation/recovery plan; legacy prerequisite remains
  mandatory until equivalent or stronger end-to-end proof exists.

References:
<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute>,
<https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects>,
<https://learn.microsoft.com/en-us/windows/win32/procthread/thread-security-and-access-rights>,
<https://learn.microsoft.com/en-us/windows/win32/api/jobapi/nf-jobapi-isprocessinjob>,
<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessidofthread>.
The distinct-account lifecycle and NTFS integration remain unproven.

#### Windows authority-owned job handoff (nonrelease; hosted verdict pending)

The next bounded SCM fixture preserves the original distinct-principal pin
and denial checks, then adds a second fixed, never-resumed child. The
verified authority creates a unique protected job and retains full custody;
the verified issuer can open only `JOB_OBJECT_ASSIGN_PROCESS`. Both roles
use protected, noninheritable events with exact role-specific access and
reject existing named objects. The authority verifies the exact kernel
owner, protected DACL and ACE inventory before using its job and after
revoking the assignment ACE. The issuer independently requires access
failure for every other job right and for a new assignment open after
revocation. Creation-time job membership and child policy are mandatory;
the issuer checks mitigation on its original handle because Microsoft
requires PROCESS_QUERY_INFORMATION, which the observer is not granted.

The issuer transfers only the fixed suspended fixture's lifecycle: it
closes its creation and assignment handles, acknowledges, cleans up the
original proof child and exits voluntarily. The authority retains both
process pins, verifies actual issuer termination and the still-live second
child's job membership, then closes its job and requires the child to exit.
There is no resume, IPC filesystem grant or arbitrary launch interface.
The test harness checks the second rendezvous record's protected custody
and both terminal service codes; external STOP on the success path is no
longer sufficient. Existing negative controls and legacy storage issuer
privilege prerequisite remain mandatory. The pinned dependency version
is unchanged; the additional Windows API features support this nonshipping
binary. Local same-token controls are not distinct-account acceptance.
The hosted job marker `T011_WINDOWS_SCM_JOB_HANDOFF_PASS_NONRELEASE` was
observed for candidate `f87781ecab3804b1b54f3cae92abf08e19636074`, Windows
Native Security job 140847030543. The legacy issuer prerequisite still
failed later in storage acceptance, so this is not a release verdict.

The next proof replaces file-only handoff acceptance with a one-shot,
first-instance local inbound named pipe. The authority verifies the exact
protected descriptor; the issuer receives write-data, read-control and
synchronize rights only, never generic write or instance creation. The
issuer verifies the descriptor from its own endpoint and requests only
SecurityIdentification. The authority verifies the actual connector PID
against the retained issuer process and the kernel-observed client SID
after each bounded read. The canonical frame must equal the audit record,
and the existing job membership, revocation, issuer exit and termination
checks still apply. Both transports share the existing deadline and
cancel/drain primitives. The marker
`T011_WINDOWS_SCM_AUTHENTICATED_HANDOFF_PASS_NONRELEASE` remains pending
actual hosted execution. Local positive and negative controls are not
cross-account proof; the connector PID alone does not attest a delegated
writer. No production authority or resume is granted. A real SDK channel,
independently pinned thread/resume, issuer and authority crash controls,
and admitted NTFS journal remain required.

References: <https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights>,
<https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient>,
<https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex>.

#### SCM authenticated handoff failure evidence (nonrelease)

Hosted Windows job 140989889988 for `7598232b784432a9aa008061416d9770e070ae94`
failed at `E_SCM_DISTINCT_OBSERVER_PROOF_FAILED` before native storage.
Service stderr was not captured by the hosted controller. The fixture now
preserves fixed, bounded SCM service-specific failure phases without changing
success codes 8 and 10 or any authorization check. Observer codes 9 and
20–36 cover initial verification, job, pipe creation/descriptor, readiness,
connection, header, connector, token, SID, body, frame, child, revocation,
release, issuer exit, cleanup and terminal checks. Issuer codes 11 and
40–48 cover initial verification, start, child, record, pipe open,
descriptor, write, revocation wait, release and cleanup. The controller emits
only allowlisted failure codes for stopped services; unavailable issuer
status cannot mask the primary observer failure. The actual cross-account
failure remains unresolved; no change to SCM privileges or pipe rights.
The primary-thread candidate is conserved separately until this gate passes.

#### SCM client open-rights correction (nonrelease; hosted verdict pending)

Hosted Native Security job 140995347278 for `5ec4ded1e919771b6a5654d26317366b1b9211b6`
reported issuer phase 43 (open) and observer phase 23 (await frame).
The previous local full-owner test did not exercise the restricted client
ACE. A real NPFS fixture with only the client ACE reproduces the former
`CreateFileW` access denial. Adding exactly `FILE_READ_ATTRIBUTES` to the
requested access and matching role ACE enables the complete authenticated
frame transfer. `CreateFileW` can implicitly request this metadata access;
no generic write, append/instance-creation, data-read, attribute-write,
ACL-write or owner-write grant is added. The existing exact descriptor,
connector, token, job and exit checks remain mandatory.

The local regression control checks the exact old access request and ACE,
then the corrected pair. An initial negative assumption about requesting
FILE_APPEND_DATA on the client endpoint was disproved by NPFS: that request
can succeed without authorizing creation of another server instance. The
replacement control exercises the actual CreateNamedPipeW operation with
room for two instances and without FIRST_PIPE_INSTANCE on the second open;
it must return ERROR_ACCESS_DENIED. Other forbidden open rights (data read,
attribute/EA write, WRITE_DAC, WRITE_OWNER) must also be denied. These are
local kernel controls, not independent SCM account acceptance. The same
hosted authenticated handoff marker and all legacy gates remain required.

References: <https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights>,
<https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-open-modes>.

#### Windows primary-thread pin (nonrelease; hosted verdict pending)

The authenticated handoff is versioned as `JDC2` and requires the creation
identity of the exact primary thread retained by the issuer. A thread ID
is only a locator. The authority pins the actual thread with
`THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` for the job-bound child
only, and checks kernel thread ID, owning process ID, creation time and
liveness against the retained process object. A stale stamp must fail.
The original SCM child still denies even this read-only thread open;
context, termination, resume, full query, token, descriptor mutation and
other thread-control rights remain denied. The job-bound child's process
and thread must remain live after actual issuer exit and both signal when
the authority closes the last job handle. A terminated thread cannot
satisfy its live stamp. No resume is authorized in this experiment.

`T011_WINDOWS_SCM_PRIMARY_THREAD_PIN_PASS_NONRELEASE` requires the actual
hosted proof; local kernel controls and canonical frame tests alone do
not establish a cross-account result. The later fixed-child resume proof
must preserve these negative controls for the non-resumable scenario.

References: <https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadtimes>,
<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessidofthread>,
<https://learn.microsoft.com/en-us/windows/win32/procthread/thread-security-and-access-rights>.

#### Windows controlled fixed-child resume (nonrelease; hosted verdict pending)

Hosted Windows job 141019533625 at `3a70d4f4f31bd6f3818a9938f73fc065c5fba220`
accepted the authenticated handoff and primary-thread pin. The later legacy
storage issuer prerequisite still failed; no storage or release acceptance.

The next disposable proof retains the original observer-only scenario (8/10
terminal service codes, resume denied, last-job-close termination) and runs
a second fixed resume scenario (12/14 codes) under the same two independently
verified SCM roles with separate record and kernel object names. Only the
second fixed job child grants the authority thread QUERY_LIMITED_INFORMATION,
SYNCHRONIZE and SUSPEND_RESUME at creation. The original child and the
observer-only job child retain their prior DACLs. All other negative process,
thread and job controls, authenticated handoff, revocation and issuer
termination checks remain mandatory. No generic launcher or host privilege
change is introduced. The authority checks that the issuer cannot satisfy
the clean-exit gate while live, then requires actual signaled issuer exit
with code zero and the expected stopped SCM service-specific result before
any resume, revalidates job membership and the exact primary thread,
opens the minimal resume handle and requires ResumeThread to return one.
The fixed child must independently verify the restricted issuer identity
and exit with code 17, both process and thread signaled. No data root or
SDK channel is granted. A failed proof retains fail-closed cleanup.
The two scenarios have distinct mandatory terminal codes and the controller
checks custody of both pairs of audit records. New observer failure phases
37/38 distinguish resume and child exit. The hosted marker
`T011_WINDOWS_SCM_CONTROLLED_RESUME_PASS_NONRELEASE` is pending. Actual SDK
read/mutation, authenticated request writer and crash controls remain open.

#### Windows fixed real JDC SDK read after controlled resume (nonrelease)

Hosted Windows job 141027146188 at `05e90a7166638af8cc79f4c21667a20433a3ac9e`
accepted the controlled-resume marker; legacy storage still failed later.
The third mandatory SCM scenario uses separate names, audit records and
terminal service codes 16/18, preserving observer-only 8/10 and resume
12/14. The issuer creates only the administrator-staged fixed Node image
and fixed SDK script with a job-bound restricted child, with a dedicated
config/temp directory and no inherited channel or arbitrary image argument.
The controller stages the built JDC runtime and locked dependencies,
checks every staged entry for reparse points, exact role DACL and trusted
owner, and hashes the Node executable, package manifest and support scripts.
This is not a signed distribution inventory or general installed bootstrap.

Before resume the authority retains the fixed test-owned sentinel file
from its protected directory, and the actual issuer must be denied opening
that file (ERROR_ACCESS_DENIED, not a sharing violation). Following the
same authenticated handoff, assignment revocation, clean issuer exit,
SCM terminal result and thread/job checks, the Node child connects to a
fresh authority-owned local duplex pipe. The existing native peer mask
0x0012019B excludes instance creation; local actual Node exchange and
second CreateNamedPipeW denial were demonstrated. No generic-write ACE.
The authority checks the retained child, thread, job and kernel-observed
connector/SID after the exact read request, rejects extra input, and fences
one read of the retained regular single-link object and bounded disclosure
with a one-use policy ticket. All I/O shares an eight-second deadline.
Only the exact test bytes are eligible for disclosure. The actual JDC
managed adapter and official SDK must return these bytes, and the child
must exit 19, with both process/thread signaled. The current authority
does not equate connector PID and SID alone with nondelegable writer
identity; the creation-time protected process/thread/job constraints and
independent hosted adversarial acceptance remain necessary.

Local integration requires the actual locked built runtime and explicitly
selected Node, and checks a separate same-SID connector against the wrong
retained process pin (no file response). The existing native job now runs
that ignored-by-default integration explicitly and requires exactly one
passing test before SCM. New hosted marker:
`T011_WINDOWS_SCM_REAL_JDC_MANAGED_READ_PASS_NONRELEASE`.
Phases 39 and 50–57 distinguish SDK staging/connection/challenge/request/
connector/token/frame/file/response. Hosted distinct-account read acceptance
has passed (Windows job 141050855702, candidate ae5a8487). No grant to
shipping code, durable root/epoch policy, NTFS mutation or recovery proof
follows from that read verdict. Linux remains independently blocked.

#### Windows fresh SDK journaled mutation and cancellation transport (nonrelease)

Hosted Windows job 141050855702 for `ae5a8487d6c28c1ae025eb364ac9edf06a92ff51`
accepted the third fixed real-SDK read scenario, including the previous
SCM custody and controlled resume checks. The legacy storage issuer
privilege check still failed later. Linux connect EACCES remains open.

The next local nonrelease integration reuses the existing journaled native
mutation engine, fixed SDK mutation plan and bounded named-pipe I/O. A fresh
Node connector uses one persistent duplex instance, with the same limited
client access mask 0x0012019B as the accepted SCM read (SYSTEM full,
OWNER RIGHTS read-control, current non-SYSTEM test SID limited). No
generic-write ACE, inherited channel or reconnect on unknown outcome.
The local test retains the actual child process, authenticates the
readiness byte and each request read against the connector and observed SID,
and checks the existing publication gate. Five real committed operations
produce REWRITE-LOST with journal sequence 5; the final acknowledgment
is intentionally lost. The wrong retained process control leaves the
journal unchanged and creates no managed files.

The fresh cancellation scenario uses two limited local channels, the
same MCP request cancellation and actual native staged-publication fence.
The authenticated cancellation byte must be observed before the authority
disconnects the mutation channel. The journal is rejected, the stage and
target are absent, outside bytes are unchanged, the reopened journal
rejects replay, and the authenticated completion channel confirms the
verdict. Both real-runtime tests are explicit mandatory cases in the
existing native-security workflow, before the SCM and hosted storage
acceptance; no previous gate is removed. These are same-token local
fixtures, not cross-SCM writer provenance, whole-volume admission,
shipping broker authority, or power-loss recovery. The next integration
must reuse the admitted-volume checks and journal under the independently
verified SCM authority and retain the full negative controls.

#### SCM admitted NTFS SDK mutation and cancellation (nonrelease; hosted acceptance observed)

Hosted Windows job 141057723543 at `0d2fead3a0c354dc73a0be3519022de471086c32`
accepted both fresh local SDK mutation/cancellation markers and the distinct
SCM real read. The legacy issuer prerequisite still failed; Linux EACCES
is unchanged. The new feature `scm-storage-proof` is opt-in for the CI-only
SCM proof binary; default non-test builds exclude the mutation engine and
journal. Existing versions and locked dependencies are reused.

The shared fixed request executor is now fallible rather than dependent on
test assertions. It authenticates every frame and repeats custody at the
publication fence, records terminal SQLite state before acknowledgment,
and checks exact file bytes. The separate cancellation executor requires
the actual authenticated cancellation byte, private staging, no publication,
terminal rejected journal and stage removal. Missing cancellation evidence fails the proof; the cancellation scenario never publishes. A post-commit verification failure never acknowledges success or authorizes replay.
Local SDK tests exercise both shared executors with default and opt-in builds.

A second existing hosted VHD-controller invocation provisions a fresh
128 MiB non-system NTFS VHD and verifies its backing identity immediately
before assigning root custody to the restricted SCM authority. The fixed
administrator-created manifest remains read-only for the two roles; native
admission reuses VerifiedVolume and the existing SQLite schema. Mutation
mode (60/61) provisions a fresh journal, executes five fixed mutations with
the last acknowledgment intentionally lost, reopens the admitted journal
and rejects replay. Cancellation mode (62/63) requires the previous state,
authenticates the cancellation and checks sequence six/rejected plus replay
denial and unchanged final bytes. No client-provided native path is decoded.
The authority checks the protected job, child and thread before each
publication; the actual issuer must receive ERROR_ACCESS_DENIED for
direct journal read/write and root write before the child is issued.

The hosted controller requires both stopped services to be deleted before
detaching the VHD, retains the volume on uncertain cleanup, and checks
separate ordinary principals cannot read or mutate either final file or
journal. Each rewrite has a readable auxiliary positive control. Actual
cross-volume hardlink errors and SHA-256 checks of final, journal and
outside bytes remain mandatory. Existing SCM and legacy storage gates
are unchanged and still required. The initial integration's pre-push
rejected feature builds inside the native artifact matrix. The opt-in
build and VHD execution now run in a separate mandatory, artifact-free
Windows job in the same Native Security workflow, with pinned source and
toolchain, no cache, job outputs, dependencies, permission override or
failure suppression. The existing artifact producer and its feature
prohibition remain intact. The dedicated artifact policy requires the
exact job inventory and commands and rejects early-success bypasses.
New verdicts:
`T011_WINDOWS_SCM_ADMITTED_SDK_MUTATIONS_PASS_NONRELEASE`,
`T011_WINDOWS_SCM_ADMITTED_SDK_CANCEL_REPLAY_PASS_NONRELEASE`,
`T011_WINDOWS_SCM_ADMITTED_OUTSIDE_INTEGRITY_PASS_NONRELEASE`.
All three were emitted by successful hosted job 141084882677, run
46179258756, at `173e9e4f4a6a7fbb10d1e7ec251f8555005870e2`.
The Windows matrix job 141084882982 passed the volume, journal and dedicated
role observations before failing the obsolete issuer privilege prerequisite.
The subsequent candidate keeps the mandatory real topology, journal,
synthetic peer and three dedicated-token tests in that matrix, checks their
fixed verdicts and exit status, and retains the legacy preflight for explicit
legacy invocations. Actual distinct-principal issuance remains mandatory in
the separate SCM job; no extra privileges are added to satisfy the old model.
The new combined workflow still requires hosted validation. No shipping grant,
durable production root/epoch administration, arbitrary request parser,
power-loss recovery, or full nondelegable-writer proof is claimed.

#### Windows request cancellation at the native publication fence (nonrelease)

The local same-token SDK fixture now exercises actual MCP cancellation after
native staging. Windows libuv duplicates the inherited standard descriptor
when opening a pipe and does not close that original descriptor when the
socket is destroyed. A timeout is therefore not evidence of peer closure.
The forwarded MCP abort sends an explicit cancellation frame through the
issuer-connected channel; the native service requires that exact frame,
disconnects its endpoint, and verifies that publication is no longer
admissible while the issued process remains alive.

The proof requires the rejected journal sequence and digest, absent destination
and stage, unchanged outside sentinel, rejected replay after reopening the
journal, and no SDK resubmission. Its terminal synchronization uses a separate
test-only channel with native peer verification. The positive Windows SDK
paths also check the pipe state at the publication fence; this observation
does not make later disconnection atomic with a filesystem rename.

The local cancellation and positive inherited-channel cases are mandatory
native CI checks. This evidence does not establish distinct-principal SCM
custody, hosted NTFS acceptance, or release readiness.

#### Linux request cancellation at the native publication fence (nonrelease)

An actual local SDK cancellation after staging (not process termination) is
now exercised with the issued process kept alive until the native service
reports a terminal journal verdict. Process liveness alone was insufficient:
the original test path could commit after the SDK closed its request socket.
The Linux SDK mutation fixture now requires an idle, live request connection
at the publication fence, rejecting EOF, half-close, unexpected pending data
or a socket observation error. The actual staged cancellation must record
Rejected with the expected sequence/digest, remove the stage, preserve the
outside sentinel, and leave no destination object or retry. This is one
commit-time observation, not an asynchronous revocation acknowledgement or a
promise that a disconnect after commit admission can undo a kernel rename.
The regular six-request SDK plan and the local cancellation case are separate
mandatory CI checks before admitted-mount acceptance. The hosted harness also
requires a fresh root-issued SDK child on the same admitted journal, advancing
sequence 10 to a rejected sequence 11 without altering final.txt or the outside
sentinel. On candidate `64c869ac82f9ae437dfbe265cb12f386111f0935`, GitHub
Actions run 45902743027, Linux job 140192174194, completed successfully and
emitted `T011_STORAGE_LINUX_DOMAIN_PASS_NONRELEASE`, including the root-issued
SDK cancellation and distinct-peer rejection markers. This is hosted fixture
evidence, not production acceptance. Windows job 140192173828 failed during
positive NTFS admission before the first journaled mutation. Windows
cancellation/authority claims remain independently gated.

Follow-up candidate `ed3deaa1c6cac3d126aa3925f04668ac6ac26932` (run
45906663715) identified `FindFirstVolumeMountPointW` returning Win32 error 5
under the actual dedicated service account. Do not grant storage management
privileges to the service and do not interpret that error as an empty volume.
The experimental replacement enumerates local volume GUIDs and obtains each
volume's complete DOS access-path inventory using `FindFirstVolumeW`,
`FindNextVolumeW` and `GetVolumePathNamesForVolumeNameW`. See Microsoft Learn:
<https://learn.microsoft.com/en-us/windows/win32/fileio/displaying-volume-paths>.
The admitted volume must occur exactly once with only its expected drive root;
no other volume may list a mount below that root. Unknown, incomplete or
malformed inventories deny admission. This is an observation under the trusted
issuer's namespace/topology assumption, not a globally atomic mount-manager
transaction. The hosted experiment must prove the actual dedicated-token
positive and both incoming and outgoing mount negatives with unchanged
journal bytes, exact denial reasons, and successful readmission after removal.
No real mount transition is performed on a developer workstation.

Candidate `6b21c83d0ce143149a3ad9c4b18bbef3a9a38473`, hosted native run
45918855692, Windows job 140244473887, emitted
`T011_WINDOWS_ADMITTED_JOURNALED_MUTATIONS_PASS_NONRELEASE` under the dedicated
service account. The following active-owner mount transition failed, and
cleanup masked the primary failure with alias-removal/VHD-state errors.
Linux native job 140244474082 passed. The Windows test issuer now uses the
Storage provider's partition access-path cmdlets, checks exact GUID and path
ownership before removal, confirms absence and rejects unknown reparse points.
It retains the primary failure independently of cleanup, and never detaches
or recursively removes an unverified topology. This fixture correction is
not evidence that either hosted mount transition has passed yet.

#### Linux post-exec SDK process custody (technical decision, nonrelease)

The native Rust client's non-dumpable state cannot be assumed to survive
exec of Node. Yama scope 1 alone does not deny every ptrace READ-mode check.
Candidate `4e034f25bc02caf2bbbbd1c7c0367e84c41b0a6b`, native run
45931757252, Linux job 140285739378, failed the same-UID inspector with
`E_PEER_SDK_INSPECTION_NOT_DENIED` despite the target profile being enforced.
AppArmor's kernel tracee check can be skipped for an unconfined tracer.
The profile is retained as defense in depth, not the process custody boundary.

The selected replacement experiment creates a fresh user namespace in a
single-threaded root fixture process before dropping credentials. Its
privileged parent pins that namespace, checks root ownership and its exact
parent namespace through nsfs ioctls, and writes only the one-ID UID and
GID maps. The child clears supplementary groups, sets all real/effective/
saved IDs to the dedicated account, sets no-new-privileges, and execs the
root-owned byte-verified Node image without an intermediate shell. A private
socketpair synchronizes namespace creation, mapping, Node readiness and
release. The issuer verifies the namespace identity and maps, actual Node
image, credential fields, empty capabilities and enforced AppArmor label
before attesting the live pidfd. No UID 0 mapping is introduced.
The Node fixture cannot request broker I/O before the issuer releases it.

A separate lightweight kernel experiment with ordinary Node processes
verified all five inspection denials against the root-created namespace,
with positive READ controls against an ordinary same-UID/GID process.
That experiment does not substitute for the hosted SDK acceptance.
Candidate `fb041f669427cf33cbcfe82fd1e94fcdef0db078` subsequently passed
the actual hosted Linux native job 140296781765 (run 45935227835), including
the mandatory protected SDK read, journaled mutations and staged cancellation
gates, and emitted `T011_STORAGE_LINUX_DOMAIN_PASS_NONRELEASE`. The Windows
job 140296781554 passed local SDK cancellation, separate-process handoff and
admitted NTFS mutations, but failed the old distinct issuer prerequisite.
This is scoped nonrelease evidence, not production acceptance.
References: Linux kernel `security/commoncap.c` and
`security/apparmor/task.c`, user_namespaces(7), ioctl_nsfs(2).

A real, explicitly unconfined second process under the dedicated client
UID/GID must pass procfs READ-mode controls against a live ordinary same-UID process, then receive
only EACCES/EPERM for the issued Node executable link, descriptor link,
maps/mem opens and pidfd_getfd. Missing objects, exited processes and
unsupported syscalls fail the test. No protected bytes are read or printed
by the negative probe. Keep the target pidfd alive, observe its enforced
label before and after inspection, and only then attest. Require this
verdict for SDK read, journaled mutations and cancellation, retaining
existing legitimate operation, same-UID/foreign-peer and outside-byte
controls. No global Yama/sysctl changes. Remove only the unique profile
after preventing new fixture image launches and establishing that the
dedicated UID has no remaining processes; otherwise retain the fixture
and fail the disposable job. Never load this profile on developer hosts.

This is an experiment for the Ubuntu hosted target, not a claim of portable
production MAC availability, protection from a trusted administrator, all
possible process inspection interfaces, signal denial, or mutable client
state integrity. Actual hosted profile enforcement and negative/positive
controls are required before calling the experiment successful. Unsupported
hosts must deny rather than use a weaker runtime. References:
<https://manpages.ubuntu.com/manpages/noble/man5/apparmor.d.5.html>,
<https://manpages.ubuntu.com/manpages/noble/man8/apparmor_parser.8.html>,
<https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html>.

#### Linux SDK state custody (nonrelease, hosted verdict pending)

The issued SDK previously used a writable host directory shared by processes
of the dedicated client UID. Process inspection denial alone does not
protect that directory. The root fixture now creates a fresh mount namespace,
makes propagation recursively private, and mounts a bounded tmpfs (16 MiB,
4096 inodes, nosuid/nodev/noexec) at the root-owned empty state mountpoint
before entering the root-created user namespace and dropping credentials.
The issuer pins the mount namespace and checks its owning user namespace.
The actual SDK must exclusively create a fixed, non-secret state canary before
readiness. The issuer checks the real filesystem type, device, owner, mode,
mount flags, file identity and exact bytes, then repeats the checks after
a separate unconfined same-UID process attempts read/write opens through
both the host path and the SDK's procfs root. The ordinary same-UID control
must still traverse its target's procfs root. No request is attested until
these checks pass. Read, mutations and staged cancellation each require a
fresh private state verdict; the host state must remain empty and unmounted
afterward. Cleanup refuses recursive deletion through a visible state mount.

Hosted job 141084882865 (run 46179258756, `173e9e4f4a6a7fbb10d1e7ec251f8555005870e2`)
passed state and post-exec custody but failed the actual pathname connection
with E_NATIVE_READ_CONNECT_EACCES after E_NATIVE_SOCKET_PATH_ACCESS_OK.
AppArmor pathname socket mediation can reject a disconnected mount path
when the listener and connecting process occupy different mount namespaces
(Linux security/apparmor/af_unix.c and path.c). The exact audit cause was
not captured; this is a testable causal hypothesis, not a confirmed diagnosis.
The candidate instead starts each disposable authority in a fresh private
root-owned mount namespace. The issuer verifies the actual authority peer
credentials, pins its kernel SO_PEERPIDFD, and passes its exact mount namespace
FD over the existing private readiness socket. The launcher verifies the
namespace type and owner, joins it before mounting the private state and
creating the separate user namespace, and closes the namespace FD before exec.
The issuer checks namespace equality, live authority, and all existing
post-exec and same-UID controls before attestation. All three scenarios require
T011_LINUX_SDK_SHARED_AUTHORITY_MOUNT_PASS_NONRELEASE. No AppArmor relaxation,
abstract-socket fallback, extra client privileges or host-state access is used.
This only isolates ephemeral fixture client state. It does not establish
durable policy custody, prevent denial-of-service signals, or authorize
production deployment. The actual hosted kernel acceptance remains mandatory.

The disposable Windows token observations are isolated in a private
`cfg(test)` child module. The SCM observer retains its no-output contract;
fixture outputs are fixed verdict markers only, not SID, session or privilege
inventories. Neither an issuer preflight nor a marker grants launch authority.

### Mandatory decision experiment

The **next non-shipping functional increment**, under a recorded technical
decision for its issuer/principal model, is an official SDK MCP session under a
*real* issued managed-client process, with one broker-held regular-file read
and exact output bytes. Its negative controls must independently demonstrate:

- A different same-interactive-user launcher cannot request protected
  activation, reuse an issued client, or duplicate its held channel.
- A separate process under the *managed-client* OS principal cannot reuse
  the issuer-attested origin or delegate a socket/pipe.
- Stale, replayed or revoked requests yield typed denial without leaking
  response bytes; service unavailable yields typed unavailability.
- Symlink/junction, final-component rename, preexisting hard-link alias and
  concurrent namespace changes never read or alter outside-object bytes.
- An unmodified legacy host retains documented public MCP compatibility but
  **cannot** receive a privileged native read by merely copying metadata
  or launch configuration.

Test both Windows and Linux real kernel principals, not mocks. Verify actual
attack setup, before/after outside bytes and signed package provenance.
Do **not** create another speculative SDK identity test or promote a
user-invocable privileged launcher. A positive response is release-blocked
until the complete #139/#148/#124 criteria, review and production packaging
are independently satisfied.

**Review questions requiring explicit sign-off:** Which supported hosts may
enter managed mode and by what authorized installation action? What precisely
authenticates the original host *before* issuing it a protected process? Who
owns each OS principal and protected policy source? What is the product
contract for legacy hosts with configured `allowedDirectories`? Which
privileges, IPC rights and filesystem boundaries are reviewed on both OSs?
What exact revocation and rollback evidence is required?

## 6. Acceptance sequence and review decision record

1. The technical director must decide supported storage/volume/mount models,
   service/client principals, IPC custody, anti-rollback mechanism and the
   exact object-origin invariant; record concrete approval or rejection and
   independently executed acceptance evidence.
2. Preserve the original hard-link and namespace-swap RED evidence. On real
   disposable Linux, prove an actual `jdc-authority` server serves one valid
   bounded read, rejects a foreign client, stale/replayed/revoked operations,
   symlink, final-component swap and hard-link alias, and verifies exact
   outside-sentinel bytes. Attack setup must itself be confirmed.
3. Verify restart, cancellation and concurrent revoke versus read. No
   response after acknowledged revocation; no leaked handles or plaintext
   on failed requests. The test must exercise the actual compiled broker.
4. Repeat corresponding proofs on real Windows under an actual service
   identity. Do not infer Windows parity from Linux or from a service-token
   observer that performs no filesystem operation.
5. Only then propose a *separate reviewed* production integration covering
   the canonical handler callgraph and in-memory document processors, with
   official MCP SDK tests on independently extracted Windows/Linux packages.
   Preserve all existing T008-T010 semantics and tool error contracts.
6. Require exact-head mandatory CI, native acceptance, CodeQL, governance,
   installers and independently checked postmerge `main`. Never bypass the
   existing production isolation gate to make research code reachable.

**Open technical decisions:** Which operator owns immutable roots? Which
filesystems and external aliases are permitted? What OS-protected monotonic
state survives rollback/reinstall? How is the actual interactive-user MCP
launched as a verified client without granting access to another same-UID/SID
process? How are transferred descriptors excluded? How are previously sent
bytes distinguished from revocation-acknowledged future sends? What evidence
proves Windows named-pipe parity?

**Disposition:** BOUNDED NONSHIPPING EXPERIMENT AUTHORIZED BY TECHNICAL
DIRECTOR; EXACT-HOST EVIDENCE REQUIRED; NO PRODUCTION IMPLEMENTATION OR
RELEASE PERMISSION. The current `main` continues deny-only for the native
authority; #124, #139 and #148 remain P0. `releaseEligible:false` and
production NO-GO remain.

## Process-exit recovery increment (NONRELEASE)

Candidate base `2a5235089a3aff0bd77fdcaed3697edd5f86488d` was published
after the standard pre-push (818 passed, 19 skipped, no failures).
Recovery is kept local while that exact candidate runs hosted acceptance.

The protected experimental journal uses an explicit v3 schema, never
silently migrates v2 or reinitializes an existing database. An admitted
exclusive owner checks the reserved stage is absent before committing a
new intent; the bounded witness is persisted exactly once before entering
native rename. It records the source and destination names, native object
identities, and SHA-256 of bounded contents, not the payload itself.
Reconciliation under a fresh owner compares actual retained-root observations
against both pre- and post-publication states; no user-supplied outcome,
renumbered retry or re-execution is accepted. Only an exact matching private
stage can be removed; missing or altered evidence keeps the intent pending.
Normal Linux owner destruction explicitly unlocks flock so a transient
inherited open-file description does not block a later cooperating owner.

Local process-termination evidence on both platforms covers create,
append, rewrite and rename before and after publication (eight cases per
platform), consumed sequence rejection, subsequent successful work, exact
outside bytes, unknown stage including hard-link alias, corrupted witness,
and altered published bytes. Linux native library: 40 passed, 10 ignored;
Windows native library: 69 passed, 14 ignored; journal: 7 passed on each.
Strict Clippy passed including Windows SCM feature compilation. The focused
T011 Node suite passed 222 tests with its required isolation preloader.
The extra ignored case on each OS is now explicitly mandatory in the existing
privileged storage harness: two actual child process exits, pending journal
and replay denial, native reconciliation and subsequent append, then a fresh
outside-sentinel hash comparison. Hosted execution remains unverified.
The initial concurrent Linux reopen failure was reproduced deterministically
with a duplicated descriptor and corrected before the successful full suite.

Follow-up: eliminate the pre-arm orphan window without trusting a
reserved filename. Linux journaled writes use O_TMPFILE and retain the
unnamed inode until the exact witness is durable; linkat of the kernel's
own /proc/self/fd descriptor requires no new capability. Windows atomically
creates its exclusive NTFS stage with FILE_DELETE_ON_CLOSE, then clears
that state using FileDispositionInformationEx on the retained handle only
after the witness is durable. Both compare the full stamp again before
retention. A real subprocess exits before and after arming; both platforms
observe no remaining stage, a pending journal, rejected reconciliation,
consumed sequence denial and a successful next write. Linux 42 native
tests passed, including a separate tmpfs early-exit check; Windows 70
native tests passed, including strict SCM-feature Clippy. The existing
mandatory hosted admitted-storage test now includes all four boundaries
(unarmed, armed, staged, published); hosted results remain unverified.

Startup integration: a fresh exclusive JournaledDomain transitions into
a ReadyDomain only after reconciliation. The SCM admitted-storage adapter
and Linux hosted SDK service perform this transition before opening their
IPC listeners. The four-boundary hosted recovery case now exercises the
same startup transition. A local regression confirms pending intent is
reconciled before any new operation, while an unexplained stage blocks
readiness, preserves bytes and releases the failed owner's lock. Native
Linux: 43 passed, 10 ignored; Windows: 71 passed, 14 ignored; Windows
SCM binary: 17 passed, 1 ignored; strict Clippy on both and SCM feature.
This is still the fixed nonshipping service admission path; it is not an
installed production bootstrap or a public MCP recovery command.

Limitations: unknown preexisting stages remain fail closed, even with
an unarmed intent; no automatic deletion of an unidentified object,
reset or operator-granted outcome is authorized. Unsupported anonymous staging or retention
operations cannot grant publication. Independent protected-volume
acceptance, durable identity/anti-rollback across power loss, and review
of the recovery lifecycle remain release gates. This change cannot close
#148 or #139/#124 by itself.

## Managed write intent (nonrelease)

The managed MCP dispatcher no longer translates an omitted write mode into
rewrite. Omission maps to create-only intent; explicit rewrite and append
remain distinct, and the fixed native SDK proof carries separate wire tags.
Inherited or accessor-supplied modes are rejected. The existing journaled
native Create collision test preserves existing bytes; the SDK plan exercises
creation, explicit append/rewrite, move, cancellation and lost acknowledgement.
This conservative managed-mode contract rejects existing empty files too;
legacy empty-file compatibility is not established for production activation.
Windows local: 222 focused T011 Node tests passed (one platform skip), 72 native
library tests passed, five real SDK/native cases passed, and strict Clippy
passed with and without the SCM feature. Linux and exact-head hosted evidence
remain pending. No production broker authorization or general request decoder
is introduced by this change.

## Native-required MCP request boundary

The native-required routing decision is taken before operational runtime
initialization, UI-origin handling, remote metadata attribution, argument logs
and telemetry. This includes startup-enrolled managed operations, the restrictive
`--require-native-authority` startup switch and the presence of the caller's
`jdc.nativeAuthorityRequired` metadata key (its value never grants access).
The managed handlers retain their existing bounded result/cancellation contracts;
unsupported operations deny without reaching a legacy handler. Only sanitized
operation names and outcomes enter history; unknown names use a fixed label.
No protected request arguments, contents or arbitrary metadata are recorded by
the legacy tool-call path. Ordinary user-owned MCP behavior is unchanged.

This is a request-dispatch boundary, not a separate OS process, a proof of
startup/import-time isolation, or authorization to connect the official tunnel
to a broker. The next origin proof must connect the already packaged official
host to an issuer-attested native client while retaining the existing
same-principal, descriptor-custody, and outside-object negative controls.
The native authority remains unavailable by default; #139/#148/#124 are open.

## Official tunnel transport composition (nonrelease)

The fixed read adapter used by the issued native SDK proof is now reusable
with the official MCP transports. A local acceptance test exercises the
SHA-256-verified Windows tunnel-client v0.0.19 dev proxy, the SDK Streamable
HTTP client/server, real JDC dispatch and a disposable synthetic OS IPC
endpoint. It asserts exact returned bytes, denial of external paths,
unsupported pagination, shell and writes, zero IPC connections for denials
and exactly one connection for the authorized fixture path. The proxy has
an isolated environment and temporary working directory; no real key, live
provider or installed service is used. The existing in-memory/native SDK
acceptance retains the same fixed adapter and failure diagnostics.

The Windows local native proof also runs the official tunnel through the
same reusable adapter, with the existing SdkRead Rust implementation instead
of the synthetic endpoint. The issuer launches a separate tracked process;
the native server checks its live process and SID after an actual request,
reads the pre-opened disposable regular file under PolicyFence, then sends
the exact bytes. An intentionally wrong expected process is denied at the
connector check. The original SCM fixture and its child-process restriction
remain unchanged. The local proxy test is explicitly executed in the Windows
native CI job, with the verified pinned archive; both distribution matrix
targets execute the synthetic transport regression.

The local backend now uses the standard HTTPS mutual TLS transport instead
of plaintext HTTP. The pinned official client uses its documented CA_BUNDLE
and channel-qualified client-cert/client-key options. Node TLS validates the
chain and client authentication, then requires the exact fixture certificate
fingerprint before constructing the MCP server. Disposable OpenSSL-generated
certificates cover a missing client certificate, a different certificate
signed by the same CA, and the expected certificate. Both rejection cases
must occur before JDC dispatch or native IPC, and the existing authorized
fixed-object read and wrong-connector rejection still run through real Rust.
No TLS checks are disabled. All credentials are temporary test material.

This proves local native fixed-object transport, certificate authentication
at the HTTPS backend, and kernel connector checks, not original-host
authorization, protected SCM admission of the tunnel, general retained-root
reads or Linux native-tunnel equivalence. The dev proxy ingress is still
unprotected loopback; the local fixture generates and controls both keys
under the same test principal. A holder of the expected private key can
authenticate, so the mTLS result alone is not an OS origin or custody proof.
Do not reuse this fixture as a production route. The protected SCM client
cannot spawn subprocesses; the actual official host must be separately
issued and authenticated, without relaxing that mitigation. No production
HTTP listener or authority grant is introduced.

## Separately issued official host acceptance (Linux, nonrelease)

The next hosted gate joins the already approved native isolated-volume and
root-issued Node proof with the actual pinned official client `run` command,
rather than its unauthenticated development proxy ingress. The disposable
administrator stages the verified image and generates independent TLS
credentials. The service manager creates the distinct tunnel principal,
loads the host key with `LoadCredential=`, and isolates its mount namespace
and health socket. Its exact root-owned image is confined by AppArmor before
execution. The root issuer stages the server key only in the issued Node's
private tmpfs; Node does not launch the tunnel process.

The upstream wire-compatible control-plane fixture observes an authenticated
poll but holds commands until the live service image, principal, AppArmor
label, private credential contents and inaccessible outside namespace have
been checked. Independent same-SDK-UID, same-host-UID and foreign-UID
processes must fail to read the source or loaded host key and to authenticate
using copied configuration. A valid wrong client certificate is rejected
before dispatch. Native direct and same-SDK-UID impostor requests must still
deny. The real JDC dispatcher rejects outside and shell requests; the only
native operation returns the exact retained-root sentinel through the
official client and correlated provider response. The existing outside-byte
checks and descriptor-delegation regression remain mandatory.

The acceptance runs only on the explicitly authorized disposable Ubuntu
runner; no service or credential is installed on the developer's machine.
Root, the trusted test administrator and kernel compromise are outside this
fixture's adversary model. The new gate is not yet hosted evidence, Windows
protected-host equivalence, a general root policy or a production activation.
The previous local same-principal TLS fixture remains a transport control.

## Managed HTTPS runtime composition

The compiled runtime now owns the pinned mutual-TLS ingress and SDK
Streamable HTTP connection lifecycle in `src/security/managed-mcp-http.ts`.
The existing Linux and Windows hosted official-host acceptance uses this
same transport implementation. The read-only acceptance instrumentation
continues observing the exact response completion without making protected
bytes available to runtime telemetry.

`createManagedMcpHttpsEndpoint` composes a single startup-enrolled authority
with the pinned host certificate and CA. Empty authority composition denies;
the endpoint does not automatically listen. Only the authenticated IPv4
loopback peer with the exact enrolled certificate reaches `/mcp`. Request
metadata cannot install a native operation. Each HTTP request gets a fresh
SDK transport, but the same mutation dispatcher retains its in-flight and
uncertain-result gate. A new request cannot repeat an uncertain mutation.
Recreating or restarting an authority still requires native journal
recovery; the process-local latch is not a durable authority record.

Certificate possession alone is not OS process authentication. The
protected launcher must independently establish process and key custody,
native IPC admission, policy binding and the installed service lifecycle.
The endpoint is not automatically activated by the current installer or
normal CLI; the production release gate is unchanged.

The issued-channel client now lives in `src/security/issued-native-channel.ts`.
It consumes the native one-shot C/R/A-length/read and C/mutation/A-or-D
protocols, bounds bytes and deadlines, rejects malformed/truncated replies
and retains exact UTF-8 bytes. A disconnect without an acknowledgement
cannot become a confirmed denial or cause automatic replay. The existing
protected read and ordinary fresh-channel mutation acceptance uses this
same implementation; persistent Windows sessions and cancellation sentinels
retain their distinct nonrelease proof adapters.

`createIssuedManagedMcpHttpsEndpoint` joins the TLS transport and these
native operations using startup-owned connection factories, not request
paths as endpoint names. The integration test uses actual OS streams and
the official SDK HTTP transport to confirm a mutation, observe a missing
acknowledgement and refuse resubmission, and read the enrolled object.
The peer in this test is synthetic; kernel peer authentication and
durable recovery are independently enforced by the native issuer/broker.
The read wire still binds a single enrolled object and the mutation wire
supports the bounded managed text namespace only. Production startup and
installer integration remain required.

## Official primitive references

- [Linux Unix-domain peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html)
- [Linux anchored path resolution](https://man7.org/linux/man-pages/man2/openat2.2.html)
- [Windows named-pipe client impersonation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient)
- [Windows named-pipe access control](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- [Windows process token and access control](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [Windows DuplicateHandle API](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [Windows OpenProcess API](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess)
- [Windows owner of a new object](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object)
- [Windows standard access rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights)
- [Windows process creation and explicit handle inheritance](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-processes)
- [Windows hard links and junctions](https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions)
- [Windows CreateProcessAsUserW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [MCP TypeScript SDK v1 client transport](https://ts.sdk.modelcontextprotocol.io/client.html)
