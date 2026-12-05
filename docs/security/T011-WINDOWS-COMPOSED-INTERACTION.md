# Windows composed interaction acceptance (nonrelease)

The protected launcher accepts a single exact selection from a separately provisioned operator account. The worker is a verified limited interactive token in the selected session. The restricted host is a separate SCM virtual account; the independently issued TLS client is pinned. The general MCP server is not an action authority.

## Readiness and termination

The native operator admission protocol sends the bounded RDO1 selection, then A/B admission receipt. In the protected production path, a worker bootstrap ACK and authenticated host R (actual TLS bind) must both occur before the launcher emits R on the retained operator pipe. The operator re-attests the SCM process, replies C, and receives D after the launcher checks the current identity and liveness. Only then may requests enter the native relay. Any timeout, invalid receipt, disconnect or revocation before readiness retires the grant. A returned readiness verdict is not a guarantee of future liveness.

Explicit SCM STOP can complete successfully only before dispatching the next request. A prior failure is not rewritten by a later stop. In-flight uncertainty remains an error and is never replayed. All owned resources must be retired independently of the primary result.

## Local acceptance

Use the locked Rust 1.91.1 native builds, locked .NET fixture/worker publish, and the existing Node build. Run the following from an elevated console in the already active interactive session, not session zero:

`powershell.exe -NoProfile -File test/security/t011-windows-interaction-host-acceptance.ps1 -LocalComposedFixture`

The explicit local fixture uses the production launcher and host binaries in the disposable protected candidate directory. It creates one temporary standard operator account with an in-memory random password, one fixed WinForms window and ephemeral test PKI. Its proof-only executable reads the administrator-staged selection under an exact ACL and uses the same production operator request implementation. The general console operator continues to require interactive confirmation. No permanent account is enabled.

Select the fixture window, not its button. The actual SDK checks the exact two-tool catalog, rejects absent/unpinned client certificates, inspects the selected PID and invokes only the named fixture button. Success requires both the applied response and the WinForms click witness, terminal SCM status, listener closure and cleanup. A missing foreground selection or an ineligible token is a failure, not a skip.

The proof-only binary and fixtures are not production artifacts. The acceptance does not provision the shipping installer, configure persistent credentials, enable a managed ingress, or authorize a release.

## Dedicated CI lab (infrastructure prerequisite)

The reusable workflow `.github/workflows/t011-composed-interaction-lab.yml` runs only from a separate private repository with an explicit manual dispatch. Pin the reusable workflow itself to an independently reviewed full commit SHA. Pass the reviewed RDC source SHA in `source_sha`. Configure the caller's `rdc-interactive-lab` environment with required independent reviewers, prohibit self-approval, and restrict deployment branches. These settings must be verified in the private caller; the public workflow cannot establish them itself.

Allocate a single-use Windows x64 VM, with a fresh eligible interactive session (UAC enabled and OS-provided limited token), Git/OpenSSL, Rustup and standard .NET prerequisites. Register a one-job ephemeral runner scoped only to the private lab repository, with the `rdc-disposable-ui-lab` label. Start it interactively in the disposable desktop, not as a session-zero service. Do not connect a personal computer, shared persistent runner or production credentials. Destroy the VM and its temporary registration after the job, including on cancellation. The workflow does not provision the VM or establish the caller environment.

The fixture uses ordinary WinForms activation and requires the real foreground HWND. A dedicated uncontended desktop is intended to remove interference from unrelated applications; if Windows does not activate it, the job fails. Unattended activation must be demonstrated by a real lab execution before claiming support. Existing hosted-runner graphical acceptance remains mandatory and unchanged; no release gate consumes these results automatically.

No dedicated lab has been provisioned or executed as of this change.
