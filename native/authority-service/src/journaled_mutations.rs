//! Nonshipping, process-exit-scoped integration of the native engines and
//! existing SQLite journal. Fixture paths are NOT admitted authority.
//! Exclusive native-domain ownership must also fence any trusted reconciler.
//! The admitted Linux path retains an administrator policy lease.
//! No shipping runtime caller or power-loss guarantee.
#[cfg(target_os = "linux")]
use crate::linux_managed_mutations::Domain;
use crate::managed_mutation_contract::{
    valid_name, MutationError, Operation, RecoveryWitness, MAX_BYTES,
};
use crate::managed_policy::{ManagedPolicy, Operation as Grant};
#[cfg(windows)]
use crate::windows_managed_mutations::Domain;
use jdc_authority_store::mutation_journal::Snapshot;
use jdc_authority_store::mutation_journal::{Journal, Outcome, Phase};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

// Fixed acceptance schema; no runtime policy provisioning API.
fn provision_fixture_journal(
    conn: &rusqlite::Connection,
    domain: [u8; 32],
) -> rusqlite::Result<()> {
    Journal::provision_empty(conn, domain).map_err(|_| rusqlite::Error::InvalidQuery)
}

fn request_digest(
    domain: [u8; 32],
    epoch: u64,
    sequence: u64,
    op: &Operation<'_>,
) -> Result<[u8; 32], MutationError> {
    let (tag, name, data, destination) = match op {
        Operation::Create { name, bytes } => (1u8, *name, *bytes, None),
        Operation::Append { name, bytes } => (2, *name, *bytes, None),
        Operation::Rewrite { name, bytes } => (3, *name, *bytes, None),
        Operation::Rename { from, to } => (4, *from, &[][..], Some(*to)),
    };
    if domain == [0; 32]
        || epoch == 0
        || sequence == 0
        || !valid_name(name)
        || data.len() > MAX_BYTES
        || destination.is_some_and(|name| !valid_name(name))
    {
        return Err(MutationError::Denied);
    }
    let mut h = Sha256::new();
    h.update(b"JDC managed mutation fixture v1\0");
    h.update(domain);
    h.update(epoch.to_be_bytes());
    h.update(sequence.to_be_bytes());
    h.update([tag]);
    // Length framing prevents ambiguity; never log content or store it in SQL.
    let mut field = |bytes: &[u8]| {
        h.update((bytes.len() as u32).to_be_bytes());
        h.update(bytes);
    };
    field(name.as_bytes());
    field(data);
    field(destination.unwrap_or("").as_bytes());
    Ok(h.finalize().into())
}

// A bound native owner retains policy data and the administrator lease. Test-only constructors cannot grant IPC
// authority. The existing authenticated transport remains a separate gate.
struct BoundMutationPolicy {
    policy: ManagedPolicy,
    root_ref: String,
    epoch: u64,
    digest: [u8; 32],
    #[cfg(target_os = "linux")]
    _lease: Option<crate::linux_epoch_anchor::AdminPolicyLease>,
    #[cfg(windows)]
    _windows_lease: Option<crate::windows_scm_policy_source::ManagedPolicyLease>,
}

impl BoundMutationPolicy {
    #[cfg(any(test, all(windows, feature = "scm-storage-proof")))]
    fn from_snapshot(
        snapshot: &jdc_authority_store::policy_bytes::VerifiedPolicy,
        root_ref: &str,
    ) -> Result<Self, MutationError> {
        let policy = ManagedPolicy::decode(snapshot.bytes()).map_err(|_| MutationError::Denied)?;
        if !policy
            .roots()
            .iter()
            .any(|root| root.root_ref() == root_ref)
        {
            return Err(MutationError::Denied);
        }
        Ok(Self {
            policy,
            root_ref: root_ref.to_owned(),
            epoch: snapshot.epoch(),
            digest: *snapshot.digest(),
            #[cfg(target_os = "linux")]
            _lease: None,
            #[cfg(windows)]
            _windows_lease: None,
        })
    }

    #[cfg(all(target_os = "linux", test))]
    fn from_admin_lease(
        lease: crate::linux_epoch_anchor::AdminPolicyLease,
        root_ref: &str,
    ) -> Result<Self, MutationError> {
        let mut bound = Self::from_snapshot(lease.snapshot(), root_ref)?;
        bound._lease = Some(lease);
        Ok(bound)
    }

    #[cfg(all(windows, feature = "scm-storage-proof"))]
    fn from_windows_lease(
        lease: crate::windows_scm_policy_source::ManagedPolicyLease,
        root_ref: &str,
    ) -> Result<Self, MutationError> {
        let mut bound = Self::from_snapshot(lease.snapshot(), root_ref)?;
        bound._windows_lease = Some(lease);
        Ok(bound)
    }

    #[cfg(all(windows, feature = "scm-storage-proof"))]
    fn validate_volume(&self, path: &Path, held: &std::fs::File) -> Result<(), MutationError> {
        let root = self
            .policy
            .roots()
            .iter()
            .find(|root| root.root_ref() == self.root_ref)
            .ok_or(MutationError::Denied)?;
        if Path::new(root.absolute_path()) != path || !self.permits_any_mutation(held) {
            return Err(MutationError::Denied);
        }
        Ok(())
    }

    fn permits(&self, root: &std::fs::File, grant: Grant) -> bool {
        self.policy
            .permits(&self.root_ref, root, grant)
            .is_ok_and(|allowed| allowed)
    }

    #[cfg(any(test, all(windows, feature = "scm-storage-proof")))]
    fn permits_any_mutation(&self, root: &std::fs::File) -> bool {
        [Grant::Create, Grant::Append, Grant::Rewrite, Grant::Rename]
            .into_iter()
            .any(|grant| self.permits(root, grant))
    }

    #[cfg(any(test, all(windows, feature = "scm-storage-proof")))]
    fn prepare_journal(
        &self,
        journal: &mut Journal,
        root: &std::fs::File,
    ) -> Result<u64, MutationError> {
        if !self.permits_any_mutation(root) {
            return Err(MutationError::Denied);
        }
        let observed = journal
            .snapshot()
            .map_err(|_| MutationError::RecoveryRequired)?;
        // Only the original generation may reconcile an unresolved native
        // operation. Never advance or reset uncertain state.
        if observed.phase != Phase::Pending {
            journal
                .bind_generation(self.epoch, self.digest)
                .map_err(|_| MutationError::Denied)?;
        }
        let observed = journal
            .snapshot()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if !self.matches(&observed) {
            return Err(MutationError::RecoveryRequired);
        }
        Ok(self.epoch)
    }

    fn matches(&self, snapshot: &Snapshot) -> bool {
        snapshot.policy_bound && snapshot.epoch == self.epoch && snapshot.digest == self.digest
    }
}

fn mutation_grant(op: &Operation<'_>) -> Grant {
    match op {
        Operation::Create { .. } => Grant::Create,
        Operation::Append { .. } => Grant::Append,
        Operation::Rewrite { .. } => Grant::Rewrite,
        Operation::Rename { .. } => Grant::Rename,
    }
}

#[cfg(test)]
fn open_policy_fixture_root(root: &Path) -> Result<std::fs::File, MutationError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        options
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(root).map_err(|_| MutationError::Denied)
}

struct State {
    journal: Journal,
    uncertain: bool,
}
struct JournaledDomain {
    // Rust drops fields in declaration order. Keep the native owner lock
    // until the SQLite connection has closed.
    state: Mutex<State>,
    native: Domain,
    #[cfg(target_os = "linux")]
    admitted_mount: Option<crate::linux_managed_mount::VerifiedMount>,
    #[cfg(windows)]
    admitted_volume: Option<crate::windows_managed_volume::VerifiedVolume>,
    domain: [u8; 32],
    epoch: u64,
    binding: Option<BoundMutationPolicy>,
}

// A serving owner can only be constructed by the startup transition.
// The raw owner is retained privately for diagnostic and fault-injection tests.
struct ReadyDomain(JournaledDomain);

impl std::ops::Deref for ReadyDomain {
    type Target = JournaledDomain;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Internal response only; read bytes are borrowed inside the policy fence.
#[derive(Debug, PartialEq, Eq)]
enum DomainReply<'a> {
    Read(&'a [u8]),
    Committed,
    Denied,
}

impl ReadyDomain {
    /// A session owner must attest the complete request before dispatch and
    /// retain its live peer gate until the terminal response is consumed.
    /// No caller can provide a root, generation, sequence or native handle.
    fn serve_request(
        &self,
        payload: &[u8],
        live: impl Fn() -> bool,
        reply: impl for<'a> FnOnce(DomainReply<'a>) -> Result<(), crate::IdentityDenied>,
    ) -> Result<(), crate::IdentityDenied> {
        use crate::IdentityDenied;
        if self.binding.is_none() || !live() {
            return Err(IdentityDenied);
        }
        {
            let state = self.state.lock().map_err(|_| IdentityDenied)?;
            let snapshot = state.journal.snapshot().map_err(|_| IdentityDenied)?;
            if state.uncertain
                || snapshot.phase == Phase::Pending
                || !self.matches_generation(&snapshot)
            {
                return Err(IdentityDenied);
            }
        }
        if payload.first() == Some(&5) {
            let reply = std::cell::RefCell::new(Some(reply));
            return serve_domain_read(
                self,
                payload,
                |bytes| {
                    if !live() {
                        return Err(IdentityDenied);
                    }
                    reply.borrow_mut().take().ok_or(IdentityDenied)?(DomainReply::Read(bytes))
                },
                || {
                    if !live() {
                        return Err(IdentityDenied);
                    }
                    reply.borrow_mut().take().ok_or(IdentityDenied)?(DomainReply::Denied)
                },
            );
        }
        let response = match self.execute_domain_mutation(payload, &live) {
            Ok(()) => DomainReply::Committed,
            Err(MutationError::Denied | MutationError::Collision) => DomainReply::Denied,
            Err(MutationError::RecoveryRequired) => return Err(IdentityDenied),
        };
        if !live() {
            return Err(IdentityDenied);
        }
        reply(response)
    }

    #[cfg(target_os = "linux")]
    fn serve_unix_request(
        &self,
        mut socket: std::os::unix::net::UnixStream,
        expected_peer: crate::peer_policy::KernelPeer,
        custody: impl Fn(&std::os::unix::net::UnixStream) -> bool,
    ) -> Result<(), crate::IdentityDenied> {
        use crate::{
            linux_message_origin::{enable_writer_credentials, receive_attested_frame},
            linux_peer::observe_kernel_peer,
            IdentityDenied,
        };
        use std::{io::Write, time::Duration};
        // The session's issuer owns the process pin; the socket connector
        // and per-fragment writer must both match that independently issued peer.
        if !custody(&socket) || observe_kernel_peer(&socket)? != expected_peer {
            return Err(IdentityDenied);
        }
        enable_writer_credentials(&socket)?;
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| IdentityDenied)?;
        socket.write_all(b"C").map_err(|_| IdentityDenied)?;
        let payload = receive_attested_frame(
            &socket,
            expected_peer,
            MAX_BYTES + 8192,
            Duration::from_secs(5),
        )?;
        let live = || custody(&socket) && observe_kernel_peer(&socket) == Ok(expected_peer);
        self.serve_request(&payload, live, |response| match response {
            DomainReply::Read(bytes) => crate::linux_read_disclosure::disclose_bounded(
                &socket,
                bytes,
                Duration::from_secs(3),
            ),
            DomainReply::Committed => (&socket).write_all(b"A").map_err(|_| IdentityDenied),
            DomainReply::Denied => (&socket).write_all(b"D").map_err(|_| IdentityDenied),
        })
        // The owned socket is dropped on every terminal result, including
        // failed attestation and ambiguous mutation outcomes. No retry.
    }

    #[cfg(windows)]
    fn serve_pipe_request(
        &self,
        pipe: &crate::windows_mutation_pipe::MutationPipe,
        child: std::os::windows::io::BorrowedHandle<'_>,
        sid: &[u8],
        custody: impl Fn() -> bool,
    ) -> Result<(), crate::IdentityDenied> {
        use crate::IdentityDenied;
        let live = || custody() && pipe.commit_allowed(child, sid);
        if !custody() {
            return Err(IdentityDenied);
        }
        pipe.challenge(child)?;
        let payload = pipe.receive(
            child,
            sid,
            MAX_BYTES + 8192,
            std::time::Duration::from_secs(5),
        )?;
        self.serve_request(&payload, live, |response| match response {
            DomainReply::Read(bytes) => pipe.reply_read(child, sid, bytes),
            DomainReply::Committed => pipe.reply(child, sid, b'A'),
            DomainReply::Denied => pipe.reply(child, sid, b'D'),
        })
    }
}

fn unbound_epoch(journal: &Journal) -> Result<u64, MutationError> {
    let state = journal
        .snapshot()
        .map_err(|_| MutationError::RecoveryRequired)?;
    if state.policy_bound {
        return Err(MutationError::Denied);
    }
    Ok(state.epoch)
}

impl JournaledDomain {
    #[cfg(test)]
    fn open_fixture(root: &Path, db: &Path, domain: [u8; 32]) -> Result<Self, MutationError> {
        Self::open_fixture_inner(root, db, domain, None)
    }

    #[cfg(test)]
    fn open_policy_fixture(
        root: &Path,
        db: &Path,
        domain: [u8; 32],
        binding: BoundMutationPolicy,
    ) -> Result<Self, MutationError> {
        Self::open_fixture_inner(root, db, domain, Some(binding))
    }

    #[cfg(test)]
    fn open_fixture_inner(
        root: &Path,
        db: &Path,
        domain: [u8; 32],
        binding: Option<BoundMutationPolicy>,
    ) -> Result<Self, MutationError> {
        // Acquire the real native exclusive instance lock before reading
        // protected state. Fixtures do not establish production custody.
        let held = open_policy_fixture_root(root)?;
        let retained = held.try_clone().map_err(|_| MutationError::Denied)?;
        let open_state = || {
            let mut journal =
                Journal::open_existing(db, domain).map_err(|_| MutationError::RecoveryRequired)?;
            let epoch = match &binding {
                Some(policy) => policy.prepare_journal(&mut journal, &retained)?,
                None => unbound_epoch(&journal)?,
            };
            Ok((epoch, (journal, epoch)))
        };
        let (native, (journal, epoch)) = Domain::new_fixture_with(held, open_state)?;
        Ok(Self {
            native,
            #[cfg(target_os = "linux")]
            admitted_mount: None,
            #[cfg(windows)]
            admitted_volume: None,
            domain,
            epoch,
            binding,
            state: Mutex::new(State {
                journal,
                uncertain: false,
            }),
        })
    }

    #[cfg(target_os = "linux")]
    fn open_verified_linux(path: &Path, domain: [u8; 32]) -> Result<Self, MutationError> {
        Self::open_verified_linux_bound(path, domain, "0123456789abcdef0123456789abcdef")
    }

    #[cfg(target_os = "linux")]
    fn open_verified_linux_bound(
        path: &Path,
        domain: [u8; 32],
        root_ref: &str,
    ) -> Result<Self, MutationError> {
        let lease =
            crate::linux_epoch_anchor::acquire_admin_policy().map_err(|_| MutationError::Denied)?;
        let binding = BoundMutationPolicy::from_admin_lease(lease, root_ref)?;
        let root = binding
            .policy
            .roots()
            .iter()
            .find(|root| root.root_ref() == root_ref)
            .ok_or(MutationError::Denied)?;
        if Path::new(root.absolute_path()) != path {
            return Err(MutationError::Denied);
        }
        Self::open_verified_linux_inner(path, domain, binding)
    }

    #[cfg(target_os = "linux")]
    fn open_verified_linux_inner(
        path: &Path,
        domain: [u8; 32],
        binding: BoundMutationPolicy,
    ) -> Result<Self, MutationError> {
        use crate::linux_managed_mount::VerifiedMount;
        let mount = VerifiedMount::open(path)?;
        let held = mount.root_handle()?;
        let retained = held.try_clone().map_err(|_| MutationError::Denied)?;
        let (native, (journal, epoch)) = Domain::new_fixture_with(held, || {
            let db = mount.journal_path()?;
            let mut journal =
                Journal::open_existing(&db, domain).map_err(|_| MutationError::RecoveryRequired)?;
            let epoch = binding.prepare_journal(&mut journal, &retained)?;
            mount.revalidate()?;
            Ok((epoch, (journal, epoch)))
        })?;
        Ok(Self {
            native,
            admitted_mount: Some(mount),
            domain,
            epoch,
            binding: Some(binding),
            state: Mutex::new(State {
                journal,
                uncertain: false,
            }),
        })
    }

    #[cfg(all(windows, test))]
    fn open_verified_windows(
        drive: &str,
        guid: &str,
        service: &str,
        owner: &str,
        domain: [u8; 32],
    ) -> Result<Self, MutationError> {
        Self::open_verified_windows_inner(drive, guid, service, owner, domain, None)
    }

    #[cfg(windows)]
    fn open_verified_windows_inner(
        drive: &str,
        guid: &str,
        service: &str,
        owner: &str,
        domain: [u8; 32],
        binding: Option<BoundMutationPolicy>,
    ) -> Result<Self, MutationError> {
        use crate::windows_managed_volume::VerifiedVolume;
        let volume = VerifiedVolume::open(drive, guid, service, owner)?;
        let held = volume.root_handle()?;
        let retained = held.try_clone().map_err(|_| MutationError::Denied)?;
        #[cfg(feature = "scm-storage-proof")]
        if let Some(policy) = &binding {
            policy.validate_volume(Path::new(guid), &retained)?;
        }
        let (native, (journal, epoch)) = Domain::new_fixture_with(held, || {
            let db = volume.journal_path()?;
            let mut journal = Journal::open_existing(&db, domain).map_err(|_| {
                eprintln!("T011_WINDOWS_DOMAIN_ADMISSION_DENIED check=journal-open");
                MutationError::RecoveryRequired
            })?;
            let epoch = match &binding {
                Some(policy) => policy.prepare_journal(&mut journal, &retained)?,
                None => unbound_epoch(&journal)?,
            };
            volume.revalidate()?;
            Ok((epoch, (journal, epoch)))
        })?;
        Ok(Self {
            native,
            admitted_volume: Some(volume),
            domain,
            epoch,
            binding,
            state: Mutex::new(State {
                journal,
                uncertain: false,
            }),
        })
    }

    #[cfg(windows)]
    fn snapshot(&self) -> Result<Snapshot, crate::IdentityDenied> {
        self.state
            .lock()
            .map_err(|_| crate::IdentityDenied)?
            .journal
            .snapshot()
            .map_err(|_| crate::IdentityDenied)
    }

    // Trusted service startup consumes the fresh owner. No IPC listener or
    // client can receive a usable owner until recovery has succeeded. Failure
    // drops the owner and releases custody without resetting protected state.
    fn into_ready(self) -> Result<ReadyDomain, MutationError> {
        self.recover_pending()?;
        Ok(ReadyDomain(self))
    }

    // Deliberate recovery on a fresh exclusive owner, never an implicit retry.
    // Ambiguous evidence or a topology change leaves the journal pending.
    fn recover_pending(&self) -> Result<(), MutationError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if state.uncertain {
            return Err(MutationError::RecoveryRequired);
        }
        let result = (|| {
            self.revalidate_recovery_domain()?;
            let snapshot = state
                .journal
                .snapshot()
                .map_err(|_| MutationError::RecoveryRequired)?;
            if snapshot.epoch != self.epoch || !self.matches_generation(&snapshot) {
                return Err(MutationError::RecoveryRequired);
            }
            if snapshot.phase != Phase::Pending {
                return self.native.require_clear_stage();
            }
            let evidence = state
                .journal
                .pending_recovery()
                .map_err(|_| MutationError::RecoveryRequired)?
                .ok_or(MutationError::RecoveryRequired)?;
            let outcome = self.native.recover(&evidence)?;
            self.revalidate_recovery_domain()?;
            state
                .journal
                .finish(
                    snapshot.epoch,
                    snapshot.sequence,
                    snapshot.request_digest,
                    outcome,
                )
                .map_err(|_| MutationError::RecoveryRequired)
        })();
        if result.is_err() {
            state.uncertain = true;
        }
        result
    }

    fn matches_generation(&self, snapshot: &Snapshot) -> bool {
        match &self.binding {
            Some(policy) => policy.matches(snapshot),
            None => !snapshot.policy_bound,
        }
    }

    fn revalidate_recovery_domain(&self) -> Result<(), MutationError> {
        #[cfg(target_os = "linux")]
        if let Some(mount) = &self.admitted_mount {
            mount.revalidate()?;
        }
        #[cfg(windows)]
        if let Some(volume) = &self.admitted_volume {
            volume.revalidate()?;
        }
        Ok(())
    }

    /// The trusted serving owner retains the policy lease and journal lock
    /// through bounded disclosure. No new root, client identity or epoch is
    /// established here. The caller must authenticate the live IPC peer and
    /// supply a bounded disclosure callback; this is not a public read API.
    fn disclose_read(
        &self,
        epoch: u64,
        name: &str,
        cancelled: &AtomicBool,
        disclose: impl FnOnce(&[u8]) -> Result<(), MutationError>,
    ) -> Result<(), MutationError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if state.uncertain {
            return Err(MutationError::RecoveryRequired);
        }
        if self.revalidate_recovery_domain().is_err() {
            state.uncertain = true;
            return Err(MutationError::RecoveryRequired);
        }
        let snapshot = state
            .journal
            .snapshot()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if snapshot.phase == Phase::Pending
            || snapshot.epoch != self.epoch
            || !self.matches_generation(&snapshot)
        {
            return Err(MutationError::RecoveryRequired);
        }
        let binding = self.binding.as_ref().ok_or(MutationError::Denied)?;
        if epoch != self.epoch
            || !valid_name(name)
            || cancelled.load(Ordering::Acquire)
            || !binding.permits(self.native.retained_root(), Grant::ReadRegular)
        {
            return Err(MutationError::Denied);
        }
        self.native.require_clear_stage()?;
        let ticket = self.native.issue()?;
        self.native.disclose_regular(&ticket, name, |bytes| {
            if self.revalidate_recovery_domain().is_err() {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
            if cancelled.load(Ordering::Acquire)
                || !binding.permits(self.native.retained_root(), Grant::ReadRegular)
            {
                return Err(MutationError::Denied);
            }
            disclose(bytes)
        })
    }

    // A single fixture owner serializes journal and engine as one logical
    // operation. No public path to native mutation bypasses this wrapper.
    // The unjournaled engines remain separate test-only component fixtures.
    fn execute(
        &self,
        epoch: u64,
        sequence: u64,
        op: Operation<'_>,
        cancelled: &AtomicBool,
        before_commit: impl FnOnce(),
        after_native: impl FnOnce(),
    ) -> Result<(), MutationError> {
        self.execute_inner(
            epoch,
            Some(sequence),
            op,
            cancelled,
            before_commit,
            after_native,
        )
    }

    // A previously authenticated transport supplies only the request bytes
    // and a live-peer publication gate. The client cannot supply the journal
    // sequence, epoch, root or native operation capability.
    fn execute_domain_mutation(
        &self,
        payload: &[u8],
        can_commit: impl Fn() -> bool,
    ) -> Result<(), MutationError> {
        if self.binding.is_none() || !can_commit() {
            return Err(MutationError::Denied);
        }
        let op = decode_domain_mutation_request(payload).ok_or(MutationError::Denied)?;
        let cancelled = AtomicBool::new(false);
        self.execute_inner(
            self.epoch,
            None,
            op,
            &cancelled,
            || {
                if !can_commit() {
                    cancelled.store(true, Ordering::Release);
                }
            },
            || {},
        )
    }

    fn execute_inner(
        &self,
        epoch: u64,
        requested_sequence: Option<u64>,
        op: Operation<'_>,
        cancelled: &AtomicBool,
        before_commit: impl FnOnce(),
        after_native: impl FnOnce(),
    ) -> Result<(), MutationError> {
        // Preserve the explicit-sequence fixture's preflight validation.
        if let Some(sequence) = requested_sequence {
            request_digest(self.domain, epoch, sequence, &op)?;
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if state.uncertain {
            return Err(MutationError::RecoveryRequired);
        }
        #[cfg(target_os = "linux")]
        if let Some(mount) = &self.admitted_mount {
            if mount.revalidate().is_err() {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
        }
        #[cfg(windows)]
        if let Some(volume) = &self.admitted_volume {
            if volume.revalidate().is_err() {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
        }
        let snapshot = match state.journal.snapshot() {
            Ok(s) => s,
            Err(_) => {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
        };
        if snapshot.phase == Phase::Pending
            || snapshot.epoch != self.epoch
            || !self.matches_generation(&snapshot)
        {
            return Err(MutationError::RecoveryRequired);
        }
        let sequence = snapshot
            .sequence
            .checked_add(1)
            .ok_or(MutationError::RecoveryRequired)?;
        if epoch != self.epoch
            || requested_sequence.is_some_and(|requested| requested != sequence)
            || cancelled.load(Ordering::Acquire)
            || self.binding.as_ref().is_some_and(|policy| {
                !policy.permits(self.native.retained_root(), mutation_grant(&op))
            })
        {
            return Err(MutationError::Denied);
        }
        let digest = request_digest(self.domain, epoch, sequence, &op)?;
        let ticket = self.native.issue()?;
        // No native staging or mutation before the committed journal intent.
        self.native.require_clear_stage()?;
        let started = match &self.binding {
            Some(policy) => {
                state
                    .journal
                    .begin_bound_recoverable(epoch, policy.digest, sequence, digest)
            }
            None => state.journal.begin_recoverable(epoch, sequence, digest),
        };
        if started.is_err() {
            state.uncertain = true;
            return Err(MutationError::RecoveryRequired);
        }
        let mut arm = |witness: &RecoveryWitness| {
            state
                .journal
                .arm_recovery(epoch, sequence, digest, &witness.encode())
                .map_err(|_| MutationError::RecoveryRequired)
        };
        let result =
            self.native
                .execute_recorded(&ticket, op, cancelled, before_commit, Some(&mut arm));
        // Test-only process-exit fault boundary. A panic poisons the owner
        // mutex and leaves the pending row for external reconciliation.
        after_native();
        #[cfg(target_os = "linux")]
        if let Some(mount) = &self.admitted_mount {
            if mount.revalidate().is_err() {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
        }
        #[cfg(windows)]
        if let Some(volume) = &self.admitted_volume {
            if volume.revalidate().is_err() {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
        }
        let outcome = match result {
            Ok(()) => Outcome::Committed,
            Err(MutationError::Denied | MutationError::Collision) => Outcome::Rejected,
            Err(MutationError::RecoveryRequired) => {
                state.uncertain = true;
                return Err(MutationError::RecoveryRequired);
            }
        };
        // Committed here means the native operation completed under the
        // fixture's process-termination model, not Windows volume power-loss
        // durability. No response precedes terminal persistence.
        if state
            .journal
            .finish(epoch, sequence, digest, outcome)
            .is_err()
        {
            state.uncertain = true;
            return Err(MutationError::RecoveryRequired);
        }
        result
    }
}

// Version 1 read request: tag 5, version 1, big-endian path length,
// exact UTF-8 logical path. This decodes data, never establishes authority.
fn decode_domain_read_request(payload: &[u8]) -> Option<&str> {
    if payload.get(..2)? != [5, 1] {
        return None;
    }
    let length = u32::from_be_bytes(payload.get(2..6)?.try_into().ok()?) as usize;
    let path = payload.get(6..)?;
    if path.len() != length || length > 264 {
        return None;
    }
    decode_managed_text_name(path)
}

fn decode_managed_text_name(path: &[u8]) -> Option<&str> {
    let name = std::str::from_utf8(path).ok()?.strip_prefix("/managed/")?;
    if !valid_name(name)
        || !name.as_bytes().first()?.is_ascii_alphanumeric()
        || !name.ends_with(".txt")
    {
        return None;
    }
    Some(name)
}

// Existing mutation wire: tag 1/2/3/4 and two length-prefixed fields.
// The outer transport has already bounded and attested the complete frame.
fn decode_domain_mutation_request(payload: &[u8]) -> Option<Operation<'_>> {
    fn field(input: &[u8], limit: usize) -> Option<(&[u8], &[u8])> {
        let len = u32::from_be_bytes(input.get(..4)?.try_into().ok()?) as usize;
        if len > limit {
            return None;
        }
        let tail = input.get(4..)?;
        Some((tail.get(..len)?, tail.get(len..)?))
    }
    let (&tag, rest) = payload.split_first()?;
    let (path, rest) = field(rest, 264)?;
    let name = decode_managed_text_name(path)?;
    let (second, trailing) = field(rest, if tag == 3 { 264 } else { MAX_BYTES })?;
    if !trailing.is_empty() {
        return None;
    }
    if tag == 3 {
        return Some(Operation::Rename {
            from: name,
            to: decode_managed_text_name(second)?,
        });
    }
    std::str::from_utf8(second).ok()?;
    match tag {
        1 => Some(Operation::Rewrite {
            name,
            bytes: second,
        }),
        2 => Some(Operation::Append {
            name,
            bytes: second,
        }),
        4 => Some(Operation::Create {
            name,
            bytes: second,
        }),
        _ => None,
    }
}

// The transport owns the authenticated peer and bounded send. Never return
// the bytes to the caller after releasing the domain's policy/journal fence.
fn serve_domain_read(
    domain: &JournaledDomain,
    payload: &[u8],
    send: impl FnOnce(&[u8]) -> Result<(), crate::IdentityDenied>,
    deny: impl FnOnce() -> Result<(), crate::IdentityDenied>,
) -> Result<(), crate::IdentityDenied> {
    let Some(name) = decode_domain_read_request(payload) else {
        return deny();
    };
    let mut started = false;
    let result = domain.disclose_read(domain.epoch, name, &AtomicBool::new(false), |bytes| {
        started = true;
        send(bytes).map_err(|_| MutationError::Denied)
    });
    match result {
        Ok(()) => Ok(()),
        Err(MutationError::Denied) if !started => deny(),
        // Never append a denial to a possibly partial disclosure.
        Err(_) => Err(crate::IdentityDenied),
    }
}

// Fixed, nonshipping request plan shared by the local SDK regression and
// the independently admitted SCM fixture. Never decode a caller's path
// into a native mutation capability.
#[cfg(windows)]
fn serve_fresh_sdk_mutations(
    domain: &ReadyDomain,
    root: &Path,
    pipe: &crate::windows_mutation_pipe::MutationPipe,
    child: std::os::windows::io::BorrowedHandle<'_>,
    sid: &[u8],
    custody: impl Fn() -> bool,
) -> Result<(), crate::IdentityDenied> {
    use crate::IdentityDenied;
    use std::{fs, time::Duration};

    let snapshot = || domain.snapshot();
    let initial = snapshot()?;
    if initial.epoch != domain.epoch
        || initial.phase == Phase::Pending
        || ["report.txt", "final.txt", "ungranted.txt"]
            .iter()
            .any(|name| !matches!(root.join(name).try_exists(), Ok(false)))
    {
        return Err(IdentityDenied);
    }
    for (index, (expected, operation)) in fixed_sdk_mutation_plan().into_iter().enumerate() {
        if !custody() {
            return Err(IdentityDenied);
        }
        pipe.challenge(child)?;
        let observed = pipe.receive(child, sid, 4096, Duration::from_secs(5))?;
        if observed != expected || !custody() || !pipe.commit_allowed(child, sid) {
            return Err(IdentityDenied);
        }
        if let Some(operation) = operation {
            let sequence = initial
                .sequence
                .checked_add(index as u64)
                .ok_or(IdentityDenied)?;
            let digest = request_digest(domain.domain, domain.epoch, sequence, &operation)
                .map_err(|_| IdentityDenied)?;
            if domain.binding.is_some() {
                domain
                    .execute_domain_mutation(&observed, || {
                        custody() && pipe.commit_allowed(child, sid)
                    })
                    .map_err(|_| IdentityDenied)?;
            } else {
                let cancelled = AtomicBool::new(false);
                domain
                    .execute(
                        domain.epoch,
                        sequence,
                        operation,
                        &cancelled,
                        || {
                            if !custody() || !pipe.commit_allowed(child, sid) {
                                cancelled.store(true, Ordering::Release);
                            }
                        },
                        || {},
                    )
                    .map_err(|_| IdentityDenied)?;
            }
            let state = snapshot()?;
            if state.phase != Phase::Committed
                || state.sequence != sequence
                || state.request_digest != digest
            {
                return Err(IdentityDenied);
            }
            let (name, bytes): (&str, &[u8]) = match index {
                1 => ("report.txt", b"BEGIN"),
                2 => ("report.txt", b"BEGIN-APPEND"),
                3 => ("report.txt", b"REWRITE"),
                4 => ("final.txt", b"REWRITE"),
                5 => ("final.txt", b"REWRITE-LOST"),
                _ => return Err(IdentityDenied),
            };
            if domain.binding.is_some() {
                domain
                    .disclose_read(domain.epoch, name, &AtomicBool::new(false), |observed| {
                        if !custody() || !pipe.commit_allowed(child, sid) || observed != bytes {
                            return Err(MutationError::Denied);
                        }
                        Ok(())
                    })
                    .map_err(|_| IdentityDenied)?;
            }
            if fs::read(root.join(name)).map_err(|_| IdentityDenied)? != bytes {
                return Err(IdentityDenied);
            }
            if index != 5 {
                if !custody() || !pipe.commit_allowed(child, sid) {
                    return Err(IdentityDenied);
                }
                pipe.reply(child, sid, b'A')?;
                if domain.binding.is_some() {
                    for _ in 0..if index == 4 { 2 } else { 1 } {
                        domain.serve_pipe_request(pipe, child, sid, &custody)?;
                        if snapshot()? != state {
                            return Err(IdentityDenied);
                        }
                    }
                }
            }
        } else {
            if snapshot()? != initial
                || root
                    .join("ungranted.txt")
                    .try_exists()
                    .map_err(|_| IdentityDenied)?
            {
                return Err(IdentityDenied);
            }
            pipe.reply(child, sid, b'D')?;
        }
    }
    if root
        .join("report.txt")
        .try_exists()
        .map_err(|_| IdentityDenied)?
        || snapshot()?.sequence != initial.sequence.checked_add(5).ok_or(IdentityDenied)?
    {
        return Err(IdentityDenied);
    }
    // Caller closes the single channel after the fifth terminal commit:
    // the SDK must report an unknown result and must never retry it.
    Ok(())
}

#[cfg(windows)]
fn serve_fresh_sdk_cancellation(
    domain: &JournaledDomain,
    root: &Path,
    pipe: &crate::windows_mutation_pipe::MutationPipe,
    child: std::os::windows::io::BorrowedHandle<'_>,
    sid: &[u8],
    custody: impl Fn() -> bool,
) -> Result<(), crate::IdentityDenied> {
    use crate::IdentityDenied;
    use std::time::Duration;
    let before = domain.snapshot()?;
    if !custody() || !matches!(root.join("cancelled.txt").try_exists(), Ok(false)) {
        return Err(IdentityDenied);
    }
    pipe.challenge(child)?;
    let observed = pipe.receive(child, sid, 4096, Duration::from_secs(5))?;
    if observed != sdk_mutation_payload(4, b"/managed/cancelled.txt", b"MUST-NOT-PUBLISH")
        || !custody()
        || !pipe.commit_allowed(child, sid)
    {
        return Err(IdentityDenied);
    }
    let sequence = before.sequence.checked_add(1).ok_or(IdentityDenied)?;
    let operation = Operation::Create {
        name: "cancelled.txt",
        bytes: b"MUST-NOT-PUBLISH",
    };
    let digest = request_digest(domain.domain, domain.epoch, sequence, &operation)
        .map_err(|_| IdentityDenied)?;
    let cancelled = AtomicBool::new(false);
    let mut observed_cancellation = false;
    let result = domain.execute(
        domain.epoch,
        sequence,
        operation,
        &cancelled,
        || {
            observed_cancellation = custody()
                && matches!(root.join(".jdc-stage").try_exists(), Ok(true))
                && matches!(root.join("cancelled.txt").try_exists(), Ok(false))
                && pipe.observe_staged_cancellation(child, sid).is_ok()
                && !pipe.commit_allowed(child, sid);
            // Never publish this scenario even if cancellation evidence is missing.
            cancelled.store(true, Ordering::Release);
        },
        || {},
    );
    let after = domain.snapshot()?;
    if !observed_cancellation
        || result != Err(MutationError::Denied)
        || after.phase != Phase::Rejected
        || after.sequence != sequence
        || after.epoch != before.epoch
        || after.request_digest != digest
        || !matches!(root.join("cancelled.txt").try_exists(), Ok(false))
        || !matches!(root.join(".jdc-stage").try_exists(), Ok(false))
    {
        return Err(IdentityDenied);
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn sdk_mutation_payload(tag: u8, first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut data = vec![tag];
    for field in [first, second] {
        data.extend_from_slice(&(field.len() as u32).to_be_bytes());
        data.extend_from_slice(field);
    }
    data
}

fn fixed_sdk_mutation_plan() -> [(Vec<u8>, Option<Operation<'static>>); 6] {
    let payload = sdk_mutation_payload;
    [
        (payload(4, b"/managed/ungranted.txt", b"never"), None),
        (
            payload(4, b"/managed/report.txt", b"BEGIN"),
            Some(Operation::Create {
                name: "report.txt",
                bytes: b"BEGIN",
            }),
        ),
        (
            payload(2, b"/managed/report.txt", b"-APPEND"),
            Some(Operation::Append {
                name: "report.txt",
                bytes: b"-APPEND",
            }),
        ),
        (
            payload(1, b"/managed/report.txt", b"REWRITE"),
            Some(Operation::Rewrite {
                name: "report.txt",
                bytes: b"REWRITE",
            }),
        ),
        (
            payload(3, b"/managed/report.txt", b"/managed/final.txt"),
            Some(Operation::Rename {
                from: "report.txt",
                to: "final.txt",
            }),
        ),
        (
            payload(2, b"/managed/final.txt", b"-LOST"),
            Some(Operation::Append {
                name: "final.txt",
                bytes: b"-LOST",
            }),
        ),
    ]
}

#[cfg(all(windows, feature = "scm-storage-proof"))]
#[path = "windows_scm_admitted_storage.rs"]
mod scm_storage;
#[cfg(all(windows, feature = "scm-storage-proof"))]
pub use scm_storage::ScmAdmittedStorage;

#[cfg(test)]
#[path = "journaled_mutations_tests.rs"]
mod tests;
