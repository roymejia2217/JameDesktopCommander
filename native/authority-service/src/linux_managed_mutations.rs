//! Native, nonshipping mutation engine for a future admitted managed volume.
//! This test-only module does NOT admit a volume, authenticate a client, or
//! establish durable authority. Its flat object namespace is deliberate.
//! Exclusive mutation custody is an external prerequisite; flock coordinates
//! cooperating instances, not hostile processes with the broker's rights.
use crate::{
    managed_mutation_contract::{
        valid_name, MutationError, ObjectStamp, Operation, RecoveryArm, RecoveryWitness, MAX_BYTES,
        STAGE,
    },
    policy_epoch::{PolicyFence, ReadTicket},
};
use rustix::{
    fs::{
        fchmod, flock, linkat, openat2, renameat, renameat_with, statat, unlinkat, AtFlags,
        FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, CWD,
    },
    io::Errno,
};
use std::{
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

// Native syscall boundary: real kernel operations by default; tests inject
// errors at the syscall result boundary without replacing the filesystem.
trait NativeIo: Send + Sync {
    fn rename(&self, root: &File, from: &str, to: &str, replace: bool) -> rustix::io::Result<()> {
        if replace {
            renameat(root, from, root, to)
        } else {
            renameat_with(root, from, root, to, RenameFlags::NOREPLACE)
        }
    }
    fn write_stage(&self, file: &mut File, bytes: &[u8]) -> std::io::Result<()> {
        file.write_all(bytes)
    }
    fn sync_stage(&self, file: &File) -> std::io::Result<()> {
        file.sync_all()
    }
    fn cleanup(&self, root: &File) -> rustix::io::Result<()> {
        unlinkat(root, STAGE, AtFlags::empty())
    }
    fn sync_root(&self, root: &File) -> std::io::Result<()> {
        root.sync_all()
    }
}
struct SystemIo;
impl NativeIo for SystemIo {}

pub(super) struct Domain {
    root: File,
    io: Box<dyn NativeIo>,
    serializer: Mutex<()>,
    policy: PolicyFence,
    recovery: AtomicBool,
}

impl Drop for Domain {
    fn drop(&mut self) {
        // The journal owner drops its state before this native domain.
        // Explicitly release our flock even if a concurrent fork retains
        // the same open-file description until exec. No other cooperating
        // owner can have acquired it while this domain is alive.
        let _ = flock(&self.root, FlockOperation::Unlock);
    }
}

fn resolve() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV
}

fn read_target(root: &File, name: &str) -> Result<File, MutationError> {
    if !valid_name(name) {
        return Err(MutationError::Denied);
    }
    let file = File::from(
        openat2(
            root,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            resolve(),
        )
        .map_err(|_| MutationError::Denied)?,
    );
    let meta = file.metadata().map_err(|_| MutationError::Denied)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_BYTES as u64 {
        return Err(MutationError::Denied);
    }
    Ok(file)
}

fn same_target(root: &File, name: &str, retained: &File) -> Result<(), MutationError> {
    let expected = retained.metadata().map_err(|_| MutationError::Denied)?;
    let actual = read_target(root, name)?
        .metadata()
        .map_err(|_| MutationError::Denied)?;
    if expected.dev() != actual.dev()
        || expected.ino() != actual.ino()
        || expected.nlink() != 1
        || expected.len() != actual.len()
    {
        return Err(MutationError::Denied);
    }
    Ok(())
}

// Exactly one reserved staging entry under the retained private directory.
// Crash leftovers must be reconciled, never silently removed or overwritten.
struct Stage<'a> {
    domain: &'a Domain,
    file: File,
    cleanup_on_drop: bool,
}
impl Stage<'_> {
    fn anonymous_stamp(&self) -> Result<ObjectStamp, MutationError> {
        let held = self
            .file
            .metadata()
            .map_err(|_| MutationError::RecoveryRequired)?;
        let root = self
            .domain
            .root
            .metadata()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if !held.is_file()
            || held.nlink() != 0
            || held.dev() != root.dev()
            || held.uid() != root.uid()
            || held.mode() & 0o777 != 0o600
        {
            return Err(MutationError::RecoveryRequired);
        }
        ObjectStamp::read(&self.file, [held.dev(), held.ino()])
    }

    fn publish_stage_name(&mut self, expected: ObjectStamp) -> Result<(), MutationError> {
        // Only after the exact unnamed inode and content witness is durable.
        // Linux permits this procfs descriptor link without CAP_DAC_READ_SEARCH.
        // No caller path or additional privilege participates.
        if self.anonymous_stamp()? != expected {
            self.domain.recovery.store(true, Ordering::Release);
            return Err(MutationError::RecoveryRequired);
        }
        let descriptor = format!("/proc/self/fd/{}", self.file.as_raw_fd());
        if linkat(
            CWD,
            descriptor.as_str(),
            &self.domain.root,
            STAGE,
            AtFlags::SYMLINK_FOLLOW,
        )
        .is_err()
        {
            self.domain.recovery.store(true, Ordering::Release);
            return Err(MutationError::RecoveryRequired);
        }
        self.cleanup_on_drop = true;
        self.verify_entry()
    }

    fn verify_entry(&self) -> Result<(), MutationError> {
        let result = (|| {
            let held = self.file.metadata().ok()?;
            let entry = statat(&self.domain.root, STAGE, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            (held.is_file()
                && held.nlink() == 1
                && entry.st_dev == held.dev()
                && entry.st_ino == held.ino()
                && entry.st_nlink == 1)
                .then_some(())
        })();
        if result.is_none() {
            self.domain.recovery.store(true, Ordering::Release);
            return Err(MutationError::RecoveryRequired);
        }
        Ok(())
    }
}
impl Drop for Stage<'_> {
    fn drop(&mut self) {
        // Do not unlink a substituted entry. Identity rechecking is defense
        // in depth; the independently enforced exclusive custody is essential.
        if self.cleanup_on_drop
            && (self.verify_entry().is_err() || self.domain.io.cleanup(&self.domain.root).is_err())
        {
            self.domain.recovery.store(true, Ordering::Release);
        }
    }
}

enum Prepared<'a> {
    Publish {
        name: &'a str,
        expected: Option<File>,
        stage: Stage<'a>,
    },
    Move {
        from: &'a str,
        to: &'a str,
        expected: File,
    },
}

impl Domain {
    pub(super) fn new_fixture(root: File, revision: u64) -> Result<Self, MutationError> {
        Self::new_fixture_with(root, || Ok((revision, ()))).map(|(domain, ())| domain)
    }

    // Open the journal only after acquiring the exclusive native domain lock.
    pub(super) fn new_fixture_with<T>(
        root: File,
        open_state: impl FnOnce() -> Result<(u64, T), MutationError>,
    ) -> Result<(Self, T), MutationError> {
        // Independently open the retained directory so a duplicated input
        // file description cannot bypass the cooperating instance lock.
        let root = File::from(
            openat2(
                &root,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                resolve(),
            )
            .map_err(|_| MutationError::Denied)?,
        );
        let meta = root.metadata().map_err(|_| MutationError::Denied)?;
        if !meta.is_dir() || meta.mode() & 0o777 != 0o700 {
            return Err(MutationError::Denied);
        }
        flock(&root, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| MutationError::Denied)?;
        let initialized = open_state().and_then(|(revision, state)| {
            PolicyFence::new(revision)
                .map(|policy| (policy, state))
                .map_err(|_| MutationError::Denied)
        });
        let (policy, state) = match initialized {
            Ok(value) => value,
            Err(error) => {
                let _ = flock(&root, FlockOperation::Unlock);
                return Err(error);
            }
        };
        Ok((
            Self {
                root,
                io: Box::new(SystemIo),
                serializer: Mutex::new(()),
                policy,
                recovery: AtomicBool::new(false),
            },
            state,
        ))
    }

    pub(super) fn retained_root(&self) -> &File {
        &self.root
    }

    pub(super) fn issue(&self) -> Result<ReadTicket, MutationError> {
        self.policy.issue_read().map_err(|_| MutationError::Denied)
    }

    // Called only by the journal owner while it retains the admitted root,
    // generation lease and serialization lock. Bytes stay in the authority.
    pub(super) fn disclose_regular(
        &self,
        ticket: &ReadTicket,
        name: &str,
        disclose: impl FnOnce(&[u8]) -> Result<(), MutationError>,
    ) -> Result<(), MutationError> {
        self.policy
            .prepare_and_commit_once(
                ticket,
                || {
                    let mut file = read_target(&self.root, name)?;
                    let before = file.metadata().map_err(|_| MutationError::Denied)?;
                    let mut bytes = Vec::new();
                    (&mut file)
                        .take((MAX_BYTES + 1) as u64)
                        .read_to_end(&mut bytes)
                        .map_err(|_| MutationError::Denied)?;
                    let after = file.metadata().map_err(|_| MutationError::Denied)?;
                    if bytes.len() > MAX_BYTES
                        || bytes.len() as u64 != before.len()
                        || after.len() != before.len()
                        || after.nlink() != 1
                        || !after.is_file()
                    {
                        return Err(MutationError::Denied);
                    }
                    Ok(bytes)
                },
                |bytes| disclose(&bytes),
            )
            .map_err(|_| MutationError::Denied)?
    }

    pub(super) fn require_clear_stage(&self) -> Result<(), MutationError> {
        if self.recovery.load(Ordering::Acquire) {
            return Err(MutationError::RecoveryRequired);
        }
        match statat(&self.root, STAGE, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(()),
            _ => Err(MutationError::RecoveryRequired),
        }
    }

    fn stage<'a>(&'a self, bytes: &[u8], anonymous: bool) -> Result<Stage<'a>, MutationError> {
        if bytes.len() > MAX_BYTES {
            return Err(MutationError::Denied);
        }
        let (name, flags) = if anonymous {
            (".", OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC)
        } else {
            (
                STAGE,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            )
        };
        let file = File::from(
            openat2(&self.root, name, flags, Mode::RUSR | Mode::WUSR, resolve()).map_err(|e| {
                if e == Errno::EXIST {
                    MutationError::RecoveryRequired
                } else {
                    MutationError::Denied
                }
            })?,
        );
        let mut stage = Stage {
            domain: self,
            file,
            cleanup_on_drop: !anonymous,
        };
        // The open mode is filtered by umask. Set the contract's private mode
        // through the retained descriptor, never by reopening the name.
        fchmod(&stage.file, Mode::RUSR | Mode::WUSR).map_err(|_| MutationError::Denied)?;
        self.io
            .write_stage(&mut stage.file, bytes)
            .map_err(|_| MutationError::Denied)?;
        self.io
            .sync_stage(&stage.file)
            .map_err(|_| MutationError::Denied)?;
        Ok(stage)
    }

    fn prepare<'a>(
        &'a self,
        operation: Operation<'a>,
        anonymous: bool,
    ) -> Result<Prepared<'a>, MutationError> {
        self.require_clear_stage()?;
        match operation {
            Operation::Create { name, bytes } => {
                if !valid_name(name) {
                    return Err(MutationError::Denied);
                }
                Ok(Prepared::Publish {
                    name,
                    expected: None,
                    stage: self.stage(bytes, anonymous)?,
                })
            }
            Operation::Rewrite { name, bytes } => {
                let expected = read_target(&self.root, name)?;
                Ok(Prepared::Publish {
                    name,
                    expected: Some(expected),
                    stage: self.stage(bytes, anonymous)?,
                })
            }
            Operation::Append { name, bytes } => {
                if bytes.len() > MAX_BYTES {
                    return Err(MutationError::Denied);
                }
                let mut expected = read_target(&self.root, name)?;
                let mut contents = Vec::new();
                (&mut expected)
                    .take((MAX_BYTES + 1) as u64)
                    .read_to_end(&mut contents)
                    .map_err(|_| MutationError::Denied)?;
                if contents.len() > MAX_BYTES - bytes.len() {
                    return Err(MutationError::Denied);
                }
                contents.extend_from_slice(bytes);
                // Transactional append replaces the inode; not a claim of
                // preserving arbitrary existing-file metadata or handles.
                Ok(Prepared::Publish {
                    name,
                    expected: Some(expected),
                    stage: self.stage(&contents, anonymous)?,
                })
            }
            Operation::Rename { from, to } => {
                if !valid_name(to) || from == to {
                    return Err(MutationError::Denied);
                }
                let expected = read_target(&self.root, from)?;
                Ok(Prepared::Move { from, to, expected })
            }
        }
    }

    // The native owner is already exclusive; every observation still uses a
    // retained root and rejects symlinks, other mounts and linked objects.
    fn recovery_file(&self, name: &str, flags: OFlags) -> Result<Option<File>, MutationError> {
        if name != STAGE && !valid_name(name) {
            return Err(MutationError::RecoveryRequired);
        }
        let file = match openat2(
            &self.root,
            name,
            flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            resolve(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(MutationError::RecoveryRequired),
        };
        let meta = file
            .metadata()
            .map_err(|_| MutationError::RecoveryRequired)?;
        let root = self
            .root
            .metadata()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.dev() != root.dev()
            || meta.len() > MAX_BYTES as u64
            || (name == STAGE && (meta.uid() != root.uid() || meta.mode() & 0o177 != 0))
        {
            return Err(MutationError::RecoveryRequired);
        }
        Ok(Some(file))
    }

    fn stamp(file: &File) -> Result<ObjectStamp, MutationError> {
        let meta = file
            .metadata()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(MutationError::RecoveryRequired);
        }
        ObjectStamp::read(file, [meta.dev(), meta.ino()])
    }

    fn observe(&self, name: &str) -> Result<Option<ObjectStamp>, MutationError> {
        self.recovery_file(name, OFlags::RDONLY)?
            .as_ref()
            .map(Self::stamp)
            .transpose()
    }

    fn witness(&self, prepared: &Prepared<'_>) -> Result<RecoveryWitness, MutationError> {
        match prepared {
            Prepared::Publish {
                name,
                expected,
                stage,
            } => {
                if let Some(file) = expected {
                    same_target(&self.root, name, file)?;
                }
                RecoveryWitness::new(STAGE, name, stage.anonymous_stamp()?, self.observe(name)?)
            }
            Prepared::Move { from, to, expected } => {
                same_target(&self.root, from, expected)?;
                RecoveryWitness::new(from, to, Self::stamp(expected)?, self.observe(to)?)
            }
        }
    }

    fn remove_recovery_stage(&self, expected: ObjectStamp) -> Result<(), MutationError> {
        if let Some(file) = self.recovery_file(STAGE, OFlags::RDONLY)? {
            if Self::stamp(&file)? != expected {
                return Err(MutationError::RecoveryRequired);
            }
            let held = file
                .metadata()
                .map_err(|_| MutationError::RecoveryRequired)?;
            let entry = statat(&self.root, STAGE, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| MutationError::RecoveryRequired)?;
            if held.dev() != entry.st_dev || held.ino() != entry.st_ino || entry.st_nlink != 1 {
                return Err(MutationError::RecoveryRequired);
            }
            self.io
                .cleanup(&self.root)
                .map_err(|_| MutationError::RecoveryRequired)?;
        }
        self.io
            .sync_root(&self.root)
            .map_err(|_| MutationError::RecoveryRequired)
    }

    pub(super) fn recover(
        &self,
        evidence: &[u8],
    ) -> Result<jdc_authority_store::mutation_journal::Outcome, MutationError> {
        use jdc_authority_store::mutation_journal::Outcome;
        let _serial = self
            .serializer
            .lock()
            .map_err(|_| MutationError::RecoveryRequired)?;
        if self.recovery.load(Ordering::Acquire) {
            return Err(MutationError::RecoveryRequired);
        }
        if evidence.is_empty() {
            // No publication is possible without an armed witness, but
            // an existing stage is not yet identified. Preserve it.
            self.require_clear_stage()?;
            return Ok(Outcome::Rejected);
        }
        let witness = RecoveryWitness::decode(evidence)?;
        if witness.source != STAGE {
            self.require_clear_stage()?;
        }
        let source = self.observe(&witness.source)?;
        let destination = self.observe(&witness.destination)?;
        let outcome = witness.classify(source, destination)?;
        if outcome == Outcome::Rejected && witness.source == STAGE {
            self.remove_recovery_stage(witness.source_before)?;
        } else {
            self.io
                .sync_root(&self.root)
                .map_err(|_| MutationError::RecoveryRequired)?;
        }
        Ok(outcome)
    }

    fn commit(&self, prepared: Prepared<'_>, cancelled: &AtomicBool) -> Result<(), MutationError> {
        match prepared {
            Prepared::Publish {
                name,
                expected,
                mut stage,
            } => {
                if let Some(ref file) = expected {
                    same_target(&self.root, name, file)?;
                }
                stage.verify_entry()?;
                // Cancellation checked at commit admission. Once the OS
                // rename is entered the outcome must be resolved, not retried.
                if cancelled.load(Ordering::Acquire) {
                    return Err(MutationError::Denied);
                }
                match self.io.rename(&self.root, STAGE, name, expected.is_some()) {
                    Ok(()) => stage.cleanup_on_drop = false,
                    Err(Errno::EXIST) if expected.is_none() => {
                        return Err(MutationError::Collision);
                    }
                    Err(_) => {
                        // The namespace operation may already have committed.
                        // Preserve any remaining staging evidence and block the
                        // live domain until an external recovery reconciles it.
                        stage.cleanup_on_drop = false;
                        self.recovery.store(true, Ordering::Release);
                        return Err(MutationError::RecoveryRequired);
                    }
                }
            }
            Prepared::Move { from, to, expected } => {
                same_target(&self.root, from, &expected)?;
                if cancelled.load(Ordering::Acquire) {
                    return Err(MutationError::Denied);
                }
                match self.io.rename(&self.root, from, to, false) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => return Err(MutationError::Collision),
                    Err(_) => {
                        self.recovery.store(true, Ordering::Release);
                        return Err(MutationError::RecoveryRequired);
                    }
                }
            }
        }
        // Visibility already committed. Failed durability acknowledgement
        // is uncertain, not a denial and not permission to retry.
        if self.io.sync_root(&self.root).is_err() {
            self.recovery.store(true, Ordering::Release);
            return Err(MutationError::RecoveryRequired);
        }
        Ok(())
    }

    fn execute(
        &self,
        ticket: &ReadTicket,
        operation: Operation<'_>,
        cancelled: &AtomicBool,
    ) -> Result<(), MutationError> {
        self.execute_with(ticket, operation, cancelled, || {})
    }

    pub(super) fn execute_with(
        &self,
        ticket: &ReadTicket,
        operation: Operation<'_>,
        cancelled: &AtomicBool,
        before_commit: impl FnOnce(),
    ) -> Result<(), MutationError> {
        self.execute_recorded(ticket, operation, cancelled, before_commit, None)
    }

    pub(super) fn execute_recorded(
        &self,
        ticket: &ReadTicket,
        operation: Operation<'_>,
        cancelled: &AtomicBool,
        before_commit: impl FnOnce(),
        arm: Option<RecoveryArm<'_>>,
    ) -> Result<(), MutationError> {
        let _serial = self
            .serializer
            .lock()
            .map_err(|_| MutationError::RecoveryRequired)?;
        let result = self
            .policy
            .prepare_and_commit_once(
                ticket,
                || {
                    if cancelled.load(Ordering::Acquire) {
                        return Err(MutationError::Denied);
                    }
                    let mut prepared = self.prepare(operation, arm.is_some())?;
                    if let Some(arm) = arm {
                        let witness = self.witness(&prepared)?;
                        arm(&witness)?;
                        if let Prepared::Publish { stage, .. } = &mut prepared {
                            stage.publish_stage_name(witness.source_before)?;
                        }
                    }
                    before_commit();
                    Ok(prepared)
                },
                |prepared| self.commit(prepared, cancelled),
            )
            .map_err(|_| MutationError::Denied);
        if self.recovery.load(Ordering::Acquire) {
            return Err(MutationError::RecoveryRequired);
        }
        result?
    }
}

#[path = "linux_managed_mutations_tests.rs"]
mod tests;
