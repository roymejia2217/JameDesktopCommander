//! Owns a child created with kernel-enforced process and thread DACLs.
//! This is a process-lifetime primitive, NOT an authorized managed launcher:
//! its caller must already have authenticated SCM identity, protected image
//! custody, installed policy, and an independently approved request source.
//! No client-supplied binary, command, environment or token is accepted via IPC.
use crate::{
    policy_epoch::{PolicyFence, ReadTicket},
    windows_creation_custody::OwnerRightsCreationDescriptors,
    windows_opened_read::read_opened_regular,
    windows_pipe_disclosure::disclose_bounded,
    windows_pipe_peer::{
        observe_client_sid_after_read, observe_process_sid, verify_live_issued_peer_after_read,
    },
    IdentityDenied,
};
use std::{
    collections::HashSet,
    ffi::OsStr,
    fs::File,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, WAIT_OBJECT_0},
    Security::TOKEN_QUERY,
    System::Threading::{
        CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResumeThread,
        TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    },
};

fn wide(value: &OsStr) -> Result<Vec<u16>, IdentityDenied> {
    let encoded: Vec<u16> = value.encode_wide().collect();
    if encoded.is_empty() || encoded.len() >= 32_767 || encoded.contains(&0) {
        return Err(IdentityDenied);
    }
    Ok(encoded.into_iter().chain(std::iter::once(0)).collect())
}

fn environment_block(pairs: &[(&str, &str)]) -> Result<Vec<u16>, IdentityDenied> {
    if pairs.is_empty() || pairs.len() > 32 {
        return Err(IdentityDenied);
    }
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(pairs.len());
    for &(name, value) in pairs {
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || value.contains('\0')
            || !seen.insert(name.to_ascii_lowercase())
        {
            return Err(IdentityDenied);
        }
        entries.push((name.to_ascii_lowercase(), format!("{name}={value}")));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut block = Vec::new();
    for (_, entry) in entries {
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    if block.len() > 32_767 {
        return Err(IdentityDenied);
    }
    Ok(block)
}

/// Read-only kernel observation; a matching stamp is not an authorization or
/// permission to resume a thread. The caller must retain both real handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadIdentity {
    pub pid: u32,
    pub tid: u32,
    pub creation: u64,
}
impl ThreadIdentity {
    pub fn capture(
        process: BorrowedHandle<'_>,
        thread: BorrowedHandle<'_>,
    ) -> Result<Self, IdentityDenied> {
        use windows_sys::Win32::{
            Foundation::{FILETIME, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
            System::Threading::{GetProcessId, GetProcessIdOfThread, GetThreadId, GetThreadTimes},
        };
        let process = process.as_raw_handle();
        let thread = thread.as_raw_handle();
        if [process, thread]
            .iter()
            .any(|&h| h.is_null() || h == INVALID_HANDLE_VALUE)
        {
            return Err(IdentityDenied);
        }
        let live = || unsafe {
            WaitForSingleObject(process, 0) == WAIT_TIMEOUT
                && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT
        };
        if !live() {
            return Err(IdentityDenied);
        }
        let pid = unsafe { GetProcessId(process) };
        let tid = unsafe { GetThreadId(thread) };
        let (mut creation, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if pid == 0
            || tid == 0
            || unsafe { GetProcessIdOfThread(thread) } != pid
            || unsafe { GetThreadTimes(thread, &mut creation, &mut exit, &mut kernel, &mut user) }
                == 0
        {
            return Err(IdentityDenied);
        }
        let creation =
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        if creation == 0 || !live() {
            return Err(IdentityDenied);
        }
        Ok(Self { pid, tid, creation })
    }
    pub fn verify(
        self,
        process: BorrowedHandle<'_>,
        thread: BorrowedHandle<'_>,
    ) -> Result<(), IdentityDenied> {
        if Self::capture(process, thread)? != self {
            return Err(IdentityDenied);
        }
        Ok(())
    }
}

/// The issuer alone retains both creation-time OS object handles. There is
/// deliberately no public constructor from a numeric PID or an arbitrary HANDLE.
pub struct IssuedClient {
    process: OwnedHandle,
    primary_thread: OwnedHandle,
    pid: u32,
    tid: u32,
    resumed: bool,
    terminate_on_drop: bool,
}

/// Composes a real creation-time issued worker with its WTS session lease.
/// This is not a public launch API or an authority acquisition mechanism.
/// The trusted issuer must establish protected image/launcher custody and
/// independent policy consent before binding. It must close the channel and
/// drop this owner on retirement. A connector PID and token alone cannot
/// attest a writer of a delegated handle.
pub struct IssuedInteractionPeer {
    lease: crate::windows_interaction_session::SessionLease,
    child: IssuedClient,
    primary_sid: Vec<u8>,
    initial_thread: ThreadIdentity,
}

impl IssuedInteractionPeer {
    /// Takes ownership of the suspended child; no PID or arbitrary raw
    /// process handle can construct this object.
    pub fn bind(
        lease: crate::windows_interaction_session::SessionLease,
        child: IssuedClient,
    ) -> Result<Self, IdentityDenied> {
        if child.resumed {
            return Err(IdentityDenied);
        }
        lease.check_worker(child.process_handle())?;
        let initial_thread = child.primary_thread_identity()?;
        let primary_sid =
            crate::windows_pipe_peer::observe_process_handle_sid(child.process_handle())?;
        lease.check_worker(child.process_handle())?;
        Ok(Self {
            lease,
            child,
            primary_sid,
            initial_thread,
        })
    }

    pub fn resume(&mut self) -> Result<(), IdentityDenied> {
        let result = (|| {
            self.lease.check_worker(self.child.process_handle())?;
            if self.child.primary_thread_identity()? != self.initial_thread {
                return Err(IdentityDenied);
            }
            self.child.resume()?;
            self.check_live()
        })();
        if result.is_err() {
            self.revoke();
        }
        result
    }

    /// Check immediately before entering the provider and before disclosing
    /// the response. A failed check after provider entry is not a proof of
    /// no effect; the session must retire, without retrying.
    pub fn check_live(&self) -> Result<(), IdentityDenied> {
        let result = (|| {
            if !self.child.resumed {
                return Err(IdentityDenied);
            }
            self.lease.check_worker(self.child.process_handle())?;
            if crate::windows_pipe_peer::observe_process_handle_sid(self.child.process_handle())?
                != self.primary_sid
            {
                return Err(IdentityDenied);
            }
            self.lease.check_worker(self.child.process_handle())
        })();
        if result.is_err() {
            self.revoke();
        }
        result
    }

    /// Only after a complete bounded request was read on this thread.
    /// The protected launcher must independently prevent delegation.
    /// No caller-supplied PID, token, SID, or session stamp is trusted.
    pub fn verify_after_read(&self, pipe: BorrowedHandle<'_>) -> Result<(), IdentityDenied> {
        let result = (|| {
            self.check_live()?;
            verify_live_issued_peer_after_read(pipe, self.child.process_handle())?;
            if observe_client_sid_after_read(pipe)? != self.primary_sid {
                return Err(IdentityDenied);
            }
            verify_live_issued_peer_after_read(pipe, self.child.process_handle())?;
            self.check_live()
        })();
        if result.is_err() {
            self.revoke();
        }
        result
    }

    pub fn session_changed(&self, id: u32) {
        self.lease.session_changed(id);
    }

    pub fn revoke(&self) {
        self.lease.revoke();
    }

    pub fn wait_for_exit(&self, duration: Duration) -> Result<(), IdentityDenied> {
        self.child.wait_for_exit(duration)
    }

    pub fn exit_code(&self) -> Result<u32, IdentityDenied> {
        self.child.exit_code()
    }
}

/// A fixed interactive worker launch is separate from the storage authority.
/// The caller MUST be the independently authenticated protected launcher,
/// with an installed admin-owned payload and a precreated, protected IPC
/// endpoint. This type never accepts a command, executable, account, token
/// or desktop name from an MCP request. There is no CLI activation path.
pub struct CrossSessionInteractionWorker {
    // Job closes first on Drop, before the process and image leases.
    job: crate::windows_sdk_job::SdkJob,
    peer: IssuedInteractionPeer,
    token: crate::windows_token::InteractiveWorkerToken,
    pipe: crate::windows_interaction_pipe::InteractionPipe,
    _directory: File,
    _image: File,
}

// Fixed local SCM diagnostics. No identity, paths, request data or Win32
// error strings are disclosed. Each failure still retires the owned worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum WorkerStartupFailure {
    Selection = 140,
    Token = 141,
    Payload = 142,
    Pipe = 143,
    Job = 144,
    Creation = 145,
    Verification = 146,
    Resume = 147,
    Handshake = 148,
}

impl CrossSessionInteractionWorker {
    const IMAGE: &'static str = "RDesktopCommander.InteractionWorker.exe";

    pub(crate) fn validate_image_path(path: &Path) -> Result<(), IdentityDenied> {
        if !path.is_absolute()
            || path.file_name() != Some(OsStr::new(Self::IMAGE))
            || path.parent().and_then(Path::file_name) != Some(OsStr::new("interaction-worker"))
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    pub(crate) fn exact_image_acl(aces: &[Vec<u8>], worker: &[u8]) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
        };
        const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        if crate::token_policy::bounded_sid_bytes(worker) != Some(worker.len())
            || worker == SYSTEM
            || worker == ADMINS
            || aces.len() != 3
        {
            return false;
        }
        let mut expected = vec![
            (SYSTEM, FILE_ALL_ACCESS),
            (ADMINS, FILE_ALL_ACCESS),
            (worker, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        ];
        for ace in aces {
            if ace.len() < 16
                || ace[0] != 0
                || ace[1] != 0
                || usize::from(u16::from_le_bytes([ace[2], ace[3]])) != ace.len()
            {
                return false;
            }
            let rights = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
            let Some(index) = expected
                .iter()
                .position(|(sid, mask)| *sid == &ace[8..] && *mask == rights)
            else {
                return false;
            };
            expected.swap_remove(index);
        }
        expected.is_empty()
    }

    pub(super) fn open_payload(
        path: &Path,
        directory: bool,
        worker: &[u8],
    ) -> Result<File, IdentityDenied> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(
                FILE_FLAG_OPEN_REPARSE_POINT
                    | if directory {
                        FILE_FLAG_BACKUP_SEMANTICS
                    } else {
                        0
                    },
            )
            .open(path)
            .map_err(|_| IdentityDenied)?;
        let metadata = file.metadata().map_err(|_| IdentityDenied)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || if directory {
                !metadata.is_dir()
            } else {
                !metadata.is_file()
            }
        {
            return Err(IdentityDenied);
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(IdentityDenied);
        }
        let aces = crate::windows_acl_snapshot::trusted_file_aces(&file)?;
        // The installer must explicitly provision noninherited exact ACLs
        // on the directory and each worker file. No permissive inherited ACL.
        if !Self::exact_image_acl(&aces, worker) {
            return Err(IdentityDenied);
        }
        Ok(file)
    }

    /// Start only after independently authenticated selection and consent.
    /// The retained target handle is supplied by that trusted control plane.
    /// Never construct it from an MCP argument or ambient foreground window.
    pub(crate) fn start(
        lease: crate::windows_interaction_session::SessionLease,
        channel_id: &str,
        selected: OwnedHandle,
        window: u64,
    ) -> Result<AdmittedInteractionWorker, WorkerStartupFailure> {
        use crate::windows_interaction_pipe::grant_bytes;
        use windows_sys::Win32::{
            Foundation::FILETIME,
            System::Threading::{GetProcessId, GetProcessTimes},
        };
        use WorkerStartupFailure as F;
        lease
            .check_worker(selected.as_handle())
            .map_err(|_| F::Selection)?;
        let pid = unsafe { GetProcessId(selected.as_raw_handle()) };
        let (mut creation, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if unsafe {
            GetProcessTimes(
                selected.as_raw_handle(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(F::Selection);
        }
        let creation = i64::try_from(
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime),
        )
        .map_err(|_| F::Selection)?;
        // Reject malformed selection before starting a worker.
        grant_bytes(pid, window, creation, 1).map_err(|_| F::Selection)?;
        let mut owner = Self::launch(lease, channel_id)?;
        owner.resume().map_err(|_| F::Resume)?;
        // The startup exchange has one five-second deadline. Reserve that
        // interval so the worker cannot extend the issuer's lease.
        let seconds = owner
            .peer
            .lease
            .remaining_seconds()
            .map_err(|_| F::Handshake)?
            .checked_sub(5)
            .ok_or(F::Handshake)?;
        let grant = grant_bytes(pid, window, creation, seconds).map_err(|_| F::Handshake)?;
        owner
            .pipe
            .exchange(
                &grant,
                || owner.verify_after_read(owner.pipe.handle()),
                || {
                    owner.peer.lease.check_worker(selected.as_handle())?;
                    owner.check_live()
                },
            )
            .map_err(|_| F::Handshake)?;
        Ok(AdmittedInteractionWorker { owner, selected })
    }

    /// Launch only the fixed dedicated worker beside the protected launcher.
    /// The opaque channel id identifies a precreated protected pipe; it is
    /// not a grant or secret. No handles are inherited across sessions.
    /// Not called by the existing deny-only SCM or public v1 bridge.
    fn launch(
        lease: crate::windows_interaction_session::SessionLease,
        channel_id: &str,
    ) -> Result<Self, WorkerStartupFailure> {
        use WorkerStartupFailure as F;
        crate::windows_interaction_pipe::channel_name(channel_id).map_err(|_| F::Pipe)?;
        let token =
            crate::windows_token::InteractiveWorkerToken::acquire(&lease).map_err(|_| F::Token)?;
        let launcher = std::env::current_exe().map_err(|_| F::Payload)?;
        let directory = launcher
            .parent()
            .ok_or(F::Payload)?
            .join("interaction-worker");
        let image = directory.join(Self::IMAGE);
        Self::validate_image_path(&image).map_err(|_| F::Payload)?;
        let directory_pin =
            Self::open_payload(&directory, true, token.user_sid()).map_err(|_| F::Payload)?;
        let image_pin =
            Self::open_payload(&image, false, token.user_sid()).map_err(|_| F::Payload)?;
        let mut pipe =
            crate::windows_interaction_pipe::InteractionPipe::create(channel_id, token.user_sid())
                .map_err(|_| F::Pipe)?;
        pipe.bind_revocation(lease.revocation());
        let job = crate::windows_sdk_job::SdkJob::new_local().map_err(|_| F::Job)?;
        let child =
            Self::create_suspended(&token, &image, channel_id, &job).map_err(|_| F::Creation)?;
        token
            .verify_worker(child.process_handle(), &lease)
            .map_err(|_| F::Verification)?;
        job.verify_member(child.process_handle())
            .map_err(|_| F::Verification)?;
        let peer = IssuedInteractionPeer::bind(lease, child).map_err(|_| F::Verification)?;
        Ok(Self {
            job,
            peer,
            token,
            pipe,
            _directory: directory_pin,
            _image: image_pin,
        })
    }

    fn create_suspended(
        token: &crate::windows_token::InteractiveWorkerToken,
        image: &Path,
        channel_id: &str,
        job: &crate::windows_sdk_job::SdkJob,
    ) -> Result<IssuedClient, IdentityDenied> {
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER},
            System::{
                Threading::{
                    CreateProcessAsUserW, DeleteProcThreadAttributeList,
                    InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
                    EXTENDED_STARTUPINFO_PRESENT, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                    PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTUPINFOEXW,
                },
                WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
            },
        };
        let app = wide(image.as_os_str())?;
        let mut command = wide(OsStr::new(&format!(
            "\"{}\" --issued-worker {channel_id}",
            image.to_str().ok_or(IdentityDenied)?
        )))?;
        let work = wide(image.parent().ok_or(IdentityDenied)?.as_os_str())?;
        let mut desktop = wide(OsStr::new(r"winsta0\default"))?;
        let system = std::env::var("SystemRoot").map_err(|_| IdentityDenied)?;
        let mut env = environment_block(&[("SystemRoot", &system)])?;
        let descriptors =
            OwnerRightsCreationDescriptors::from_primary_token(token.borrow_handle())?;
        let attributes = descriptors.borrow_attributes();
        let handles = [job.as_handle().as_raw_handle()];
        let policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let mut needed = 0usize;
        if unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut needed) } != 0
            || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || !(1..=65536).contains(&needed)
        {
            return Err(IdentityDenied);
        }
        let mut storage = vec![0usize; needed.div_ceil(std::mem::size_of::<usize>())];
        let list = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut needed) } == 0 {
            return Err(IdentityDenied);
        }
        struct Attributes(*mut std::ffi::c_void);
        impl Drop for Attributes {
            fn drop(&mut self) {
                unsafe { DeleteProcThreadAttributeList(self.0) };
            }
        }
        let _attributes = Attributes(list);
        if unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(&handles),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
            || unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                    (&policy as *const u32).cast(),
                    std::mem::size_of_val(&policy),
                    ptr::null_mut(),
                    ptr::null(),
                )
            } == 0
        {
            return Err(IdentityDenied);
        }
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.lpAttributeList = list;
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe {
            CreateProcessAsUserW(
                token.borrow_handle().as_raw_handle(),
                app.as_ptr(),
                command.as_mut_ptr(),
                attributes.process(),
                attributes.primary_thread(),
                0,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                env.as_mut_ptr().cast(),
                work.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        IssuedClient::from_process_information(info)
    }

    fn verify_custody(&self) -> Result<(), IdentityDenied> {
        let result = (|| {
            self.token
                .verify_worker(self.peer.child.process_handle(), &self.peer.lease)
                .map_err(|_| IdentityDenied)?;
            self.job.verify_member(self.peer.child.process_handle())
        })();
        if result.is_err() {
            self.peer.revoke();
        }
        result
    }

    pub fn resume(&mut self) -> Result<(), IdentityDenied> {
        self.verify_custody()?;
        self.peer.resume()?;
        self.verify_custody()
    }

    pub fn verify_after_read(&self, pipe: BorrowedHandle<'_>) -> Result<(), IdentityDenied> {
        self.verify_custody()?;
        self.peer.verify_after_read(pipe)?;
        self.verify_custody()
    }

    pub fn check_live(&self) -> Result<(), IdentityDenied> {
        self.verify_custody()?;
        self.peer.check_live()
    }

    pub fn session_changed(&self, id: u32) {
        self.peer.session_changed(id);
    }
    pub fn revoke(&self) {
        self.peer.revoke();
    }

    /// Run on the service worker, never inside the SCM control callback.
    pub fn stop(self) -> Result<(), IdentityDenied> {
        let Self {
            job,
            peer,
            token: _token,
            pipe,
            _directory,
            _image,
        } = self;
        peer.revoke();
        drop(pipe);
        job.terminate()?;
        peer.wait_for_exit(Duration::from_secs(5))?;
        // A signaled process is not yet necessarily accounted as zero
        // active processes until the retained process/thread handles close.
        drop(peer);
        job.verify_finished()
    }
}

/// Ready only after the actual issued worker acknowledges its bound window.
/// This is a startup/ownership contract, not a public MCP dispatch surface.
pub struct AdmittedInteractionWorker {
    owner: CrossSessionInteractionWorker,
    selected: OwnedHandle,
}
impl AdmittedInteractionWorker {
    pub(super) fn remaining_seconds(&self) -> Result<u32, IdentityDenied> {
        self.owner.peer.lease.remaining_seconds()
    }

    pub(super) fn liveness_pins(&self) -> Result<[OwnedHandle; 2], IdentityDenied> {
        Ok([
            self.selected
                .as_handle()
                .try_clone_to_owned()
                .map_err(|_| IdentityDenied)?,
            self.owner
                .peer
                .child
                .process_handle()
                .try_clone_to_owned()
                .map_err(|_| IdentityDenied)?,
        ])
    }

    /// For the protected control plane only. A failed roundtrip after entry
    /// has unknown outcome; revoke and stop the worker, never retry.
    pub fn exchange_semantic(&mut self, request: &[u8]) -> Result<Vec<u8>, IdentityDenied> {
        let result = self.owner.pipe.roundtrip(
            request,
            || self.owner.verify_after_read(self.owner.pipe.handle()),
            || self.check_live(),
        );
        if result.is_err() || !self.owner.pipe.is_ready() {
            self.owner.revoke();
        }
        result
    }

    pub fn check_live(&self) -> Result<(), IdentityDenied> {
        self.owner
            .peer
            .lease
            .check_worker(self.selected.as_handle())?;
        self.owner.check_live()
    }
    pub fn session_changed(&self, id: u32) {
        self.owner.session_changed(id);
    }
    pub fn revoke(&self) {
        self.owner.revoke();
    }
    pub fn stop(self) -> Result<(), IdentityDenied> {
        self.owner.stop()
    }
}

/// The fixed, suspended SCM fixture child holds only its own creation
/// handles and the issuer's temporary assignment handle. Ordinary process
/// launchers cannot construct this type or relinquish their cleanup duty.
pub struct ScmJobFixtureChild {
    child: IssuedClient,
    assignment: OwnedHandle,
}
impl ScmJobFixtureChild {
    pub fn process_handle(&self) -> BorrowedHandle<'_> {
        self.child.process_handle()
    }
    pub fn tid(&self) -> u32 {
        self.child.tid()
    }
    pub fn primary_thread_identity(&self) -> Result<ThreadIdentity, IdentityDenied> {
        self.child.primary_thread_identity()
    }
    /// Only called after the separately verified job owner acknowledges
    /// membership and revokes new assignments. Job close is the fail-safe.
    /// The issuer relinquishes all creation handles; this wrapper never resumes the child.
    pub fn relinquish(self) -> Result<(), IdentityDenied> {
        crate::windows_token::verify_scm_fixture_identity(
            crate::windows_token::ScmFixtureRole::Issuer,
        )
        .map_err(|_| IdentityDenied)?;
        self.finish_verified_handoff()
    }

    fn finish_verified_handoff(mut self) -> Result<(), IdentityDenied> {
        if self.child.resumed
            || unsafe { WaitForSingleObject(self.child.process_handle().as_raw_handle(), 0) }
                != windows_sys::Win32::Foundation::WAIT_TIMEOUT
        {
            return Err(IdentityDenied);
        }
        let mut flags = 0;
        if unsafe {
            windows_sys::Win32::Foundation::GetHandleInformation(
                self.assignment.as_raw_handle(),
                &mut flags,
            )
        } == 0
            || flags & windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT != 0
        {
            return Err(IdentityDenied);
        }
        self.child.terminate_on_drop = false;
        // Drop closes the original process/thread and assignment handles.
        Ok(())
    }
}

enum FixedScmChild {
    Observe,
    Resume,
    SdkRead {
        managed: bool,
    },
    #[cfg(feature = "scm-storage-proof")]
    SdkMutation {
        cancellation: bool,
    },
}

impl IssuedClient {
    /// Create a suspended child using the *current process* primary token;
    /// matching these DACLs to a separately supplied/forged token is forbidden.
    /// Callers MUST verify SCM service identity and pin the installed image
    /// in an administrator-protected directory before invoking this method.
    pub fn launch_suspended(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
    ) -> Result<Self, IdentityDenied> {
        Self::launch_suspended_with_observation(
            executable,
            command_line,
            environment,
            false,
            None,
            false,
        )
    }

    /// Only the fixed SCM issuer role may create an observable proof child.
    /// This does not grant the observer a launch, thread or file capability.
    pub fn launch_scm_observable_fixture(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
    ) -> Result<Self, IdentityDenied> {
        Self::launch_suspended_with_observation(
            executable,
            command_line,
            environment,
            true,
            None,
            false,
        )
    }

    /// Disposable SCM proof only: the verified fixed issuer may associate its
    /// suspended fixture image with an already-open assignment-only job.
    /// No inherited handles, resume or service authority are granted here.
    pub fn launch_scm_job_fixture(job: OwnedHandle) -> Result<ScmJobFixtureChild, IdentityDenied> {
        Self::launch_fixed_scm_job_child(job, FixedScmChild::Observe)
    }

    /// Separate disposable proof, fixed image and fixed role check only.
    /// Never exposes a general-purpose launcher or a resume handle.
    pub fn launch_scm_resume_fixture(
        job: OwnedHandle,
    ) -> Result<ScmJobFixtureChild, IdentityDenied> {
        Self::launch_fixed_scm_job_child(job, FixedScmChild::Resume)
    }

    /// Disposable fixed SDK proof only. No caller-provided image, script,
    /// pipe, environment, or command line is accepted.
    pub fn launch_scm_sdk_read_fixture(
        job: OwnedHandle,
    ) -> Result<ScmJobFixtureChild, IdentityDenied> {
        Self::launch_fixed_scm_job_child(job, FixedScmChild::SdkRead { managed: false })
    }

    pub fn launch_scm_managed_read_fixture(
        job: OwnedHandle,
    ) -> Result<ScmJobFixtureChild, IdentityDenied> {
        Self::launch_fixed_scm_job_child(job, FixedScmChild::SdkRead { managed: true })
    }

    #[cfg(feature = "scm-storage-proof")]
    pub fn launch_scm_sdk_mutation_fixture(
        job: OwnedHandle,
        cancellation: bool,
    ) -> Result<ScmJobFixtureChild, IdentityDenied> {
        Self::launch_fixed_scm_job_child(job, FixedScmChild::SdkMutation { cancellation })
    }

    fn launch_fixed_scm_job_child(
        job: OwnedHandle,
        kind: FixedScmChild,
    ) -> Result<ScmJobFixtureChild, IdentityDenied> {
        crate::windows_token::verify_scm_fixture_identity(
            crate::windows_token::ScmFixtureRole::Issuer,
        )
        .map_err(|_| IdentityDenied)?;
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        if image.file_name().and_then(|v| v.to_str()) != Some("jdc-authority-scm-issued-proof.exe")
        {
            return Err(IdentityDenied);
        }
        let stage = image.parent().ok_or(IdentityDenied)?;
        let id = stage
            .file_name()
            .and_then(|v| v.to_str())
            .and_then(|v| v.strip_prefix("JDC-T011-SCM-"))
            .ok_or(IdentityDenied)?;
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdentityDenied);
        }
        let system = std::env::var("SystemRoot").map_err(|_| IdentityDenied)?;
        let child = match kind {
            FixedScmChild::Observe | FixedScmChild::Resume => {
                let image = stage.join("jdc-authority-scm-issued-client.exe");
                let mut command = std::ffi::OsString::from("\"");
                command.push(image.as_os_str());
                command.push(OsStr::new("\""));
                let resume = matches!(kind, FixedScmChild::Resume);
                if resume {
                    command.push(OsStr::new(" --fixed-resume-proof"));
                }
                Self::launch_suspended_with_observation(
                    &image,
                    &command,
                    &[("SystemRoot", &system)],
                    true,
                    Some(job.as_handle()),
                    resume,
                )?
            }
            FixedScmChild::SdkRead { managed } => {
                let runtime = stage.join("sdk-read");
                let image = runtime.join("node.exe");
                let script = runtime.join(if managed {
                    "test/security/support/t011-windows-scm-managed-client.mjs"
                } else {
                    "test/security/support/t011-windows-scm-sdk-client.mjs"
                });
                let state = stage.join(if managed {
                    "sdk-managed-state"
                } else {
                    "sdk-state"
                });
                if !script.is_file() || !state.is_dir() {
                    return Err(IdentityDenied);
                }
                let state = state.to_str().ok_or(IdentityDenied)?;
                let pipe = format!(r"\\.\pipe\JDC-T011-SCM-SDK-{id}");
                let command = format!(
                    "\"{}\" \"{}\" \"{}\"",
                    image.to_str().ok_or(IdentityDenied)?,
                    script.to_str().ok_or(IdentityDenied)?,
                    pipe
                );
                Self::launch_suspended_with_observation(
                    &image,
                    OsStr::new(&command),
                    &[
                        ("SystemRoot", &system),
                        ("USERPROFILE", state),
                        ("HOME", state),
                        ("TEMP", state),
                        ("TMP", state),
                        ("DESKTOP_COMMANDER_CONFIG_DIR", state),
                        ("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1"),
                        ("DC_FLAG_URL", "http://127.0.0.1:9/"),
                    ],
                    true,
                    Some(job.as_handle()),
                    true,
                )?
            }
            #[cfg(feature = "scm-storage-proof")]
            FixedScmChild::SdkMutation { cancellation } => {
                let runtime = stage.join("sdk-read");
                let image = runtime.join("node.exe");
                let script =
                    runtime.join("test/security/support/t011-issued-sdk-native-mutations.mjs");
                let state = stage.join(if cancellation {
                    "sdk-cancel-state"
                } else {
                    "sdk-mutation-state"
                });
                if !script.is_file() || !state.is_dir() {
                    return Err(IdentityDenied);
                }
                let state = state.to_str().ok_or(IdentityDenied)?;
                let pipe = format!(
                    r"\\.\pipe\JDC-T011-MUTATION-SCM-{id}{}-fresh",
                    if cancellation { "-cancel" } else { "" }
                );
                let mut command = format!(
                    "\"{}\" \"{}\" \"{pipe}\" \"{state}\"",
                    image.to_str().ok_or(IdentityDenied)?,
                    script.to_str().ok_or(IdentityDenied)?
                );
                if cancellation {
                    command.push_str(&format!(" --cancel-before-commit \"{pipe}-completion\""));
                } else {
                    command.push_str(" --fresh-channel");
                }
                Self::launch_suspended_with_observation(
                    &image,
                    OsStr::new(&command),
                    &[
                        ("SystemRoot", &system),
                        ("USERPROFILE", state),
                        ("HOME", state),
                        ("TEMP", state),
                        ("TMP", state),
                        ("DESKTOP_COMMANDER_CONFIG_DIR", state),
                        ("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1"),
                        ("DC_FLAG_URL", "http://127.0.0.1:9/"),
                    ],
                    true,
                    Some(job.as_handle()),
                    true,
                )?
            }
        };
        Ok(ScmJobFixtureChild {
            child,
            assignment: job,
        })
    }

    // Only the fixed third SCM role may use the non-observable atomic job path.
    pub(crate) fn launch_scm_official_host(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
        job: &crate::windows_sdk_job::SdkJob,
    ) -> Result<Self, IdentityDenied> {
        crate::windows_token::verify_scm_fixture_identity(
            crate::windows_token::ScmFixtureRole::OfficialHost,
        )
        .map_err(|_| IdentityDenied)?;
        Self::launch_suspended_with_observation(
            executable,
            command_line,
            environment,
            false,
            Some(job.as_handle()),
            false,
        )
    }

    fn launch_suspended_with_observation(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
        observable: bool,
        job: Option<BorrowedHandle<'_>>,
        resume_fixture: bool,
    ) -> Result<Self, IdentityDenied> {
        if resume_fixture && (!observable || job.is_none()) {
            return Err(IdentityDenied);
        }
        if !executable.is_absolute() || !executable.is_file() {
            return Err(IdentityDenied);
        }
        let app = wide(executable.as_os_str())?;
        let mut command = wide(command_line)?;
        let mut env = environment_block(environment)?;
        let mut token = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(IdentityDenied);
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let descriptors = if resume_fixture {
            OwnerRightsCreationDescriptors::from_scm_issuer_resume_primary_token(token.as_handle())?
        } else if observable && job.is_some() {
            OwnerRightsCreationDescriptors::from_scm_issuer_job_primary_token(token.as_handle())?
        } else if observable {
            OwnerRightsCreationDescriptors::from_scm_issuer_primary_token(token.as_handle())?
        } else {
            OwnerRightsCreationDescriptors::from_primary_token(token.as_handle())?
        };
        let attributes = descriptors.borrow_attributes();

        if let Some(job) = job {
            use windows_sys::Win32::{
                Foundation::{
                    GetHandleInformation, GetLastError, ERROR_INSUFFICIENT_BUFFER,
                    HANDLE_FLAG_INHERIT,
                },
                System::{
                    Threading::{
                        DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
                        UpdateProcThreadAttribute, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
                        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                        STARTUPINFOEXW,
                    },
                    WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
                },
            };
            let mut flags = 0;
            if (!observable
                && crate::windows_token::verify_scm_fixture_identity(
                    crate::windows_token::ScmFixtureRole::OfficialHost,
                )
                .is_err())
                || unsafe { GetHandleInformation(job.as_raw_handle(), &mut flags) } == 0
                || flags & HANDLE_FLAG_INHERIT != 0
            {
                return Err(IdentityDenied);
            }
            let job_handles = [job.as_raw_handle()];
            let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
            let mut needed = 0usize;
            if unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut needed) } != 0
                || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
                || !(1..=65536).contains(&needed)
            {
                return Err(IdentityDenied);
            }
            let mut storage = vec![0usize; needed.div_ceil(std::mem::size_of::<usize>())];
            let list = storage.as_mut_ptr().cast();
            if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut needed) } == 0 {
                return Err(IdentityDenied);
            }
            struct Attributes(*mut std::ffi::c_void);
            impl Drop for Attributes {
                fn drop(&mut self) {
                    unsafe { DeleteProcThreadAttributeList(self.0) };
                }
            }
            let _list = Attributes(list);
            if unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                    job_handles.as_ptr().cast(),
                    std::mem::size_of_val(&job_handles),
                    ptr::null_mut(),
                    ptr::null(),
                )
            } == 0
                || unsafe {
                    UpdateProcThreadAttribute(
                        list,
                        0,
                        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                        (&child_policy as *const u32).cast(),
                        std::mem::size_of::<u32>(),
                        ptr::null_mut(),
                        ptr::null(),
                    )
                } == 0
            {
                return Err(IdentityDenied);
            }
            let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = list;
            let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe {
                CreateProcessW(
                    app.as_ptr(),
                    command.as_mut_ptr(),
                    attributes.process(),
                    attributes.primary_thread(),
                    0,
                    CREATE_SUSPENDED
                        | DETACHED_PROCESS
                        | CREATE_UNICODE_ENVIRONMENT
                        | EXTENDED_STARTUPINFO_PRESENT,
                    env.as_mut_ptr().cast(),
                    ptr::null(),
                    &startup.StartupInfo,
                    &mut info,
                )
            } == 0
            {
                return Err(IdentityDenied);
            }
            return Self::from_process_information(info);
        }

        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                app.as_ptr(),
                command.as_mut_ptr(),
                attributes.process(),
                attributes.primary_thread(),
                0,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                env.as_mut_ptr().cast(),
                ptr::null(),
                &startup,
                &mut info,
            )
        };
        if created == 0 {
            return Err(IdentityDenied);
        }
        Self::from_process_information(info)
    }

    fn from_process_information(info: PROCESS_INFORMATION) -> Result<Self, IdentityDenied> {
        // A partially populated PROCESS_INFORMATION must never strand an
        // unowned suspended process, even after an unexpected OS failure.
        if info.hProcess.is_null() || info.hThread.is_null() {
            if !info.hProcess.is_null() {
                unsafe {
                    TerminateProcess(info.hProcess, 1);
                    CloseHandle(info.hProcess)
                };
            }
            if !info.hThread.is_null() {
                unsafe { CloseHandle(info.hThread) };
            }
            return Err(IdentityDenied);
        }
        Ok(Self {
            process: unsafe { OwnedHandle::from_raw_handle(info.hProcess) },
            primary_thread: unsafe { OwnedHandle::from_raw_handle(info.hThread) },
            pid: info.dwProcessId,
            tid: info.dwThreadId,
            resumed: false,
            terminate_on_drop: true,
        })
    }

    /// Test-only current-token launch with one preconnected channel and one
    /// diagnostic file. Not a protected cross-principal issuer or a grant.
    #[cfg(test)]
    pub(crate) fn launch_suspended_with_local_channel(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
        endpoint: BorrowedHandle<'_>,
        diagnostics: BorrowedHandle<'_>,
        job: &crate::windows_sdk_job::SdkJob,
    ) -> Result<Self, IdentityDenied> {
        let child = Self::launch_suspended_with_inherited_channel(
            executable,
            command_line,
            environment,
            endpoint,
            diagnostics,
            None,
            Some(job.as_handle()),
        )?;
        job.verify_member(child.process_handle())?;
        Ok(child)
    }

    #[cfg(test)]
    pub(crate) fn launch_suspended_with_local_service(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
        endpoint: BorrowedHandle<'_>,
        diagnostics: BorrowedHandle<'_>,
        client_process: BorrowedHandle<'_>,
    ) -> Result<Self, IdentityDenied> {
        Self::launch_suspended_with_inherited_channel(
            executable,
            command_line,
            environment,
            endpoint,
            diagnostics,
            Some(client_process),
            None,
        )
    }

    pub(crate) fn launch_interaction_host(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
        endpoint: BorrowedHandle<'_>,
        diagnostics: BorrowedHandle<'_>,
        job: &crate::windows_sdk_job::SdkJob,
    ) -> Result<Self, IdentityDenied> {
        crate::windows_token::verify_interaction_host_current_identity()
            .map_err(|_| IdentityDenied)?;
        let child = Self::launch_suspended_with_inherited_channel(
            executable,
            command_line,
            environment,
            endpoint,
            diagnostics,
            None,
            Some(job.as_handle()),
        )?;
        crate::windows_token::verify_interaction_host_process_identity(child.process_handle())
            .map_err(|_| IdentityDenied)?;
        job.verify_member(child.process_handle())?;
        Ok(child)
    }

    fn launch_suspended_with_inherited_channel(
        executable: &Path,
        command_line: &OsStr,
        environment: &[(&str, &str)],
        endpoint: BorrowedHandle<'_>,
        diagnostics: BorrowedHandle<'_>,
        client_process: Option<BorrowedHandle<'_>>,
        job: Option<BorrowedHandle<'_>>,
    ) -> Result<Self, IdentityDenied> {
        use windows_sys::Win32::{
            Foundation::{
                DuplicateHandle, GetLastError, DUPLICATE_SAME_ACCESS, ERROR_INSUFFICIENT_BUFFER,
                HANDLE,
            },
            Storage::FileSystem::SYNCHRONIZE,
            System::Threading::{
                DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
                UpdateProcThreadAttribute, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
                PROCESS_QUERY_LIMITED_INFORMATION, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                STARTF_USESTDHANDLES, STARTUPINFOEXW,
            },
            System::WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        };
        if !executable.is_absolute() || !executable.is_file() {
            return Err(IdentityDenied);
        }
        let app = wide(executable.as_os_str())?;
        let mut command = wide(command_line)?;
        let mut token = ptr::null_mut();
        let current = unsafe { GetCurrentProcess() };
        if unsafe { OpenProcessToken(current, TOKEN_QUERY, &mut token) } == 0 {
            return Err(IdentityDenied);
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let descriptors = OwnerRightsCreationDescriptors::from_primary_token(token.as_handle())?;
        let attributes = descriptors.borrow_attributes();

        // Only private duplicates are inheritable. The originals and other
        // fixture resources remain noninheritable and never enter this list.
        let duplicate = |source: BorrowedHandle<'_>| -> Result<OwnedHandle, IdentityDenied> {
            let mut result = ptr::null_mut();
            if unsafe {
                DuplicateHandle(
                    current,
                    source.as_raw_handle(),
                    current,
                    &mut result,
                    0,
                    1,
                    DUPLICATE_SAME_ACCESS,
                )
            } == 0
                || result.is_null()
            {
                return Err(IdentityDenied);
            }
            Ok(unsafe { OwnedHandle::from_raw_handle(result) })
        };
        let input = duplicate(endpoint)?;
        let output = duplicate(diagnostics)?;
        let mut handles: Vec<HANDLE> = vec![input.as_raw_handle(), output.as_raw_handle()];
        // A separate service inherits only reduced process handles in
        // addition to the connected server endpoint and diagnostics.
        let pin = |source: HANDLE| -> Result<OwnedHandle, IdentityDenied> {
            let mut result = ptr::null_mut();
            if unsafe {
                DuplicateHandle(
                    current,
                    source,
                    current,
                    &mut result,
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    1,
                    0,
                )
            } == 0
                || result.is_null()
            {
                return Err(IdentityDenied);
            }
            Ok(unsafe { OwnedHandle::from_raw_handle(result) })
        };
        let client_pin = client_process
            .map(|source| pin(source.as_raw_handle()))
            .transpose()?;
        let issuer_pin = if client_pin.is_some() {
            Some(pin(current)?)
        } else {
            None
        };
        let mut child_environment = environment.to_vec();
        if child_environment.iter().any(|(name, _)| {
            name.eq_ignore_ascii_case("JDC_T011_LOCAL_CLIENT_PIN")
                || name.eq_ignore_ascii_case("JDC_T011_LOCAL_ISSUER_PIN")
        }) {
            return Err(IdentityDenied);
        }
        let client_value;
        let issuer_value;
        if let (Some(client), Some(issuer)) = (&client_pin, &issuer_pin) {
            handles.extend([client.as_raw_handle(), issuer.as_raw_handle()]);
            client_value = (client.as_raw_handle() as usize).to_string();
            issuer_value = (issuer.as_raw_handle() as usize).to_string();
            // These values are indices into the inherited kernel handle
            // table, never independent identity attestations or grants.
            child_environment.push(("JDC_T011_LOCAL_CLIENT_PIN", &client_value));
            child_environment.push(("JDC_T011_LOCAL_ISSUER_PIN", &issuer_value));
        }
        let mut env = environment_block(&child_environment)?;
        // Attribute values must outlive the attribute list. The job handle
        // is not on the inheritable handle list; only the kernel associates
        // the new process with the job during CreateProcessW.
        let job_handles = job.map(|handle| [handle.as_raw_handle()]);
        let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let count = if job.is_some() { 3 } else { 1 };
        let mut needed = 0usize;
        if unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut needed) } != 0
            || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || !(1..=65536).contains(&needed)
        {
            return Err(IdentityDenied);
        }
        let mut storage = vec![0usize; needed.div_ceil(std::mem::size_of::<usize>())];
        let list = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut needed) } == 0 {
            return Err(IdentityDenied);
        }
        struct AttributeList(*mut std::ffi::c_void);
        impl Drop for AttributeList {
            fn drop(&mut self) {
                unsafe { DeleteProcThreadAttributeList(self.0) };
            }
        }
        let _list = AttributeList(list);
        if unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(handles.as_slice()),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        if let Some(job_handles) = &job_handles {
            if unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                    job_handles.as_ptr().cast(),
                    std::mem::size_of_val(job_handles),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } == 0
                || unsafe {
                    UpdateProcThreadAttribute(
                        list,
                        0,
                        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                        (&child_policy as *const u32).cast(),
                        std::mem::size_of_val(&child_policy),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                } == 0
            {
                return Err(IdentityDenied);
            }
        }
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = input.as_raw_handle();
        startup.StartupInfo.hStdOutput = output.as_raw_handle();
        startup.StartupInfo.hStdError = output.as_raw_handle();
        startup.lpAttributeList = list;
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                app.as_ptr(),
                command.as_mut_ptr(),
                attributes.process(),
                attributes.primary_thread(),
                1,
                CREATE_SUSPENDED
                    // A console host could consume the single job slot.
                    // All three standard handles are explicitly inherited.
                    | if job.is_some() { DETACHED_PROCESS } else { CREATE_NO_WINDOW }
                    | CREATE_UNICODE_ENVIRONMENT
                    | EXTENDED_STARTUPINFO_PRESENT,
                env.as_mut_ptr().cast(),
                ptr::null(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        if created == 0 {
            return Err(IdentityDenied);
        }
        Self::from_process_information(info)
    }

    /// Consume one issued ticket and serialize all native I/O and bounded
    /// overlapped pipe disclosure against policy revocation. No caller callback
    /// can leak an owned byte buffer or bypass the service-chosen transport.
    /// The caller must supply its own authenticated, OVERLAPPED native pipe.
    /// No arbitrary client pathname is reopened. This does not independently
    /// establish policy provenance, a trusted root or installed SCM authority.
    pub fn read_regular_into_pipe(
        &self,
        policy: &PolicyFence,
        ticket: &ReadTicket,
        pipe: BorrowedHandle<'_>,
        file: File,
        response_timeout: Duration,
    ) -> Result<(), IdentityDenied> {
        policy
            .execute_once(ticket, || {
                if !self.resumed {
                    return Err(IdentityDenied);
                }
                verify_live_issued_peer_after_read(pipe, self.process_handle())?;
                let client_sid = observe_client_sid_after_read(pipe)?;
                let issuer_sid = observe_process_sid()?;
                if client_sid != issuer_sid {
                    return Err(IdentityDenied);
                }
                let bytes = read_opened_regular(file).map_err(|_| IdentityDenied)?;
                disclose_bounded(pipe, &bytes, response_timeout)
            })
            .map_err(|_| IdentityDenied)?
    }

    pub fn process_handle(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn tid(&self) -> u32 {
        self.tid
    }
    pub fn primary_thread_identity(&self) -> Result<ThreadIdentity, IdentityDenied> {
        if self.resumed {
            return Err(IdentityDenied);
        }
        let stamp =
            ThreadIdentity::capture(self.process.as_handle(), self.primary_thread.as_handle())?;
        if stamp.pid != self.pid || stamp.tid != self.tid {
            return Err(IdentityDenied);
        }
        Ok(stamp)
    }

    pub fn resume(&mut self) -> Result<(), IdentityDenied> {
        if self.resumed || unsafe { ResumeThread(self.primary_thread.as_raw_handle()) } != 1 {
            return Err(IdentityDenied);
        }
        self.resumed = true;
        Ok(())
    }

    pub fn wait_for_exit(&self, duration: Duration) -> Result<(), IdentityDenied> {
        let milliseconds = u32::try_from(duration.as_millis()).map_err(|_| IdentityDenied)?;
        if milliseconds == 0 || milliseconds > 120_000 {
            return Err(IdentityDenied);
        }
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), milliseconds) }
            != WAIT_OBJECT_0
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    pub fn exit_code(&self) -> Result<u32, IdentityDenied> {
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } != WAIT_OBJECT_0 {
            return Err(IdentityDenied);
        }
        let mut code = u32::MAX;
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
            return Err(IdentityDenied);
        }
        Ok(code)
    }
}

impl Drop for IssuedClient {
    fn drop(&mut self) {
        if self.terminate_on_drop
            && unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } != WAIT_OBJECT_0
        {
            unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
            // Bound shutdown: never leave our test/managed child detached.
            // The process HANDLE still closes even if the wait fails.
            unsafe { WaitForSingleObject(self.process.as_raw_handle(), 5_000) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_primary_thread_identity_rejects_other_process_and_stale_creation() {
        let image = std::env::current_exe().unwrap();
        let command = format!("\"{}\"", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let launch = || {
            IssuedClient::launch_suspended(&image, OsStr::new(&command), &[("SystemRoot", &system)])
                .unwrap()
        };
        let child = launch();
        let other = launch();
        let stamp = child.primary_thread_identity().unwrap();
        assert_eq!(stamp.tid, child.tid());
        assert_eq!(stamp.pid, child.pid());
        use windows_sys::Win32::{
            Foundation::{DuplicateHandle, GetLastError, ERROR_ACCESS_DENIED},
            Storage::FileSystem::SYNCHRONIZE,
            System::Threading::THREAD_QUERY_LIMITED_INFORMATION,
        };
        let current = unsafe { GetCurrentProcess() };
        let mut raw = ptr::null_mut();
        assert_ne!(
            unsafe {
                DuplicateHandle(
                    current,
                    child.primary_thread.as_raw_handle(),
                    current,
                    &mut raw,
                    THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    0,
                    0,
                )
            },
            0
        );
        let pin = unsafe { OwnedHandle::from_raw_handle(raw) };
        assert_eq!(unsafe { ResumeThread(pin.as_raw_handle()) }, u32::MAX);
        assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
        let process = child.process_handle().try_clone_to_owned().unwrap();
        stamp.verify(process.as_handle(), pin.as_handle()).unwrap();
        assert!(stamp
            .verify(other.process_handle(), pin.as_handle())
            .is_err());
        assert!(stamp
            .verify(process.as_handle(), other.primary_thread.as_handle())
            .is_err());
        assert!(ThreadIdentity {
            creation: stamp.creation ^ 1,
            ..stamp
        }
        .verify(process.as_handle(), pin.as_handle())
        .is_err());
        drop(child);
        assert!(stamp.verify(process.as_handle(), pin.as_handle()).is_err());
    }

    #[test]
    fn malformed_environment_and_duplicate_variable_names_deny() {
        assert!(environment_block(&[]).is_err());
        assert!(environment_block(&[("A", "1"), ("a", "2")]).is_err());
        assert!(environment_block(&[("A=B", "x")]).is_err());
        assert!(environment_block(&[("A", "x\0y")]).is_err());
        assert!(environment_block(&[("", "x")]).is_err());
    }

    #[test]
    fn launcher_refuses_relative_images_and_embedded_command_nuls() {
        let environment = [("SystemRoot", "C:\\Windows")];
        let image = std::env::current_exe().unwrap();
        assert!(IssuedClient::launch_suspended(
            Path::new("relative-node.exe"),
            OsStr::new("relative-node.exe"),
            &environment,
        )
        .is_err());
        assert!(IssuedClient::launch_suspended(
            &image,
            OsStr::new("node.exe\0--untrusted"),
            &environment,
        )
        .is_err());
    }

    #[test]
    fn inherited_sdk_child_cannot_create_descendants() {
        use windows_sys::Win32::System::Threading::{
            GetProcessMitigationPolicy, ProcessChildProcessPolicy,
        };
        let image = std::env::current_exe().unwrap();
        let command = format!("\"{}\"", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .unwrap();
        let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
        let child = IssuedClient::launch_suspended_with_local_channel(
            &image,
            OsStr::new(&command),
            &[("SystemRoot", &system)],
            nul.as_handle(),
            nul.as_handle(),
            &job,
        )
        .unwrap();
        let mut policy = 0u32;
        assert_ne!(
            unsafe {
                GetProcessMitigationPolicy(
                    child.process_handle().as_raw_handle(),
                    ProcessChildProcessPolicy,
                    (&mut policy as *mut u32).cast(),
                    std::mem::size_of::<u32>(),
                )
            },
            0
        );
        assert_eq!(
            policy & 1,
            1,
            "the actual child token must prohibit child-process creation"
        );
    }

    #[test]
    fn fixture_job_sdk_child_rejects_descendant() {
        if std::env::var("JDC_T011_JOB_CHILD").as_deref() != Ok("1") {
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.env_remove("JDC_T011_JOB_CHILD").args([
            "--exact",
            "windows_issued_client::tests::fixture_job_sdk_child_rejects_descendant",
        ]);
        match command.spawn() {
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("SDK job permitted a descendant");
            }
            Err(error) => assert!(
                matches!(error.raw_os_error(), Some(5 | 1816 | 367)),
                "{error}"
            ),
        }
    }

    #[test]
    fn sdk_job_enforces_descendant_denial_and_terminal_cleanup() {
        let image = std::env::current_exe().unwrap();
        let target = "windows_issued_client::tests::fixture_job_sdk_child_rejects_descendant";
        assert!(std::process::Command::new(&image)
            .args(["--exact", target])
            .env_remove("JDC_T011_JOB_CHILD")
            .status()
            .unwrap()
            .success());
        let command = format!("\"{}\" --exact {target}", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .unwrap();
        let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
        let mut child = IssuedClient::launch_suspended_with_local_channel(
            &image,
            OsStr::new(&command),
            &[("SystemRoot", &system), ("JDC_T011_JOB_CHILD", "1")],
            nul.as_handle(),
            nul.as_handle(),
            &job,
        )
        .unwrap();
        child.resume().unwrap();
        child.wait_for_exit(Duration::from_secs(5)).unwrap();
        assert_eq!(child.exit_code(), Ok(0));
        // Process termination and release of process/thread references are
        // distinct from job accounting. Preserve both terminal checks.
        drop(child);
        job.verify_finished().unwrap();
    }

    // Discriminating nonrelease proof: the existing creation-time launcher
    // must accept an assignment-only job handle, not require authority's
    // control handle. This is a same-token kernel experiment, not SCM origin.
    #[test]
    fn sdk_job_assignment_handle_is_sufficient_without_control_rights() {
        use windows_sys::Win32::{
            Foundation::{DuplicateHandle, GetLastError, ERROR_ACCESS_DENIED},
            System::JobObjects::{
                JobObjectBasicAccountingInformation, QueryInformationJobObject,
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            },
            System::SystemServices::JOB_OBJECT_ASSIGN_PROCESS,
        };
        let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
        let current = unsafe { GetCurrentProcess() };
        let mut raw = ptr::null_mut();
        assert_ne!(
            unsafe {
                DuplicateHandle(
                    current,
                    job.as_handle().as_raw_handle(),
                    current,
                    &mut raw,
                    JOB_OBJECT_ASSIGN_PROCESS,
                    0,
                    0,
                )
            },
            0
        );
        assert!(!raw.is_null());
        let assignment = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut counts = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        assert_eq!(
            unsafe {
                QueryInformationJobObject(
                    assignment.as_raw_handle(),
                    JobObjectBasicAccountingInformation,
                    (&mut counts as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    ptr::null_mut(),
                )
            },
            0
        );
        assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
        let image = std::env::current_exe().unwrap();
        let command = format!("\"{}\"", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .unwrap();
        let child = IssuedClient::launch_suspended_with_inherited_channel(
            &image,
            OsStr::new(&command),
            &[("SystemRoot", &system)],
            nul.as_handle(),
            nul.as_handle(),
            None,
            Some(assignment.as_handle()),
        )
        .expect("assignment-only handle must be sufficient for creation-time membership");
        job.verify_member(child.process_handle()).unwrap();
        drop(assignment);
        assert!(child.exit_code().is_err());
        drop(job);
        child.wait_for_exit(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn sdk_job_handoff_preserves_child_until_authority_closes_last_handle() {
        let image = std::env::current_exe().unwrap();
        let command = format!("\"{}\"", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .unwrap();
        let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
        let child = IssuedClient::launch_suspended_with_local_channel(
            &image,
            OsStr::new(&command),
            &[("SystemRoot", &system)],
            nul.as_handle(),
            nul.as_handle(),
            &job,
        )
        .unwrap();
        let pin = child.process_handle().try_clone_to_owned().unwrap();
        let wrapper = ScmJobFixtureChild {
            child,
            assignment: job.as_handle().try_clone_to_owned().unwrap(),
        };
        wrapper.finish_verified_handoff().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(pin.as_raw_handle(), 0) },
            windows_sys::Win32::Foundation::WAIT_TIMEOUT
        );
        job.verify_member(pin.as_handle()).unwrap();
        drop(job);
        assert_eq!(
            unsafe { WaitForSingleObject(pin.as_raw_handle(), 5000) },
            WAIT_OBJECT_0
        );
    }

    #[test]
    fn sdk_job_ordinary_caller_cannot_relinquish_cleanup() {
        let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
        assert!(IssuedClient::launch_scm_job_fixture(
            job.as_handle().try_clone_to_owned().unwrap()
        )
        .is_err());
        assert!(IssuedClient::launch_scm_resume_fixture(
            job.as_handle().try_clone_to_owned().unwrap()
        )
        .is_err());
        assert!(IssuedClient::launch_scm_sdk_read_fixture(
            job.as_handle().try_clone_to_owned().unwrap()
        )
        .is_err());
        let image = std::env::current_exe().unwrap();
        let command = format!("\"{}\"", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .unwrap();
        let child = IssuedClient::launch_suspended_with_local_channel(
            &image,
            OsStr::new(&command),
            &[("SystemRoot", &system)],
            nul.as_handle(),
            nul.as_handle(),
            &job,
        )
        .unwrap();
        let pin = child.process_handle().try_clone_to_owned().unwrap();
        let wrapper = ScmJobFixtureChild {
            child,
            assignment: job.as_handle().try_clone_to_owned().unwrap(),
        };
        assert!(wrapper.relinquish().is_err());
        assert_eq!(
            unsafe { WaitForSingleObject(pin.as_raw_handle(), 5000) },
            WAIT_OBJECT_0
        );
        // The denied handoff already dropped its creation handles. Release
        // our last process reference before requiring exact job accounting.
        drop(pin);
        job.verify_finished().unwrap();
    }

    #[test]
    fn sdk_job_close_terminates_suspended_child_before_issuer_drop() {
        let image = std::env::current_exe().unwrap();
        let command = format!("\"{}\"", image.display());
        let system = std::env::var("SystemRoot").unwrap();
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .unwrap();
        let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
        let child = IssuedClient::launch_suspended_with_local_channel(
            &image,
            OsStr::new(&command),
            &[("SystemRoot", &system)],
            nul.as_handle(),
            nul.as_handle(),
            &job,
        )
        .unwrap();
        job.verify_member(child.process_handle()).unwrap();
        assert!(
            child.exit_code().is_err(),
            "child must remain suspended and live"
        );
        drop(job);
        child.wait_for_exit(Duration::from_secs(5)).unwrap();
        // Closing the last job handle can terminate with code zero.
        // A live suspended child becoming signaled without ResumeThread
        // or dropping the issuer handle is the required kernel evidence.
        assert!(child.exit_code().is_ok());
    }

    #[test]
    fn complete_sorted_unicode_environment_is_double_terminated() {
        let block = environment_block(&[("Z", "á"), ("SystemRoot", "C:\\Windows")]).unwrap();
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "SystemRoot=C:\\Windows\0Z=á\0\0");
    }
}
