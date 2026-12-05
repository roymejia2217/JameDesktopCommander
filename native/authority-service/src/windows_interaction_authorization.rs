//! Native operator admission for the protected interaction launcher.
use crate::{
    windows_interaction_pipe::{channel_name, grant_bytes, InteractionPipe},
    windows_interaction_session::{SessionLease, SessionRevocation},
    windows_token::InteractiveWorkerToken,
    IdentityDenied,
};
use serde::Deserialize;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ,
    },
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

const REQUEST_BYTES: usize = 48;
const POLICY_BYTES: u64 = 2048;
const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

// Windows local/domain account SIDs only. Groups, built-in service identities,
// ambiguous spellings and cloud-only account formats are not accepted.
pub(super) fn parse_account_sid(text: &str) -> Result<Vec<u8>, IdentityDenied> {
    let tail = text.strip_prefix("S-1-5-21-").ok_or(IdentityDenied)?;
    let mut values = tail.split('-');
    let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    for _ in 0..4 {
        let part = values.next().ok_or(IdentityDenied)?;
        let value: u32 = part.parse().map_err(|_| IdentityDenied)?;
        if value == 0 || value.to_string() != part {
            return Err(IdentityDenied);
        }
        sid.extend_from_slice(&value.to_le_bytes());
    }
    if values.next().is_some() {
        return Err(IdentityDenied);
    }
    Ok(sid)
}

fn require_operator(operator: &[u8], worker: &[u8], peer: &[u8]) -> Result<(), IdentityDenied> {
    if operator == worker || operator != peer {
        return Err(IdentityDenied);
    }
    Ok(())
}

struct OperatorRequest {
    session: u32,
    pid: u32,
    window: u64,
    created: i64,
    seconds: u32,
    channel: String,
}
impl OperatorRequest {
    fn decode(bytes: &[u8]) -> Result<Self, IdentityDenied> {
        let bytes: &[u8; REQUEST_BYTES] = bytes.try_into().map_err(|_| IdentityDenied)?;
        if &bytes[..4] != b"RDO1" {
            return Err(IdentityDenied);
        }
        let session = u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| IdentityDenied)?);
        let pid = u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| IdentityDenied)?);
        let window = u64::from_be_bytes(bytes[12..20].try_into().map_err(|_| IdentityDenied)?);
        let created = i64::from_be_bytes(bytes[20..28].try_into().map_err(|_| IdentityDenied)?);
        let seconds = u32::from_be_bytes(bytes[28..32].try_into().map_err(|_| IdentityDenied)?);
        let channel = bytes[32..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if session == 0 || session == u32::MAX {
            return Err(IdentityDenied);
        }
        grant_bytes(pid, window, created, seconds)?;
        channel_name(&channel)?;
        Ok(Self {
            session,
            pid,
            window,
            created,
            seconds,
            channel,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyWire {
    version: u8,
    operator_sid: String,
    worker_sid: String,
}

fn exact_policy_acl(aces: &[Vec<u8>]) -> bool {
    let mut expected = vec![SYSTEM, ADMINS];
    for ace in aces {
        if ace.len() < 16
            || ace[0..2] != [0, 0]
            || usize::from(u16::from_le_bytes([ace[2], ace[3]])) != ace.len()
            || u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]) != FILE_ALL_ACCESS
        {
            return false;
        }
        let Some(index) = expected.iter().position(|sid| *sid == &ace[8..]) else {
            return false;
        };
        expected.swap_remove(index);
    }
    expected.is_empty()
}

fn open_pinned(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
    let file = OpenOptions::new()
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
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(IdentityDenied);
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(IdentityDenied);
    }
    Ok(file)
}

fn receive_authenticated_request(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
) -> Result<OperatorRequest, IdentityDenied> {
    use crate::windows_bounded_pipe_io as io;
    use std::ptr;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    io::connect_cancellable(pipe.handle(), deadline, Some(cancellation.event()))?;
    let mut frame = [0u8; REQUEST_BYTES];
    io::read_checked_cancellable(
        pipe.handle(),
        &mut frame,
        deadline,
        Some(cancellation.event()),
        &mut |_| {},
        || {
            let peer = crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())?;
            require_operator(operator, worker, &peer)
        },
    )?;
    let mut queued = 0u32;
    if unsafe {
        PeekNamedPipe(
            pipe.handle().as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut queued,
            ptr::null_mut(),
        )
    } == 0
        || queued != 0
        || cancellation.is_revoked()
    {
        return Err(IdentityDenied);
    }
    // The listener is consumed after this request. Later bytes cannot grant
    // another selection or extend the authorized session.
    OperatorRequest::decode(&frame)
}

// Permit the enrolled operator to observe the actual SCM process, not to
// control it. This changes only the dedicated launcher's own kernel object,
// never a desktop, system-wide security policy or another process.
fn launcher_observation_sddl(operator: &[u8]) -> Result<String, IdentityDenied> {
    let sid = crate::windows_interaction_pipe::sid_string(operator)?;
    parse_account_sid(&sid)?;
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;{sid})"
    ))
}
fn launcher_token_observation_sddl(operator: &[u8]) -> Result<String, IdentityDenied> {
    let sid = crate::windows_interaction_pipe::sid_string(operator)?;
    parse_account_sid(&sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0008;;;{sid})"))
}

fn launcher_observation_descriptors(
    operator: Option<&[u8]>,
    host: Option<&[u8]>,
    worker: Option<&[u8]>,
) -> Result<(String, String), IdentityDenied> {
    const BASE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    let (mut process_sddl, mut token_sddl) = match operator {
        Some(operator) => (
            launcher_observation_sddl(operator)?,
            launcher_token_observation_sddl(operator)?,
        ),
        None => (BASE.into(), BASE.into()),
    };
    if let Some(host) = host {
        let sid = crate::windows_interaction_pipe::sid_string(host)?;
        if host != crate::windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?
            || Some(host) == operator
            || Some(host) == worker
        {
            return Err(IdentityDenied);
        }
        token_sddl.push_str(&format!("(A;;0x0008;;;{sid})"));
        process_sddl.push_str(&format!("(A;;0x00101000;;;{sid})"));
    }
    if let Some(worker) = worker {
        if Some(worker) == operator {
            return Err(IdentityDenied);
        }
        let sid = crate::windows_interaction_pipe::sid_string(worker)?;
        parse_account_sid(&sid)?;
        // The worker verifies the SCM PID and liveness; no token access.
        process_sddl.push_str(&format!("(A;;0x00101000;;;{sid})"));
    }
    Ok((process_sddl, token_sddl))
}

#[cfg(feature = "scm-interaction-proof")]
fn configure_operator_process_observation(operator: &[u8]) -> Result<(), IdentityDenied> {
    configure_launcher_process_observation(Some(operator), None, None)
}

pub(super) fn configure_launcher_process_observation(
    operator: Option<&[u8]>,
    host: Option<&[u8]>,
    worker: Option<&[u8]>,
) -> Result<(), IdentityDenied> {
    use std::ptr;
    use windows_sys::Win32::{
        Security::TOKEN_QUERY,
        Storage::FileSystem::WRITE_DAC,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    crate::windows_token::require_interaction_launcher_identity().map_err(|_| IdentityDenied)?;
    let current = unsafe { GetCurrentProcess() };
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(current, TOKEN_QUERY | WRITE_DAC, &mut raw) } == 0 || raw.is_null()
    {
        return Err(IdentityDenied);
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    // Only the dedicated service's own verified token: query, never
    // duplicate/impersonate/assign/adjust. No other token is selected.
    let (process_sddl, token_sddl) = launcher_observation_descriptors(operator, host, worker)?;
    set_observation_dacl(token.as_raw_handle(), &token_sddl)?;
    set_observation_dacl(current, &process_sddl)
}

pub(super) fn set_observation_dacl(
    handle: windows_sys::Win32::Foundation::HANDLE,
    sddl: &str,
) -> Result<(), IdentityDenied> {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
        },
    };
    let descriptor: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            1,
            &mut raw,
            ptr::null_mut(),
        )
    } == 0
        || raw.is_null()
    {
        return Err(IdentityDenied);
    }
    struct Descriptor(*mut std::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0) };
        }
    }
    let descriptor = Descriptor(raw);
    if unsafe { SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, descriptor.0) } == 0 {
        return Err(IdentityDenied);
    }
    Ok(())
}

// A provisional ACK is not a grant. The same authenticated account must
// receive it and return a receipt while the session is still eligible.
fn confirm_operator_receipt(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
    live: impl Fn() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    live()?;
    if cancellation.is_revoked() {
        return Err(IdentityDenied);
    }
    pipe.write(b"A", deadline)?;
    let mut receipt = [0u8; 1];
    crate::windows_bounded_pipe_io::read_checked_cancellable(
        pipe.handle(),
        &mut receipt,
        deadline,
        Some(cancellation.event()),
        &mut |_| {},
        || {
            let peer = crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())?;
            require_operator(operator, worker, &peer)
        },
    )?;
    if receipt != *b"B" || cancellation.is_revoked() {
        return Err(IdentityDenied);
    }
    live()
}

// Readiness is a separate authenticated phase, after worker bootstrap and
// the host's actual listener bind. An operator abandoning this phase cannot
// leave a usable session behind.
fn confirm_operator_ready(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
    live: impl Fn() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let check = || {
        if cancellation.is_revoked() {
            return Err(IdentityDenied);
        }
        live()
    };
    check()?;
    pipe.write(b"R", deadline)?;
    let mut receipt = [0u8; 1];
    crate::windows_bounded_pipe_io::read_checked_cancellable(
        pipe.handle(),
        &mut receipt,
        deadline,
        Some(cancellation.event()),
        &mut |_| {},
        || {
            let peer = crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())?;
            require_operator(operator, worker, &peer)
        },
    )?;
    if receipt != *b"C" {
        return Err(IdentityDenied);
    }
    check()?;
    pipe.write(b"D", deadline)?;
    check()
}

// Nonshipping account admission proof: exercise the exact protected pipe
// ACL and last-writer verifier, but never select a real target or issue a worker.
#[cfg(feature = "scm-interaction-proof")]
pub(super) fn prove_operator_identity(
    operator: &[u8],
    worker: &[u8],
    channel: &str,
    cancellation: &SessionRevocation,
    ready: impl FnOnce() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    require_operator(operator, worker, operator)?;
    configure_operator_process_observation(operator)?;
    let mut pipe = InteractionPipe::create_operator(operator)?;
    pipe.bind_revocation(cancellation.clone());
    ready()?;
    let end = crate::windows_bounded_pipe_io::deadline(Duration::from_secs(30))?;
    let request = receive_authenticated_request(&pipe, cancellation, end, operator, worker)?;
    if request.session != 1
        || request.pid != 42
        || request.window != 123
        || request.created != 456
        || request.seconds != 60
        || request.channel != channel
    {
        return Err(IdentityDenied);
    }
    confirm_operator_receipt(&pipe, cancellation, end, operator, worker, || Ok(()))
}

#[cfg(feature = "scm-interaction-proof")]
pub(super) fn operator_identity_client(
    sid: &str,
    channel: &str,
    expect_denied: bool,
) -> Result<(), u8> {
    let denied = |_| 1u8;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    };
    let sid = parse_account_sid(sid).map_err(denied)?;
    if crate::windows_pipe_peer::observe_process_sid().map_err(denied)? != sid {
        return Err(1);
    }
    channel_name(channel).map_err(denied)?;
    if expect_denied {
        let opened = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(r"\\.\pipe\RDesktopCommander.Operator.v1");
        return match opened {
            Err(e) if e.raw_os_error() == Some(5) => Ok(()),
            _ => Err(1),
        };
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&channel[i * 2..i * 2 + 2], 16).map_err(|_| 1u8)?;
    }
    let selection = OperatorWindowSelection {
        session_id: 1,
        process_id: 42,
        window: 123,
        process_creation_time: 456,
        duration_seconds: 60,
        channel: id,
    };
    prove_read_only_observation().map_err(|_| 110u8)?;
    // Exercise the production client, including SCM/process/token and
    // pipe-server attestation, not a fixture-specific positive path.
    let mut stage = 0;
    request_operator_window_checked(&selection, false, |value| stage = value)
        .map_err(|_| 100 + stage)
}

#[cfg(feature = "scm-interaction-proof")]
fn prove_read_only_observation() -> Result<(), IdentityDenied> {
    use std::{ffi::OsStr, ptr};
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_ACCESS_DENIED},
        Security::{
            TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_GROUPS, TOKEN_ADJUST_PRIVILEGES,
            TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
            TOKEN_QUERY,
        },
        Storage::FileSystem::{WRITE_DAC, WRITE_OWNER},
        System::Threading::{
            OpenProcessToken, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_SET_INFORMATION,
            PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, PROCESS_VM_OPERATION,
            PROCESS_VM_READ, PROCESS_VM_WRITE,
        },
    };
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|_| IdentityDenied)?;
    let service = manager
        .open_service(
            "RDesktopCommanderInteractionLauncher",
            ServiceAccess::QUERY_STATUS,
        )
        .map_err(|_| IdentityDenied)?;
    let pid = service
        .query_status()
        .map_err(|_| IdentityDenied)?
        .process_id
        .ok_or(IdentityDenied)?;
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    for access in [
        PROCESS_DUP_HANDLE,
        PROCESS_VM_READ,
        PROCESS_VM_WRITE,
        PROCESS_VM_OPERATION,
        PROCESS_CREATE_THREAD,
        PROCESS_TERMINATE,
        PROCESS_SUSPEND_RESUME,
        PROCESS_SET_INFORMATION,
        PROCESS_SET_QUOTA,
        WRITE_DAC,
        WRITE_OWNER,
    ] {
        let raw = unsafe { OpenProcess(access, 0, pid) };
        if !raw.is_null() {
            drop(unsafe { OwnedHandle::from_raw_handle(raw) });
            return Err(IdentityDenied);
        }
        if unsafe { GetLastError() } != ERROR_ACCESS_DENIED {
            return Err(IdentityDenied);
        }
    }
    let mut query = ptr::null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut query) } == 0
        || query.is_null()
    {
        return Err(IdentityDenied);
    }
    let _query = unsafe { OwnedHandle::from_raw_handle(query) };
    for access in [
        TOKEN_DUPLICATE,
        TOKEN_IMPERSONATE,
        TOKEN_ASSIGN_PRIMARY,
        TOKEN_ADJUST_PRIVILEGES,
        TOKEN_ADJUST_GROUPS,
        TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID,
        WRITE_DAC,
        WRITE_OWNER,
    ] {
        let mut raw = ptr::null_mut();
        if unsafe { OpenProcessToken(process.as_raw_handle(), access, &mut raw) } != 0 {
            if !raw.is_null() {
                drop(unsafe { OwnedHandle::from_raw_handle(raw) });
            }
            return Err(IdentityDenied);
        }
        if unsafe { GetLastError() } != ERROR_ACCESS_DENIED {
            return Err(IdentityDenied);
        }
    }
    Ok(())
}

/// Retain the administrator-owned policy and installation handles for the
/// whole operator-approved session. This is OS-principal authorization, not
/// proof of a human gesture. Protected ingress must run under a distinct
/// unprivileged identity; an administrator controlling the machine is trusted.
pub(super) struct OperatorPolicy {
    operator: Vec<u8>,
    worker: Vec<u8>,
    _root: File,
    _image: File,
    _policy: File,
}

impl OperatorPolicy {
    pub(super) fn load_installed() -> Result<Self, IdentityDenied> {
        crate::windows_token::require_interaction_launcher_identity()
            .map_err(|_| IdentityDenied)?;
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        let root = image.parent().ok_or(IdentityDenied)?;
        let program_files =
            std::path::PathBuf::from(std::env::var_os("ProgramFiles").ok_or(IdentityDenied)?);
        if root.parent() != Some(program_files.as_path())
            || !matches!(
                root.file_name().and_then(|n| n.to_str()),
                Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
            )
            || image.file_name().and_then(|n| n.to_str())
                != Some("RDesktopCommander.InteractionLauncher.exe")
            || std::fs::symlink_metadata(&program_files)
                .map_err(|_| IdentityDenied)?
                .file_attributes()
                & FILE_ATTRIBUTE_REPARSE_POINT
                != 0
        {
            return Err(IdentityDenied);
        }
        let root_pin = open_pinned(root, true)?;
        let image_pin = open_pinned(&image, false)?;
        let policy_pin = open_pinned(&root.join("interaction-policy.json"), false)?;
        if !exact_policy_acl(&crate::windows_acl_snapshot::trusted_file_aces(
            &policy_pin,
        )?) {
            return Err(IdentityDenied);
        }
        let mut bytes = Vec::new();
        (&policy_pin)
            .take(POLICY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| IdentityDenied)?;
        if bytes.is_empty() || bytes.len() as u64 > POLICY_BYTES {
            return Err(IdentityDenied);
        }
        let policy: PolicyWire = serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
        if policy.version != 1 {
            return Err(IdentityDenied);
        }
        let operator = parse_account_sid(&policy.operator_sid)?;
        let worker = parse_account_sid(&policy.worker_sid)?;
        require_operator(&operator, &worker, &operator)?;
        // All executable and directory ACLs are checked on retained handles.
        // Neither the operator nor the worker may mutate this protected layout.
        for file in [&root_pin, &image_pin] {
            if !crate::windows_issued_client::CrossSessionInteractionWorker::exact_image_acl(
                &crate::windows_acl_snapshot::trusted_file_aces(file)?,
                &worker,
            ) {
                return Err(IdentityDenied);
            }
        }
        Ok(Self {
            operator,
            worker,
            _root: root_pin,
            _image: image_pin,
            _policy: policy_pin,
        })
    }

    pub(super) fn listen(
        &self,
        cancellation: SessionRevocation,
    ) -> Result<InteractionPipe, IdentityDenied> {
        let host = crate::windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
        configure_launcher_process_observation(
            Some(&self.operator),
            Some(&host),
            Some(&self.worker),
        )?;
        let mut pipe = InteractionPipe::create_operator(&self.operator)?;
        pipe.bind_revocation(cancellation);
        Ok(pipe)
    }

    pub(super) fn receive(
        &self,
        pipe: InteractionPipe,
        cancellation: &SessionRevocation,
    ) -> Result<OperatorSelection, IdentityDenied> {
        let deadline = crate::windows_bounded_pipe_io::deadline(Duration::from_secs(30))?;
        let request = receive_authenticated_request(
            &pipe,
            cancellation,
            deadline,
            &self.operator,
            &self.worker,
        )?;
        let lease = SessionLease::admit(
            request.session,
            Duration::from_secs(u64::from(request.seconds)),
        )?;
        let token = InteractiveWorkerToken::acquire(&lease).map_err(|_| IdentityDenied)?;
        if token.user_sid() != self.worker {
            return Err(IdentityDenied);
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                request.pid,
            )
        };
        if raw.is_null() {
            return Err(IdentityDenied);
        }
        let selected = unsafe { OwnedHandle::from_raw_handle(raw) };
        let (mut created, mut exited, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if unsafe {
            GetProcessTimes(
                selected.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        if ticks != request.created as u64 {
            return Err(IdentityDenied);
        }
        token
            .verify_worker(selected.as_handle(), &lease)
            .map_err(|_| IdentityDenied)?;
        if cancellation.is_revoked() {
            return Err(IdentityDenied);
        }
        Ok(OperatorSelection {
            lease,
            selected,
            window: request.window,
            channel: request.channel,
            pipe,
            deadline,
            operator: self.operator.clone(),
            worker: self.worker.clone(),
        })
    }
}

/// Explicit selection for the local operator client. The channel is a
/// non-secret correlation identifier; it is never an authorization credential.
pub struct OperatorWindowSelection {
    pub session_id: u32,
    pub process_id: u32,
    pub window: u64,
    pub process_creation_time: i64,
    pub duration_seconds: u32,
    pub channel: [u8; 16],
}
impl OperatorWindowSelection {
    /// Validate the exact wire bounds before asking an operator to approve.
    pub fn validate(&self) -> Result<(), IdentityDenied> {
        self.encode().map(|_| ())
    }

    fn encode(&self) -> Result<[u8; REQUEST_BYTES], IdentityDenied> {
        let mut frame = [0; REQUEST_BYTES];
        frame[..4].copy_from_slice(b"RDO1");
        frame[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        frame[8..12].copy_from_slice(&self.process_id.to_be_bytes());
        frame[12..20].copy_from_slice(&self.window.to_be_bytes());
        frame[20..28].copy_from_slice(&self.process_creation_time.to_be_bytes());
        frame[28..32].copy_from_slice(&self.duration_seconds.to_be_bytes());
        frame[32..].copy_from_slice(&self.channel);
        OperatorRequest::decode(&frame)?;
        Ok(frame)
    }
}

/// Submit one selection to the already-running, fixed SCM launcher. The
/// actual server process must match SCM and its kernel service identity
/// before any selection is disclosed. Success means authenticated admission
/// and observed worker/host readiness, not a guarantee of future liveness.
/// No service registration, elevation, reconnect or action retry.
pub fn request_operator_window(selection: &OperatorWindowSelection) -> Result<(), IdentityDenied> {
    request_operator_window_checked(selection, true, |_| {})
}

fn request_operator_window_checked(
    selection: &OperatorWindowSelection,
    await_ready: bool,
    mut stage: impl FnMut(u8),
) -> Result<(), IdentityDenied> {
    use crate::windows_bounded_pipe_io as io;
    use std::{ffi::OsStr, ptr};
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
        Storage::FileSystem::{
            CreateFileW, WriteFile, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
            FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
            SYNCHRONIZE,
        },
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Threading::{GetProcessId, WaitForSingleObject},
            IO::OVERLAPPED,
        },
    };
    stage(1);
    let frame = selection.encode()?;
    stage(2);
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|_| IdentityDenied)?;
    let service = manager
        .open_service(
            "RDesktopCommanderInteractionLauncher",
            ServiceAccess::QUERY_STATUS,
        )
        .map_err(|_| IdentityDenied)?;
    let status = service.query_status().map_err(|_| IdentityDenied)?;
    let pid = status
        .process_id
        .filter(|pid| *pid != 0)
        .ok_or(IdentityDenied)?;
    if status.current_state != ServiceState::Running {
        return Err(IdentityDenied);
    }
    stage(3);
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    stage(4);
    crate::windows_token::require_interaction_launcher_process_identity(process.as_handle())
        .map_err(|_| IdentityDenied)?;
    stage(5);
    let name: Vec<u16> = r"\\.\pipe\RDesktopCommander.Operator.v1"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(IdentityDenied);
    }
    let pipe = unsafe { OwnedHandle::from_raw_handle(raw) };
    let attest = || {
        let mut server = 0u32;
        let status = service.query_status().map_err(|_| IdentityDenied)?;
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
            || server != pid
            || unsafe { GetProcessId(process.as_raw_handle()) } != pid
            || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
            || status.current_state != ServiceState::Running
            || status.process_id != Some(pid)
        {
            return Err(IdentityDenied);
        }
        crate::windows_token::require_interaction_launcher_process_identity(process.as_handle())
            .map_err(|_| IdentityDenied)
    };
    stage(6);
    attest()?;
    let end = io::deadline(Duration::from_secs(30))?;
    let write = |bytes: &[u8], end| -> Result<(), IdentityDenied> {
        attest()?;
        let event = io::event()?;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.as_raw_handle();
        let millis = io::remaining(end)?;
        let started = unsafe {
            WriteFile(
                pipe.as_raw_handle(),
                bytes.as_ptr(),
                bytes.len() as u32,
                ptr::null_mut(),
                &mut ov,
            )
        };
        if io::finish(pipe.as_handle(), &mut ov, started, millis, |_| {})? != bytes.len() {
            return Err(IdentityDenied);
        }
        Ok(())
    };
    stage(7);
    write(&frame, end)?;
    stage(8);
    let mut ack = [0u8; 1];
    io::read_checked(pipe.as_handle(), &mut ack, end, &mut |_| {}, &attest)?;
    if ack != *b"A" {
        return Err(IdentityDenied);
    }
    // Receipt submission, not worker/action readiness. An interrupted
    // submission is terminal; the caller must never automatically replay.
    stage(9);
    write(b"B", end)?;
    if !await_ready {
        return Ok(());
    }
    // The admission deadline is separate. Bound readiness by the requested
    // lease and the native startup ceiling; do not renew or retry the grant.
    let ready_end = io::deadline(Duration::from_secs(u64::from(
        selection.duration_seconds.min(120),
    )))?;
    stage(10);
    io::read_checked(pipe.as_handle(), &mut ack, ready_end, &mut |_| {}, &attest)?;
    if ack != *b"R" {
        return Err(IdentityDenied);
    }
    stage(11);
    write(b"C", ready_end)?;
    io::read_checked(pipe.as_handle(), &mut ack, ready_end, &mut |_| {}, &attest)?;
    if ack != *b"D" {
        return Err(IdentityDenied);
    }
    attest()
}

pub(super) struct OperatorSelection {
    lease: SessionLease,
    selected: OwnedHandle,
    window: u64,
    channel: String,
    pipe: InteractionPipe,
    deadline: std::time::Instant,
    operator: Vec<u8>,
    worker: Vec<u8>,
}
impl OperatorSelection {
    pub(super) fn revocation(&self) -> SessionRevocation {
        self.lease.revocation()
    }
    // The SCM control handler must bind revocation before the operator
    // receives admission. The retained pipe later confirms actual readiness.
    pub(super) fn acknowledge(self) -> Result<GrantedSelection, IdentityDenied> {
        confirm_operator_receipt(
            &self.pipe,
            &self.lease.revocation(),
            self.deadline,
            &self.operator,
            &self.worker,
            || self.lease.check_worker(self.selected.as_handle()),
        )?;
        Ok(GrantedSelection {
            lease: self.lease,
            selected: self.selected,
            window: self.window,
            channel: self.channel,
            ready: OperatorReady {
                pipe: self.pipe,
                operator: self.operator,
                worker: self.worker,
            },
        })
    }
}

pub(super) struct OperatorReady {
    pipe: InteractionPipe,
    operator: Vec<u8>,
    worker: Vec<u8>,
}
impl OperatorReady {
    pub(super) fn confirm(
        self,
        revocation: &SessionRevocation,
        ceiling: std::time::Instant,
        live: impl Fn() -> Result<(), IdentityDenied>,
    ) -> Result<(), IdentityDenied> {
        let end = crate::windows_bounded_pipe_io::deadline(Duration::from_secs(5))?.min(ceiling);
        confirm_operator_ready(
            &self.pipe,
            revocation,
            end,
            &self.operator,
            &self.worker,
            live,
        )
    }
}

pub(super) struct GrantedSelection {
    pub(super) lease: SessionLease,
    pub(super) selected: OwnedHandle,
    pub(super) window: u64,
    pub(super) channel: String,
    pub(super) ready: OperatorReady,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(rid: u32) -> Vec<u8> {
        parse_account_sid(&format!("S-1-5-21-11-22-33-{rid}")).unwrap()
    }

    #[test]
    fn operator_admission_requires_authenticated_receipt_before_grant() {
        use crate::windows_bounded_pipe_io as io;
        use std::{
            io::{Read, Write},
            thread,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid(1002);
        for (receipt, accepted) in [(Some(b'B'), true), (Some(b'X'), false), (None, false)] {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!(r"\\.\pipe\RDC-410-receipt-{}-{stamp}", std::process::id());
            let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
            let client = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .access_mode(
                        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    )
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                let mut provisional = [0u8; 1];
                client.read_exact(&mut provisional).unwrap();
                assert_eq!(provisional, *b"A");
                if let Some(receipt) = receipt {
                    client.write_all(&[receipt]).unwrap();
                }
            });
            let cancellation = SessionRevocation::new(0).unwrap();
            let deadline = io::deadline(Duration::from_secs(5)).unwrap();
            io::connect_cancellable(pipe.handle(), deadline, Some(cancellation.event())).unwrap();
            let verdict =
                confirm_operator_receipt(&pipe, &cancellation, deadline, &actual, &worker, || {
                    Ok(())
                });
            assert_eq!(verdict.is_ok(), accepted);
            drop(pipe);
            client.join().unwrap();
        }
    }

    #[test]
    fn readiness_requires_live_authenticated_final_receipt() {
        use crate::windows_bounded_pipe_io as io;
        use std::{
            io::{Read, Write},
            thread,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid(1002);
        for (index, receipt) in [Some(b'C'), Some(b'X'), None].into_iter().enumerate() {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!(
                r"\\.\pipe\RDC-410-ready-{}-{stamp}-{index}",
                std::process::id()
            );
            let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
            let client = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .access_mode(
                        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    )
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                let mut marker = [0u8; 1];
                client.read_exact(&mut marker).unwrap();
                assert_eq!(marker, *b"R");
                if let Some(receipt) = receipt {
                    client.write_all(&[receipt]).unwrap();
                    if receipt == b'C' {
                        client.read_exact(&mut marker).unwrap();
                        assert_eq!(marker, *b"D");
                    }
                }
            });
            let cancellation = SessionRevocation::new(0).unwrap();
            let deadline = io::deadline(Duration::from_secs(5)).unwrap();
            io::connect_cancellable(pipe.handle(), deadline, Some(cancellation.event())).unwrap();
            let verdict =
                confirm_operator_ready(&pipe, &cancellation, deadline, &actual, &worker, || Ok(()));
            assert_eq!(verdict.is_ok(), receipt == Some(b'C'));
            drop(pipe);
            client.join().unwrap();
        }
    }

    #[test]
    fn launcher_observation_dacl_grants_only_query_and_synchronize() {
        let operator = sid(1001);
        assert_eq!(
            launcher_observation_sddl(&operator).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;S-1-5-21-11-22-33-1001)"
        );
        assert!(launcher_observation_sddl(SYSTEM).is_err());
        assert!(launcher_observation_sddl(ADMINS).is_err());
        assert_eq!(
            launcher_token_observation_sddl(&operator).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0008;;;S-1-5-21-11-22-33-1001)"
        );
        assert!(launcher_token_observation_sddl(SYSTEM).is_err());
        assert!(launcher_token_observation_sddl(ADMINS).is_err());
    }

    #[test]
    fn worker_observes_only_launcher_process_not_its_token() {
        let operator = sid(1001);
        let worker = sid(1002);
        let (process, token) =
            launcher_observation_descriptors(Some(&operator), None, Some(&worker)).unwrap();
        assert_eq!(process, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;S-1-5-21-11-22-33-1001)(A;;0x00101000;;;S-1-5-21-11-22-33-1002)");
        assert_eq!(
            token,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0008;;;S-1-5-21-11-22-33-1001)"
        );
        let (process, token) = launcher_observation_descriptors(None, None, Some(&worker)).unwrap();
        assert_eq!(
            process,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;S-1-5-21-11-22-33-1002)"
        );
        assert_eq!(token, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        assert!(launcher_observation_descriptors(Some(&operator), None, Some(&operator)).is_err());
        assert!(launcher_observation_descriptors(None, None, Some(SYSTEM)).is_err());
        assert!(launcher_observation_descriptors(None, None, Some(ADMINS)).is_err());
    }

    #[test]
    fn operator_must_be_an_independently_provisioned_account() {
        let operator = sid(1001);
        let worker = sid(1002);
        assert!(require_operator(&operator, &worker, &operator).is_ok());
        assert!(require_operator(&operator, &worker, &worker).is_err());
        assert!(require_operator(&operator, &operator, &operator).is_err());
        assert!(require_operator(&operator, &worker, &sid(1003)).is_err());
        for invalid in [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-01-2-3-1001",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1001-2",
        ] {
            assert!(parse_account_sid(invalid).is_err());
        }
    }

    #[test]
    fn protected_policy_acl_rejects_other_writers_and_inheritance() {
        let ace = |sid: &[u8], flags: u8| {
            let mut bytes = vec![0, flags];
            bytes.extend_from_slice(&((sid.len() + 8) as u16).to_le_bytes());
            bytes.extend_from_slice(&FILE_ALL_ACCESS.to_le_bytes());
            bytes.extend_from_slice(sid);
            bytes
        };
        let system = ace(SYSTEM, 0);
        let admins = ace(ADMINS, 0);
        assert!(exact_policy_acl(&[system.clone(), admins.clone()]));
        assert!(!exact_policy_acl(&[
            system.clone(),
            admins.clone(),
            ace(&sid(1001), 0)
        ]));
        assert!(!exact_policy_acl(&[system.clone(), ace(ADMINS, 0x10)]));
        assert!(!exact_policy_acl(&[system.clone(), system]));
        assert!(!exact_policy_acl(&[admins]));
    }

    #[test]
    fn native_operator_transport_authenticates_actual_last_writer_and_denies_extra_frames() {
        use crate::windows_bounded_pipe_io as io;
        use std::{
            io::{Read, Write},
            thread,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let other = sid(1002);
        assert_ne!(actual, other);
        for (expected, worker, extra, allowed) in [
            (&actual, &other, false, true),
            (&actual, &actual, false, false),
            (&other, &actual, false, false),
            (&actual, &other, true, false),
        ] {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            // The ordinary test process cannot assign SYSTEM as pipe owner.
            // Exercise actual last-writer authentication on a disposable pipe;
            // the protected SCM DACL requires a separate System-host proof.
            let name = format!(r"\\.\pipe\RDC-410-operator-{}-{stamp}", std::process::id());
            let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
            let mut frame = OperatorWindowSelection {
                session_id: 1,
                process_id: 42,
                window: 123,
                process_creation_time: 456,
                duration_seconds: 60,
                channel: [0xa5; 16],
            }
            .encode()
            .unwrap()
            .to_vec();
            if extra {
                frame.push(0);
            }
            let client = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .access_mode(
                        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    )
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                client.write_all(&frame).unwrap();
                // Retain the connected peer until the server makes a verdict.
                assert!(matches!(client.read(&mut [0u8; 1]), Ok(0) | Err(_)));
            });
            let cancellation = SessionRevocation::new(0).unwrap();
            let result = receive_authenticated_request(
                &pipe,
                &cancellation,
                io::deadline(Duration::from_secs(5)).unwrap(),
                expected,
                worker,
            );
            assert_eq!(result.is_ok(), allowed);
            drop(pipe);
            client.join().unwrap();
        }
    }

    #[test]
    fn operator_request_is_exactly_one_bounded_window_selection() {
        let mut bytes = [0u8; 48];
        bytes[..4].copy_from_slice(b"RDO1");
        bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&42u32.to_be_bytes());
        bytes[12..20].copy_from_slice(&123u64.to_be_bytes());
        bytes[20..28].copy_from_slice(&456i64.to_be_bytes());
        bytes[28..32].copy_from_slice(&60u32.to_be_bytes());
        bytes[32..].fill(0xA5);
        let request = OperatorRequest::decode(&bytes).unwrap();
        assert_eq!(request.session, 1);
        assert_eq!(request.pid, 42);
        assert_eq!(request.window, 123);
        assert_eq!(request.created, 456);
        assert_eq!(request.seconds, 60);
        assert_eq!(request.channel, "a5".repeat(16));
        for length in 0..bytes.len() {
            assert!(OperatorRequest::decode(&bytes[..length]).is_err());
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(OperatorRequest::decode(&extra).is_err());
        for (start, end) in [
            (0, 4),
            (4, 8),
            (8, 12),
            (12, 20),
            (20, 28),
            (28, 32),
            (32, 48),
        ] {
            let mut bad = bytes;
            bad[start..end].fill(0);
            assert!(OperatorRequest::decode(&bad).is_err());
        }
        bytes[28..32].copy_from_slice(&3601u32.to_be_bytes());
        assert!(OperatorRequest::decode(&bytes).is_err());
    }
}
