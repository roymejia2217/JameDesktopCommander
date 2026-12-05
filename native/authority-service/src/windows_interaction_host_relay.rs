//! Native host relay for a single independently authorized interaction lease.
//! No caller-selected process, filesystem authority or ambient shell access.
use crate::{
    windows_bounded_pipe_io as io,
    windows_interaction_pipe::InteractionPipe,
    windows_interaction_session::SessionRevocation,
    windows_interaction_startup::{StartupBudget, StartupTiming},
    windows_issued_client::AdmittedInteractionWorker,
    IdentityDenied,
};
use serde::{Deserialize, Deserializer};
use std::{
    cell::RefCell,
    ffi::OsStr,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};
use windows_service::{
    service::{Service, ServiceAccess, ServiceStartType, ServiceState, ServiceType},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::WAIT_TIMEOUT,
    System::{
        Pipes::PeekNamedPipe,
        Threading::{
            GetProcessId, OpenProcess, WaitForMultipleObjects, WaitForSingleObject,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        },
    },
};

const MAX_REQUEST: usize = 32 * 1024;
const MAX_REPLY: usize = 8 * 1024 * 1024;
const HOST_SERVICE: &str = "RDesktopCommanderInteractionHost";

fn present_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(tag = "method", deny_unknown_fields)]
enum Request {
    #[serde(rename = "inspect", rename_all = "camelCase")]
    Inspect { max_depth: u32, max_elements: u32 },
    #[serde(rename = "act", rename_all = "camelCase")]
    Act {
        snapshot_id: String,
        element_id: String,
        kind: Action,
        #[serde(default, deserialize_with = "present_string")]
        value: Option<String>,
    },
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
enum Action {
    Invoke,
    SetValue,
    Focus,
    Select,
    Toggle,
    Expand,
    Collapse,
    ScrollIntoView,
}

fn validate_request(bytes: &[u8]) -> Result<(), IdentityDenied> {
    if !(1..=MAX_REQUEST).contains(&bytes.len()) {
        return Err(IdentityDenied);
    }
    let valid = match serde_json::from_slice::<Request>(bytes).map_err(|_| IdentityDenied)? {
        Request::Inspect {
            max_depth,
            max_elements,
        } => (1..=8).contains(&max_depth) && (1..=500).contains(&max_elements),
        Request::Act {
            snapshot_id,
            element_id,
            kind,
            value,
        } => {
            snapshot_id.len() == 32
                && snapshot_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && element_id.strip_prefix('e').is_some_and(|id| {
                    (1..=3).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
                })
                && match value {
                    Some(value) => {
                        kind == Action::SetValue
                            && value.encode_utf16().count() <= 4096
                            && !value.contains('\0')
                    }
                    None => kind != Action::SetValue,
                }
        }
    };
    if valid {
        Ok(())
    } else {
        Err(IdentityDenied)
    }
}

/// Read the bounded request under the retained peer and revocation fence.
/// Never send a second request or retry an uncertain exchange.
fn relay_once(
    pipe: &InteractionPipe,
    end: Instant,
    idle_stop: Option<&SessionRevocation>,
    mut attest: impl FnMut() -> Result<(), IdentityDenied>,
    mut live: impl FnMut() -> Result<(), IdentityDenied>,
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, IdentityDenied>,
) -> Result<bool, IdentityDenied> {
    let mut header = [0; 4];
    if let Err(error) = pipe.read(&mut header, end, &mut attest) {
        // Only idle/pre-dispatch cancellation may be a successful stop.
        // Once any semantic exchange enters, retain its original verdict.
        if idle_stop.is_some_and(SessionRevocation::stopped_by_control) {
            return Ok(false);
        }
        return Err(error);
    }
    let size = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_REQUEST).contains(&size) {
        return Err(IdentityDenied);
    }
    // Once the header arrives, grant at most 15 seconds to complete a frame.
    let frame_end = end.min(io::deadline(Duration::from_secs(15))?);
    let mut request = vec![0; size];
    pipe.read(&mut request, frame_end, &mut attest)?;
    validate_request(&request)?;
    let mut available = 0u32;
    if unsafe {
        PeekNamedPipe(
            pipe.handle().as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        )
    } == 0
        || available != 0
    {
        return Err(IdentityDenied);
    }
    attest()?;
    live()?;
    let reply = exchange(&request)?;
    if !(1..=MAX_REPLY).contains(&reply.len()) {
        return Err(IdentityDenied);
    }
    live()?;
    let reply_end = io::deadline(Duration::from_secs(15))?;
    pipe.write(&(reply.len() as u32).to_be_bytes(), reply_end)?;
    for chunk in reply.chunks(16 * 1024) {
        live()?;
        pipe.write(chunk, reply_end)?;
    }
    live()?;
    Ok(true)
}

/// Pin the SCM-observed process, not a client-supplied PID or claimed SID.
/// The protected host service is separate from both operator and worker.
struct HostPeer<'a> {
    service: &'a Service,
    process: OwnedHandle,
    sid: Vec<u8>,
    pid: u32,
}
impl<'a> HostPeer<'a> {
    fn capture(service: &'a Service, sid: Vec<u8>) -> Result<Self, IdentityDenied> {
        let status = service.query_status().map_err(|_| IdentityDenied)?;
        let pid = status
            .process_id
            .filter(|p| *p != 0)
            .ok_or(IdentityDenied)?;
        if status.current_state != ServiceState::Running
            || status.service_type != ServiceType::OWN_PROCESS
        {
            return Err(IdentityDenied);
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return Err(IdentityDenied);
        }
        let peer = Self {
            service,
            process: unsafe { OwnedHandle::from_raw_handle(raw) },
            sid,
            pid,
        };
        peer.check()?;
        Ok(peer)
    }
    fn check(&self) -> Result<(), IdentityDenied> {
        let status = self.service.query_status().map_err(|_| IdentityDenied)?;
        if status.current_state != ServiceState::Running
            || status.service_type != ServiceType::OWN_PROCESS
            || status.process_id != Some(self.pid)
            || unsafe { GetProcessId(self.process.as_raw_handle()) } != self.pid
            || unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } != WAIT_TIMEOUT
        {
            return Err(IdentityDenied);
        }
        crate::windows_token::verify_interaction_host_process_identity(self.process.as_handle())
            .map_err(|_| IdentityDenied)
    }
    fn after_read(&self, pipe: &InteractionPipe) -> Result<(), IdentityDenied> {
        self.check()?;
        crate::windows_pipe_peer::verify_live_issued_peer_after_read(
            pipe.handle(),
            self.process.as_handle(),
        )?;
        if crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())? != self.sid {
            return Err(IdentityDenied);
        }
        crate::windows_pipe_peer::verify_live_issued_peer_after_read(
            pipe.handle(),
            self.process.as_handle(),
        )?;
        self.check()
    }
}

fn watch_liveness(revocation: &SessionRevocation, pins: &[OwnedHandle; 2], seconds: u32) {
    let handles = [
        revocation.event().as_raw_handle(),
        pins[0].as_raw_handle(),
        pins[1].as_raw_handle(),
    ];
    // Watch from before SCM startup, including while connecting or verifying
    // payload. Host death closes the owned pipe/job; no periodic status query.
    unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, seconds.saturating_mul(1000)) };
    revocation.revoke();
}

/// Called only after operator approval and the worker's actual startup ACK.
/// No host service is registered or elevated by this function. Provisioning
/// must supply the fixed independent SCM host and its protected TLS endpoint.
pub(super) fn serve(
    worker: &mut AdmittedInteractionWorker,
    revocation: &SessionRevocation,
    ready: crate::windows_interaction_authorization::OperatorReady,
) -> Result<(), IdentityDenied> {
    let seconds = worker.remaining_seconds()?;
    let ceiling = Instant::now()
        .checked_add(Duration::from_secs(u64::from(seconds)))
        .ok_or(IdentityDenied)?;
    let pins = worker.liveness_pins()?;
    let worker = RefCell::new(worker);
    std::thread::scope(|scope| {
        let pins = &pins;
        scope.spawn(move || watch_liveness(revocation, pins, seconds));
        let result = with_owned_host(
            revocation,
            ceiling,
            || worker.borrow().check_live(),
            |pipe, peer| {
                // Native host R was received only after the TLS endpoint bound.
                // Do not relay a single request until the operator confirms it.
                ready.confirm(revocation, ceiling, || {
                    peer.check()?;
                    worker.borrow().check_live()
                })?;
                loop {
                    if revocation.stopped_by_control() {
                        return Ok(());
                    }
                    worker.borrow().check_live()?;
                    peer.check()?;
                    if !relay_once(
                        pipe,
                        ceiling,
                        Some(revocation),
                        || peer.after_read(pipe),
                        || {
                            peer.check()?;
                            worker.borrow().check_live()
                        },
                        |request| worker.borrow_mut().exchange_semantic(request),
                    )? {
                        return Ok(());
                    }
                }
            },
        );
        revocation.revoke();
        result
    })
}

// Shared ownership boundary. Only the fixed, gated non-release fixture may
// supply a synthetic denial provider; the shipping entrypoint always binds
// a real operator-admitted worker.
fn with_owned_host(
    revocation: &SessionRevocation,
    ceiling: Instant,
    live: impl Fn() -> Result<(), IdentityDenied>,
    serve: impl FnOnce(&InteractionPipe, &HostPeer<'_>) -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    crate::windows_token::require_interaction_launcher_identity().map_err(|_| IdentityDenied)?;
    live()?;
    let sid = crate::windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|_| IdentityDenied)?;
    let service = manager
        .open_service(
            HOST_SERVICE,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::QUERY_CONFIG
                | ServiceAccess::START
                | ServiceAccess::STOP,
        )
        .map_err(|_| IdentityDenied)?;
    let launcher = std::env::current_exe().map_err(|_| IdentityDenied)?;
    let directory = launcher
        .parent()
        .ok_or(IdentityDenied)?
        .join("interaction-host");
    let image = directory.join("RDesktopCommander.InteractionHost.exe");
    let _directory = crate::windows_issued_client::CrossSessionInteractionWorker::open_payload(
        &directory, true, &sid,
    )?;
    let _image = crate::windows_issued_client::CrossSessionInteractionWorker::open_payload(
        &image, false, &sid,
    )?;
    let config = service.query_config().map_err(|_| IdentityDenied)?;
    let expected = format!("\"{}\"", image.to_str().ok_or(IdentityDenied)?);
    if config.service_type != ServiceType::OWN_PROCESS
        || config.start_type != ServiceStartType::OnDemand
        || config.executable_path.as_os_str() != OsStr::new(&expected)
        || config.account_name.as_deref()
            != Some(OsStr::new(crate::windows_token::INTERACTION_HOST_ACCOUNT))
        || !config.dependencies.is_empty()
        || service
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state
            != ServiceState::Stopped
    {
        return Err(IdentityDenied);
    }
    let mut pipe = InteractionPipe::create_host(&sid)?;
    pipe.bind_revocation(revocation.clone());
    live()?;
    // No startup or adoption before the operator's admitted worker exists.
    let mut budget = StartupBudget::new(Instant::now(), ceiling, StartupTiming::default())?;
    service.start::<&OsStr>(&[]).map_err(|_| IdentityDenied)?;
    let mut pinned_host = None;
    let result = (|| {
        let startup_end = budget.deadline(Instant::now())?;
        io::connect_cancellable(pipe.handle(), startup_end, Some(revocation.event()))?;
        let peer = HostPeer::capture(&service, sid)?;
        pinned_host = Some(
            peer.process
                .as_handle()
                .try_clone_to_owned()
                .map_err(|_| IdentityDenied)?,
        );
        let mut hello = [0; 1];
        pipe.read(&mut hello, startup_end, &mut || peer.after_read(&pipe))?;
        if hello != *b"H" {
            return Err(IdentityDenied);
        }
        live()?;
        peer.check()?;
        pipe.write(b"A", startup_end)?;
        // Connection and custody are separate stages, both bounded by the
        // original lease. A slow SCM launch does not consume the entire
        // initial inactivity window of the next stage.
        budget = StartupBudget::new(Instant::now(), ceiling, StartupTiming::default())?;
        await_startup_ready(&pipe, &mut budget, || peer.after_read(&pipe), &live)?;
        live()?;
        serve(&pipe, &peer)
    })();
    revocation.revoke();
    drop(pipe);
    // Only the service this session actually started is eligible for stop.
    // The host owns the child job and must close it when the relay disappears.
    let cleanup = stop_owned_host(&service, pinned_host.as_ref());
    result.and(cleanup)
}

fn await_startup_ready(
    pipe: &InteractionPipe,
    budget: &mut StartupBudget,
    mut attest: impl FnMut() -> Result<(), IdentityDenied>,
    live: impl Fn() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    loop {
        live()?;
        let end = budget.deadline(Instant::now())?;
        let mut marker = [0; 1];
        pipe.read(&mut marker, end, &mut attest)?;
        live()?;
        match marker[0] {
            b'P' | b'V' => {
                let mut count = [0; 4];
                pipe.read(&mut count, end, &mut attest)?;
                live()?;
                budget.progress(Instant::now(), u32::from_be_bytes(count), marker[0] == b'V')?;
            }
            b'R' => return budget.ready(Instant::now()),
            _ => return Err(IdentityDenied),
        }
    }
}

fn stop_owned_host(service: &Service, host: Option<&OwnedHandle>) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    // Cleanup has its own bounded safety budget, not an extension of access.
    let end = Instant::now()
        .checked_add(StartupTiming::default().max_idle)
        .ok_or(IdentityDenied)?;
    crate::windows_interaction_startup::retire_service(service, end)?;
    if let Some(host) = host {
        if unsafe { WaitForSingleObject(host.as_raw_handle(), io::remaining(end)?) }
            != WAIT_OBJECT_0
        {
            return Err(IdentityDenied);
        }
    }
    Ok(())
}

// The real host/service path is exercised without allowing any desktop
// action. This provider exists only in the non-release SCM proof binary.
#[cfg(feature = "scm-interaction-proof")]
pub(super) fn serve_denial_fixture(
    revocation: &SessionRevocation,
    ready: impl FnOnce() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    with_owned_host(
        revocation,
        Instant::now() + Duration::from_secs(120),
        || {
            if revocation.is_revoked() {
                Err(IdentityDenied)
            } else {
                Ok(())
            }
        },
        |pipe, peer| {
            ready()?;
            for (expected, response) in [
                ("inspect", br#"{"status":"denied"}"#.as_slice()),
                ("act", br#"{"status":"outcomeUnknown"}"#.as_slice()),
            ] {
                relay_once(
                    pipe,
                    io::deadline(Duration::from_secs(15))?,
                    None,
                    || peer.after_read(pipe),
                    || peer.check(),
                    |request| {
                        let value: serde_json::Value =
                            serde_json::from_slice(request).map_err(|_| IdentityDenied)?;
                        if value["method"] != expected {
                            return Err(IdentityDenied);
                        }
                        Ok(response.to_vec())
                    },
                )?;
            }
            Ok(())
        },
    )
}

#[cfg(test)]
#[path = "windows_interaction_host_relay_tests.rs"]
mod tests;
