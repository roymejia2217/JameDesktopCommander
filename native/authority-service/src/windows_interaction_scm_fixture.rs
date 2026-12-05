//! Non-release SCM-to-UIA acceptance fixture. No production grant source.
//! This target cannot select any application other than the protected test
//! fixture shipped beside it, and it executes exactly one fixed button action.
use super::{run_authorized_session, status, SERVICE_NAME};
use crate::{
    windows_interaction_session::SessionLease,
    windows_issued_client::CrossSessionInteractionWorker, windows_token::InteractiveWorkerToken,
    IdentityDenied,
};
use std::{
    ffi::OsString,
    os::windows::{
        ffi::OsStringExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    time::Duration,
};
use windows_service::{
    service::{ServiceControl, ServiceExitCode, ServiceState},
    service_control_handler::{self, ServiceControlHandlerResult},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0},
    System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

// This mode only tests account authentication. It cannot launch a worker,
// accept an actual window selection, or expose a remote endpoint.
fn parse_operator_proof(args: &[OsString]) -> Result<(Vec<u8>, Vec<u8>, String), IdentityDenied> {
    use crate::windows_interaction_authorization::parse_account_sid;
    if args.len() != 5 || args[0] != SERVICE_NAME || args[1] != "operator-identity" {
        return Err(IdentityDenied);
    }
    let text = |i: usize| args[i].to_str().ok_or(IdentityDenied);
    let operator = parse_account_sid(text(2)?)?;
    let worker = parse_account_sid(text(3)?)?;
    if operator == worker {
        return Err(IdentityDenied);
    }
    let channel = text(4)?.to_owned();
    crate::windows_interaction_pipe::channel_name(&channel)?;
    Ok((operator, worker, channel))
}

pub fn run_operator_identity_fixture(args: Vec<OsString>) -> Result<(), IdentityDenied> {
    use crate::windows_interaction_authorization::prove_operator_identity;
    use crate::windows_interaction_session::SessionRevocation;
    let cancellation = SessionRevocation::new(0)?;
    let controls = cancellation.clone();
    let handler = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            controls.revoke();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|_| IdentityDenied)?;
    let result = (|| {
        handler
            .set_service_status(status(
                ServiceState::StartPending,
                ServiceExitCode::Win32(0),
            ))
            .map_err(|_| IdentityDenied)?;
        crate::windows_token::require_interaction_launcher_identity()
            .map_err(|_| IdentityDenied)?;
        let (operator, worker, channel) = parse_operator_proof(&args)?;
        prove_operator_identity(&operator, &worker, &channel, &cancellation, || {
            handler
                .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
                .map_err(|_| IdentityDenied)
        })
    })();
    cancellation.revoke();
    handler
        .set_service_status(status(
            ServiceState::Stopped,
            if result.is_ok() {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(124)
            },
        ))
        .map_err(|_| IdentityDenied)?;
    result
}

/// Non-release only: actual restricted SCM host, never a desktop grant.
pub fn run_host_relay_fixture(args: Vec<OsString>) -> Result<(), IdentityDenied> {
    use crate::{
        windows_interaction_authorization::{
            configure_launcher_process_observation, parse_account_sid,
        },
        windows_interaction_session::SessionRevocation,
    };
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    let cancellation = SessionRevocation::new(0)?;
    let controls = cancellation.clone();
    let handler = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            controls.revoke();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|_| IdentityDenied)?;
    let result = (|| {
        handler
            .set_service_status(status(
                ServiceState::StartPending,
                ServiceExitCode::Win32(0),
            ))
            .map_err(|_| IdentityDenied)?;
        crate::windows_token::require_interaction_launcher_identity()
            .map_err(|_| IdentityDenied)?;
        if args.len() != 4 || args[0] != SERVICE_NAME || args[1] != "host-relay" {
            return Err(IdentityDenied);
        }
        let operator = parse_account_sid(args[2].to_str().ok_or(IdentityDenied)?)?;
        let channel = args[3].to_str().ok_or(IdentityDenied)?;
        crate::windows_interaction_pipe::channel_name(channel)?;
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        let root = PathBuf::from(std::env::var_os("ProgramFiles").ok_or(IdentityDenied)?)
            .join("RDesktopCommander Managed Candidate");
        if image != root.join("jdc-interaction-scm-proof.exe") {
            return Err(IdentityDenied);
        }
        let sid = crate::windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
        configure_launcher_process_observation(Some(&operator), Some(&sid), None)?;
        handler
            .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
            .map_err(|_| IdentityDenied)?;
        crate::windows_interaction_host_relay::serve_denial_fixture(&cancellation, || {
            let name: Vec<u16> = format!(r"Global\RDC-410-{channel}-host-ready")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
            if raw.is_null() {
                return Err(IdentityDenied);
            }
            let event = unsafe { OwnedHandle::from_raw_handle(raw) };
            if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
                return Err(IdentityDenied);
            }
            Ok(())
        })
    })();
    cancellation.revoke();
    handler
        .set_service_status(status(
            ServiceState::Stopped,
            if result.is_ok() {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(134)
            },
        ))
        .map_err(|_| IdentityDenied)?;
    result
}

pub fn run_operator_identity_client(args: &[OsString]) -> Result<(), u8> {
    if args.len() != 5 || args[1] != "--operator-identity-client" {
        return Err(1);
    }
    let text = |i: usize| args[i].to_str().ok_or(1u8);
    let denied = match text(4)? {
        "allow" => false,
        "deny" => true,
        _ => return Err(1),
    };
    crate::windows_interaction_authorization::operator_identity_client(text(2)?, text(3)?, denied)
}

/// Nonrelease witness: the administrator stages a single fixed selection
/// under an exact, read-only ACL for the disposable operator account.
/// The production launcher and the production client still perform admission.
pub fn run_composed_operator_client() -> Result<(), IdentityDenied> {
    use crate::windows_interaction_authorization::OperatorWindowSelection;
    use std::io::Read;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        session: u32,
        pid: u32,
        hwnd: u64,
        created: i64,
        channel: String,
    }
    let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
    let dir = PathBuf::from(std::env::var_os("ProgramFiles").ok_or(IdentityDenied)?)
        .join("RDesktopCommander Managed Candidate")
        .join("operator-client");
    if image != dir.join("jdc-interaction-scm-proof.exe") {
        return Err(IdentityDenied);
    }
    let sid = crate::windows_pipe_peer::observe_process_sid()?;
    let _directory = CrossSessionInteractionWorker::open_payload(&dir, true, &sid)?;
    let _image = CrossSessionInteractionWorker::open_payload(&image, false, &sid)?;
    let selection =
        CrossSessionInteractionWorker::open_payload(&dir.join("selection.json"), false, &sid)?;
    let mut bytes = Vec::new();
    selection
        .take(1025)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityDenied)?;
    if bytes.len() > 1024 {
        return Err(IdentityDenied);
    }
    let input: Input = serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
    crate::windows_interaction_pipe::channel_name(&input.channel)?;
    let mut channel = [0u8; 16];
    for (index, byte) in channel.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&input.channel[index * 2..index * 2 + 2], 16)
            .map_err(|_| IdentityDenied)?;
    }
    crate::windows_interaction_authorization::request_operator_window(&OperatorWindowSelection {
        session_id: input.session,
        process_id: input.pid,
        window: input.hwnd,
        process_creation_time: input.created,
        duration_seconds: 120,
        channel,
    })
}

struct FixtureSelection {
    session: u32,
    pid: u32,
    hwnd: u64,
    created: i64,
    channel: String,
}
impl FixtureSelection {
    fn parse(args: &[OsString]) -> Result<Self, IdentityDenied> {
        if args.len() != 6 || args[0] != SERVICE_NAME {
            return Err(IdentityDenied);
        }
        let text = |i: usize| args[i].to_str().ok_or(IdentityDenied);
        let session: u32 = text(1)?.parse().map_err(|_| IdentityDenied)?;
        let pid: u32 = text(2)?.parse().map_err(|_| IdentityDenied)?;
        let hwnd: u64 = text(3)?.parse().map_err(|_| IdentityDenied)?;
        let created: i64 = text(4)?.parse().map_err(|_| IdentityDenied)?;
        let channel = text(5)?.to_owned();
        crate::windows_interaction_pipe::channel_name(&channel)?;
        crate::windows_interaction_pipe::grant_bytes(pid, hwnd, created, 30)?;
        if session == 0 || session == u32::MAX {
            return Err(IdentityDenied);
        }
        Ok(Self {
            session,
            pid,
            hwnd,
            created,
            channel,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum PreparationFailure {
    Arguments = 10,
    Session = 11,
    StagePath = 13,
    PayloadCustody = 14,
    TargetHandle = 15,
    TargetImage = 16,
    TargetCreation = 17,
    TargetToken = 18,
    LauncherObservation = 19,
    TokenIssuer = 120,
    TokenSession = 121,
    TokenQuery = 122,
    TokenPolicy = 123,
    TokenSourceIdentity = 125,
    TokenElevationSelection = 126,
    TokenLinked = 127,
    TokenShape = 128,
    TokenIdentity = 129,
    TokenOwner = 130,
    TokenGroups = 131,
    TokenPrivileges = 132,
    TokenLogon = 133,
}

fn prepare(
    args: &[OsString],
) -> Result<
    (
        FixtureSelection,
        SessionLease,
        OwnedHandle,
        Vec<std::fs::File>,
    ),
    PreparationFailure,
> {
    use PreparationFailure as F;
    let selection = FixtureSelection::parse(args).map_err(|_| F::Arguments)?;
    let lease =
        SessionLease::admit(selection.session, Duration::from_secs(60)).map_err(|_| F::Session)?;
    let token = InteractiveWorkerToken::acquire_for_proof(&lease).map_err(|code| match code {
        120 => F::TokenIssuer,
        121 => F::TokenSession,
        122 => F::TokenQuery,
        125 => F::TokenSourceIdentity,
        126 => F::TokenElevationSelection,
        127 => F::TokenLinked,
        128 => F::TokenShape,
        129 => F::TokenIdentity,
        130 => F::TokenOwner,
        131 => F::TokenGroups,
        132 => F::TokenPrivileges,
        133 => F::TokenLogon,
        _ => F::TokenPolicy,
    })?;
    let image = std::env::current_exe().map_err(|_| F::StagePath)?;
    let root = image.parent().ok_or(F::StagePath)?;
    let program_files = PathBuf::from(std::env::var_os("ProgramFiles").ok_or(F::StagePath)?);
    let leaf = root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(F::StagePath)?;
    let suffix = leaf
        .strip_prefix("RDC-410-Interaction-")
        .ok_or(F::StagePath)?;
    crate::windows_interaction_pipe::channel_name(suffix).map_err(|_| F::StagePath)?;
    if image.file_name().and_then(|n| n.to_str()) != Some("jdc-interaction-scm-proof.exe")
        || root.parent() != Some(program_files.as_path())
    {
        return Err(F::StagePath);
    }
    let fixture_directory = root.join("interaction-fixture");
    let fixture = fixture_directory.join("RDesktopCommander.InteractionFixture.exe");
    let pins = vec![
        CrossSessionInteractionWorker::open_payload(root, true, token.user_sid())
            .map_err(|_| F::PayloadCustody)?,
        CrossSessionInteractionWorker::open_payload(&image, false, token.user_sid())
            .map_err(|_| F::PayloadCustody)?,
        CrossSessionInteractionWorker::open_payload(&fixture_directory, true, token.user_sid())
            .map_err(|_| F::PayloadCustody)?,
        CrossSessionInteractionWorker::open_payload(&fixture, false, token.user_sid())
            .map_err(|_| F::PayloadCustody)?,
    ];
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            selection.pid,
        )
    };
    if raw.is_null() {
        return Err(F::TargetHandle);
    }
    let selected = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(selected.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut len)
    } == 0
        || len == 0
        || len as usize >= buffer.len()
    {
        return Err(F::TargetImage);
    }
    let actual = PathBuf::from(OsString::from_wide(&buffer[..len as usize]));
    if std::fs::canonicalize(actual).map_err(|_| F::TargetImage)?
        != std::fs::canonicalize(&fixture).map_err(|_| F::TargetImage)?
    {
        return Err(F::TargetImage);
    }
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
        return Err(F::TargetCreation);
    }
    let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if ticks != selection.created as u64 {
        return Err(F::TargetCreation);
    }
    token
        .verify_worker(selected.as_handle(), &lease)
        .map_err(|_| F::TargetToken)?;
    // Fixed nonrelease fixture uses the same independently checked worker
    // observation rights as the protected launcher, with no operator grant.
    crate::windows_interaction_authorization::configure_launcher_process_observation(
        None,
        None,
        Some(token.user_sid()),
    )
    .map_err(|_| F::LauncherObservation)?;
    Ok((selection, lease, selected, pins))
}

pub fn run_fixture(args: Vec<OsString>) -> Result<(), IdentityDenied> {
    let (selection, lease, selected, _pins) = match prepare(&args) {
        Ok(value) => value,
        Err(error) => {
            let handler =
                service_control_handler::register(SERVICE_NAME, |control| match control {
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                })
                .map_err(|_| IdentityDenied)?;
            handler
                .set_service_status(status(
                    ServiceState::Stopped,
                    ServiceExitCode::ServiceSpecific(error as u32),
                ))
                .map_err(|_| IdentityDenied)?;
            return Err(IdentityDenied);
        }
    };
    run_authorized_session(
        lease,
        &selection.channel,
        selected,
        selection.hwnd,
        |worker, revocation| {
            let reply = worker
                .exchange_semantic(br#"{"method":"inspect","maxDepth":4,"maxElements":50}"#)?;
            let reply: serde_json::Value =
                serde_json::from_slice(&reply).map_err(|_| IdentityDenied)?;
            if reply["status"] != "snapshot"
                || reply["snapshot"]["foregroundProcessId"].as_u64()
                    != Some(u64::from(selection.pid))
                || !reply["snapshot"]["screenshot"].is_null()
            {
                return Err(IdentityDenied);
            }
            let snapshot = reply["snapshot"]["snapshotId"]
                .as_str()
                .ok_or(IdentityDenied)?;
            let elements = reply["snapshot"]["elements"]
                .as_array()
                .ok_or(IdentityDenied)?;
            let mut buttons = elements
                .iter()
                .filter(|e| e["name"] == "RDC SCM acceptance button");
            let button = buttons.next().ok_or(IdentityDenied)?;
            if buttons.next().is_some() {
                return Err(IdentityDenied);
            }
            let action = serde_json::to_vec(&serde_json::json!({"method":"act","snapshotId":snapshot,"elementId":button["id"],"kind":"invoke"}))
            .map_err(|_| IdentityDenied)?;
            let reply = worker.exchange_semantic(&action)?;
            let reply: serde_json::Value =
                serde_json::from_slice(&reply).map_err(|_| IdentityDenied)?;
            if reply["status"] != "applied" {
                return Err(IdentityDenied);
            }
            worker.check_live()?;
            // Only SYSTEM/admin may signal this precreated test witness.
            // The fixture's Click event alone does not prove the broker received
            // the applied response, and must not race service stop.
            use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
            let event_name: Vec<u16> = format!(r"Global\RDC-410-{}-applied", selection.channel)
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr()) };
            if event.is_null() {
                return Err(IdentityDenied);
            }
            let event = unsafe { OwnedHandle::from_raw_handle(event) };
            if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
                return Err(IdentityDenied);
            }
            // One bounded wait for the actual service-control revocation.
            if unsafe { WaitForSingleObject(revocation.event().as_raw_handle(), 20_000) }
                != WAIT_OBJECT_0
                || !revocation.is_revoked()
            {
                return Err(IdentityDenied);
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operator_identity_proof_requires_two_distinct_accounts_and_canonical_channel() {
        let good: Vec<OsString> = [
            SERVICE_NAME,
            "operator-identity",
            "S-1-5-21-11-22-33-1001",
            "S-1-5-21-11-22-33-1002",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        assert!(parse_operator_proof(&good).is_ok());
        assert!(parse_operator_proof(&good[..4]).is_err());
        let mut bad = good.clone();
        bad[3] = bad[2].clone();
        assert!(parse_operator_proof(&bad).is_err());
        bad = good;
        bad[4] = "0".repeat(32).into();
        assert!(parse_operator_proof(&bad).is_err());
    }

    #[test]
    fn proof_selection_is_exact_and_nonzero() {
        let args: Vec<OsString> = [
            SERVICE_NAME,
            "1",
            "42",
            "123",
            "256",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        assert!(FixtureSelection::parse(&args).is_ok());
        assert!(FixtureSelection::parse(&args[..5]).is_err());
        assert_eq!(
            prepare(&args[..5]).err(),
            Some(PreparationFailure::Arguments)
        );
        for (index, value) in [
            (0, "other"),
            (1, "0"),
            (2, "0"),
            (3, "0"),
            (4, "-1"),
            (5, "../../other"),
        ] {
            let mut bad = args.clone();
            bad[index] = value.into();
            assert!(FixtureSelection::parse(&bad).is_err());
        }
    }
}
