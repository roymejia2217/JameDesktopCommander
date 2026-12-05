//! One protected interaction session under the real SCM lifecycle.
//! Only a trusted, independently authorized operator backend may call this.
//! It is not an authorization source, public listener, or service installer.
use crate::{
    windows_interaction_session::{SessionLease, SessionRevocation},
    windows_issued_client::{AdmittedInteractionWorker, CrossSessionInteractionWorker},
    IdentityDenied,
};
use std::{os::windows::io::OwnedHandle, time::Duration};
use windows_service::{
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
};

const SERVICE_NAME: &str = "RDesktopCommanderInteractionLauncher";

#[cfg(feature = "scm-interaction-proof")]
#[path = "windows_interaction_scm_fixture.rs"]
pub mod fixture;

fn apply_control(
    revocation: &SessionRevocation,
    control: ServiceControl,
) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => revocation.revoke(),
        ServiceControl::SessionChange(change) => {
            if change.notification.size != 8 {
                revocation.revoke();
            } else {
                revocation.session_changed(change.notification.session_id);
            }
        }
        ServiceControl::Interrogate => {}
        _ => return ServiceControlHandlerResult::NotImplemented,
    }
    ServiceControlHandlerResult::NoError
}

// Fixed service-specific codes. No identity, path, token or request data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum LifecycleFailure {
    Status = 30,
    Identity = 31,
    Selection = 32,
    Revoked = 33,
    WorkerStart = 34,
    Serve = 35,
    Cleanup = 36,
}

fn own_worker_scope<T>(
    revocation: &SessionRevocation,
    start: impl FnOnce() -> Result<T, IdentityDenied>,
    serve: impl FnOnce(&mut T) -> Result<(), IdentityDenied>,
    stop: impl FnOnce(T) -> Result<(), IdentityDenied>,
) -> Result<(), LifecycleFailure> {
    if revocation.is_revoked() {
        return Err(LifecycleFailure::Revoked);
    }
    let mut worker = match start() {
        Ok(worker) => worker,
        Err(_) => {
            revocation.revoke();
            return Err(LifecycleFailure::WorkerStart);
        }
    };
    let result = if revocation.is_revoked() {
        Err(LifecycleFailure::Revoked)
    } else {
        serve(&mut worker).map_err(|_| LifecycleFailure::Serve)
    };
    revocation.revoke();
    let cleanup = stop(worker).map_err(|_| LifecycleFailure::Cleanup);
    result.and(cleanup)
}

fn status(state: ServiceState, exit: ServiceExitCode) -> ServiceStatus {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: exit,
        checkpoint: if pending { 1 } else { 0 },
        wait_hint: if pending {
            Duration::from_secs(10)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

/// Run inside the fixed SCM service's dispatcher, after the operator backend
/// independently authenticates the selection. The callback may only forward
/// admitted semantic operations and must honor revocation; it receives no raw
/// process, token or pipe handles. The service's RUNNING state means it can
/// accept lifecycle controls; worker readiness is a separate authenticated ACK.
/// No grant is constructed from SCM arguments or ambient desktop state.
pub fn run_authorized_session(
    lease: SessionLease,
    channel_id: &str,
    selected: OwnedHandle,
    window: u64,
    serve: impl FnOnce(&mut AdmittedInteractionWorker, &SessionRevocation) -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let revocation = lease.revocation();
    let controls = revocation.clone();
    let handler = service_control_handler::register(SERVICE_NAME, move |control| {
        apply_control(&controls, control)
    })
    .map_err(|_| IdentityDenied)?;
    let result: Result<(), LifecycleFailure> = (|| {
        handler
            .set_service_status(status(
                ServiceState::StartPending,
                ServiceExitCode::Win32(0),
            ))
            .map_err(|_| LifecycleFailure::Status)?;
        crate::windows_token::require_interaction_launcher_identity()
            .map_err(|_| LifecycleFailure::Identity)?;
        lease.check().map_err(|_| LifecycleFailure::Selection)?;
        lease
            .check_worker(std::os::windows::io::AsHandle::as_handle(&selected))
            .map_err(|_| LifecycleFailure::Selection)?;
        handler
            .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
            .map_err(|_| LifecycleFailure::Status)?;
        own_worker_scope(
            &revocation,
            || CrossSessionInteractionWorker::start(lease, channel_id, selected, window),
            |worker| serve(worker, &revocation),
            |worker| {
                let pending = handler
                    .set_service_status(status(
                        ServiceState::StopPending,
                        ServiceExitCode::Win32(0),
                    ))
                    .map_err(|_| IdentityDenied);
                // Never let a failed SCM status update skip the owned stop.
                let stopped = worker.stop();
                pending.and(stopped)
            },
        )
    })();
    revocation.revoke();
    let terminal = handler
        .set_service_status(status(
            ServiceState::Stopped,
            match result {
                Ok(()) => ServiceExitCode::Win32(0),
                Err(failure) => ServiceExitCode::ServiceSpecific(failure as u32),
            },
        ))
        .map_err(|_| IdentityDenied);
    result.map_err(|_| IdentityDenied).and(terminal)
}

#[cfg(test)]
#[path = "windows_interaction_lifecycle_tests.rs"]
mod tests;
