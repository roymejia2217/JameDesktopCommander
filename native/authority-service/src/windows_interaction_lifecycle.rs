//! One protected interaction session under the real SCM lifecycle.
//! The installed operator policy gates protected session admission. The
//! independently issued host transport and installer remain separate boundaries.
pub use crate::windows_interaction_authorization::{
    request_operator_window, OperatorWindowSelection,
};
use crate::{
    windows_interaction_session::{SessionLease, SessionRevocation},
    windows_issued_client::{
        AdmittedInteractionWorker, CrossSessionInteractionWorker, WorkerStartupFailure,
    },
    IdentityDenied,
};
use std::{
    os::windows::io::OwnedHandle,
    sync::{Arc, Mutex},
    time::Duration,
};
use windows_service::{
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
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
        ServiceControl::Stop | ServiceControl::Shutdown => revocation.revoke_by_control(),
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
enum LifecycleFailure {
    Status,
    Identity,
    Selection,
    Revoked,
    WorkerStart(WorkerStartupFailure),
    Serve,
    Cleanup,
    OperatorPolicy,
    OperatorAdmission,
}

impl LifecycleFailure {
    fn code(self) -> u32 {
        match self {
            Self::Status => 30,
            Self::Identity => 31,
            Self::Selection => 32,
            Self::Revoked => 33,
            Self::WorkerStart(stage) => stage as u32,
            Self::Serve => 35,
            Self::Cleanup => 36,
            Self::OperatorPolicy => 37,
            Self::OperatorAdmission => 38,
        }
    }
}

fn own_worker_scope<T>(
    revocation: &SessionRevocation,
    start: impl FnOnce() -> Result<T, LifecycleFailure>,
    serve: impl FnOnce(&mut T) -> Result<(), IdentityDenied>,
    stop: impl FnOnce(T) -> Result<(), IdentityDenied>,
) -> Result<(), LifecycleFailure> {
    if revocation.is_revoked() {
        return Err(LifecycleFailure::Revoked);
    }
    let mut worker = match start() {
        Ok(worker) => worker,
        Err(failure) => {
            revocation.revoke();
            return Err(failure);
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

fn execute_selection(
    handler: &ServiceStatusHandle,
    lease: SessionLease,
    channel_id: &str,
    selected: OwnedHandle,
    window: u64,
    serve: impl FnOnce(&mut AdmittedInteractionWorker, &SessionRevocation) -> Result<(), IdentityDenied>,
) -> Result<(), LifecycleFailure> {
    let revocation = lease.revocation();
    let result = (|| {
        crate::windows_token::require_interaction_launcher_identity()
            .map_err(|_| LifecycleFailure::Identity)?;
        lease.check().map_err(|_| LifecycleFailure::Selection)?;
        lease
            .check_worker(std::os::windows::io::AsHandle::as_handle(&selected))
            .map_err(|_| LifecycleFailure::Selection)?;
        own_worker_scope(
            &revocation,
            || {
                CrossSessionInteractionWorker::start(lease, channel_id, selected, window)
                    .map_err(LifecycleFailure::WorkerStart)
            },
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
    result
}

fn terminal_status(
    handler: &ServiceStatusHandle,
    result: Result<(), LifecycleFailure>,
) -> Result<(), IdentityDenied> {
    let terminal = handler
        .set_service_status(status(
            ServiceState::Stopped,
            match result {
                Ok(()) => ServiceExitCode::Win32(0),
                Err(failure) => ServiceExitCode::ServiceSpecific(failure.code()),
            },
        ))
        .map_err(|_| IdentityDenied);
    result.map_err(|_| IdentityDenied).and(terminal)
}

// No service control may be lost in the transition from pending operator
// admission to the bound session. Pending changes fail closed, and STOP
// remains terminal even if the selection arrives concurrently.
struct AdmissionControls {
    pending: SessionRevocation,
    bound: Mutex<Option<SessionRevocation>>,
}
impl AdmissionControls {
    fn new() -> Result<Self, IdentityDenied> {
        Ok(Self {
            pending: SessionRevocation::new(0)?,
            bound: Mutex::new(None),
        })
    }
    fn bind(&self, revocation: SessionRevocation) -> Result<(), IdentityDenied> {
        let mut slot = self.bound.lock().map_err(|_| IdentityDenied)?;
        if slot.is_some() || self.pending.is_revoked() {
            revocation.revoke();
            return Err(IdentityDenied);
        }
        *slot = Some(revocation);
        Ok(())
    }
    fn control(&self, control: ServiceControl) -> ServiceControlHandlerResult {
        let Ok(slot) = self.bound.lock() else {
            self.pending.revoke();
            return ServiceControlHandlerResult::NotImplemented;
        };
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                self.pending.revoke_by_control();
                if let Some(bound) = slot.as_ref() {
                    bound.revoke_by_control();
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::SessionChange(_) => {
                if let Some(bound) = slot.as_ref() {
                    apply_control(bound, control)
                } else {
                    self.pending.revoke();
                    ServiceControlHandlerResult::NoError
                }
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    }
}

/// Protected operator entrypoint. The installed policy and the kernel-
/// authenticated, distinct operator account determine the selection, not SCM
/// arguments or an MCP request. The independently issued host transport is
/// supplied by the protected launcher; no general listener is exposed here.
pub fn run_protected_host_session() -> Result<(), IdentityDenied> {
    run_operator_authorized_session()
}

fn run_operator_authorized_session() -> Result<(), IdentityDenied> {
    use crate::windows_interaction_authorization::OperatorPolicy;
    let controls = Arc::new(AdmissionControls::new()?);
    let callback = Arc::clone(&controls);
    let handler =
        service_control_handler::register(SERVICE_NAME, move |control| callback.control(control))
            .map_err(|_| IdentityDenied)?;
    let result = (|| {
        handler
            .set_service_status(status(
                ServiceState::StartPending,
                ServiceExitCode::Win32(0),
            ))
            .map_err(|_| LifecycleFailure::Status)?;
        let policy =
            OperatorPolicy::load_installed().map_err(|_| LifecycleFailure::OperatorPolicy)?;
        let pipe = policy
            .listen(controls.pending.clone())
            .map_err(|_| LifecycleFailure::OperatorAdmission)?;
        handler
            .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
            .map_err(|_| LifecycleFailure::Status)?;
        let selection = policy
            .receive(pipe, &controls.pending)
            .map_err(|_| LifecycleFailure::OperatorAdmission)?;
        controls
            .bind(selection.revocation())
            .map_err(|_| LifecycleFailure::Revoked)?;
        let selection = selection
            .acknowledge()
            .map_err(|_| LifecycleFailure::OperatorAdmission)?;
        // Policy retains its pinned files until the worker is stopped.
        let result = execute_selection(
            &handler,
            selection.lease,
            &selection.channel,
            selection.selected,
            selection.window,
            |worker, revocation| {
                crate::windows_interaction_host_relay::serve(worker, revocation, selection.ready)
            },
        );
        drop(policy);
        result
    })();
    controls.control(ServiceControl::Stop);
    terminal_status(&handler, result)
}

/// The raw selection entrypoint is confined to the non-release fixed fixture.
/// Default builds can only enter the installed operator admission path.
#[cfg(feature = "scm-interaction-proof")]
fn run_authorized_session(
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
    let result = (|| {
        handler
            .set_service_status(status(
                ServiceState::StartPending,
                ServiceExitCode::Win32(0),
            ))
            .map_err(|_| LifecycleFailure::Status)?;
        handler
            .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
            .map_err(|_| LifecycleFailure::Status)?;
        execute_selection(&handler, lease, channel_id, selected, window, serve)
    })();
    revocation.revoke();
    terminal_status(&handler, result)
}

#[cfg(test)]
#[path = "windows_interaction_lifecycle_tests.rs"]
mod tests;
