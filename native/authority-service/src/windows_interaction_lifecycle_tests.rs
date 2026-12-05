use super::*;
use windows_service::service::{SessionChangeParam, SessionChangeReason, SessionNotification};

fn change(id: u32, size: u32, reason: SessionChangeReason) -> ServiceControl {
    ServiceControl::SessionChange(SessionChangeParam {
        reason,
        notification: SessionNotification {
            size,
            session_id: id,
        },
    })
}

#[test]
fn scm_controls_revoke_only_the_bound_session_and_stop_is_terminal() {
    let revocation = SessionRevocation::new(7).unwrap();
    assert!(matches!(
        apply_control(&revocation, ServiceControl::Interrogate),
        ServiceControlHandlerResult::NoError
    ));
    assert!(matches!(
        apply_control(&revocation, change(8, 8, SessionChangeReason::SessionLock)),
        ServiceControlHandlerResult::NoError
    ));
    assert!(!revocation.is_revoked());
    assert!(matches!(
        apply_control(&revocation, change(7, 8, SessionChangeReason::SessionLock)),
        ServiceControlHandlerResult::NoError
    ));
    assert!(revocation.is_revoked());
    apply_control(
        &revocation,
        change(7, 8, SessionChangeReason::SessionUnlock),
    );
    assert!(revocation.is_revoked());
    for control in [
        ServiceControl::Stop,
        ServiceControl::Shutdown,
        change(8, 0, SessionChangeReason::SessionLock),
    ] {
        let revocation = SessionRevocation::new(7).unwrap();
        apply_control(&revocation, control);
        assert!(revocation.is_revoked());
    }
}

#[test]
fn lifecycle_never_serves_after_start_failure_or_skips_owned_cleanup() {
    use std::cell::RefCell;
    for (start_ok, serve_ok, stop_ok) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ] {
        let events = RefCell::new(Vec::new());
        let revocation = SessionRevocation::new(7).unwrap();
        let result = own_worker_scope(
            &revocation,
            || {
                events.borrow_mut().push("start");
                if start_ok {
                    Ok(())
                } else {
                    Err(LifecycleFailure::WorkerStart(WorkerStartupFailure::Payload))
                }
            },
            |_| {
                events.borrow_mut().push("serve");
                if serve_ok {
                    Ok(())
                } else {
                    Err(IdentityDenied)
                }
            },
            |_| {
                events.borrow_mut().push("stop");
                assert!(revocation.is_revoked());
                if stop_ok {
                    Ok(())
                } else {
                    Err(IdentityDenied)
                }
            },
        );
        assert_eq!(result.is_ok(), start_ok && serve_ok && stop_ok);
        assert!(revocation.is_revoked());
        assert_eq!(
            *events.borrow(),
            if start_ok {
                vec!["start", "serve", "stop"]
            } else {
                vec!["start"]
            }
        );
    }
}

#[test]
fn revocation_during_start_prevents_entry_but_reaps_worker() {
    let revocation = SessionRevocation::new(7).unwrap();
    let result = own_worker_scope(
        &revocation,
        || {
            apply_control(&revocation, ServiceControl::Stop);
            Ok(())
        },
        |_| panic!("revoked worker must not serve"),
        |_| {
            assert!(revocation.is_revoked());
            Ok(())
        },
    );
    assert!(result.is_err());
}

#[test]
fn admission_controls_never_lose_stop_or_session_revocation_during_binding() {
    let pending = AdmissionControls::new().unwrap();
    pending.control(ServiceControl::Stop);
    let lease = SessionRevocation::new(7).unwrap();
    assert!(pending.bind(lease.clone()).is_err());
    assert!(lease.is_revoked());

    let pending = AdmissionControls::new().unwrap();
    pending.control(change(7, 8, SessionChangeReason::SessionLock));
    let lease = SessionRevocation::new(7).unwrap();
    assert!(pending.bind(lease.clone()).is_err());
    assert!(lease.is_revoked());

    let bound = AdmissionControls::new().unwrap();
    let lease = SessionRevocation::new(7).unwrap();
    bound.bind(lease.clone()).unwrap();
    bound.control(change(8, 8, SessionChangeReason::SessionLock));
    assert!(!lease.is_revoked());
    let second = SessionRevocation::new(7).unwrap();
    assert!(bound.bind(second.clone()).is_err());
    assert!(second.is_revoked());
    bound.control(change(7, 8, SessionChangeReason::SessionLock));
    assert!(lease.is_revoked());
}

#[test]
fn lifecycle_failure_stage_preserves_first_failure_and_cleanup() {
    let revocation = SessionRevocation::new(7).unwrap();
    let result = own_worker_scope(
        &revocation,
        || Ok(()),
        |_| Err(IdentityDenied),
        |_| {
            assert!(revocation.is_revoked());
            Err(IdentityDenied)
        },
    );
    assert_eq!(result.err(), Some(LifecycleFailure::Serve));
    let revocation = SessionRevocation::new(7).unwrap();
    assert_eq!(
        own_worker_scope(
            &revocation,
            || Err::<(), _>(LifecycleFailure::WorkerStart(
                WorkerStartupFailure::Handshake
            )),
            |_| Ok(()),
            |_| Ok(())
        )
        .err(),
        Some(LifecycleFailure::WorkerStart(
            WorkerStartupFailure::Handshake
        ))
    );
    let revocation = SessionRevocation::new(7).unwrap();
    assert_eq!(
        own_worker_scope(&revocation, || Ok(()), |_| Ok(()), |_| Err(IdentityDenied)).err(),
        Some(LifecycleFailure::Cleanup)
    );
}

#[test]
fn worker_start_codes_are_distinct_and_do_not_mask_revocation() {
    let codes = [
        WorkerStartupFailure::Selection,
        WorkerStartupFailure::Token,
        WorkerStartupFailure::Payload,
        WorkerStartupFailure::Pipe,
        WorkerStartupFailure::Job,
        WorkerStartupFailure::Creation,
        WorkerStartupFailure::Verification,
        WorkerStartupFailure::Resume,
        WorkerStartupFailure::Handshake,
    ];
    for (index, code) in codes.into_iter().enumerate() {
        let revocation = SessionRevocation::new(7).unwrap();
        let failure = LifecycleFailure::WorkerStart(code);
        assert_eq!(failure.code(), 140 + index as u32);
        assert_eq!(
            own_worker_scope(
                &revocation,
                || Err::<(), _>(failure),
                |_| panic!("failed worker must not serve"),
                |_| panic!("no worker to stop")
            ),
            Err(failure)
        );
        assert!(revocation.is_revoked());
    }
}
