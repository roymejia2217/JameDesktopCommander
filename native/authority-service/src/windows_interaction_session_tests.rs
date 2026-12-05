use super::*;
use std::time::Duration;

fn observation(id: u32, logon: i64, connected: i64) -> SessionObservation {
    SessionObservation {
        id,
        logon,
        connected,
        active: true,
        unlocked: true,
    }
}

#[test]
fn only_active_unlocked_nonzero_session_can_be_admitted() {
    let now = Instant::now();
    for value in [
        observation(0, 100, 200),
        observation(u32::MAX, 100, 200),
        observation(1, 0, 200),
        observation(1, 100, 0),
        SessionObservation {
            active: false,
            ..observation(1, 100, 200)
        },
        SessionObservation {
            unlocked: false,
            ..observation(1, 100, 200)
        },
    ] {
        assert!(SessionLease::admit_observation(value, now, Duration::from_secs(60)).is_err());
    }
    assert!(
        SessionLease::admit_observation(observation(1, 100, 200), now, Duration::ZERO).is_err()
    );
}

#[test]
fn changed_logon_disconnect_lock_and_observation_failure_retire_lease() {
    let now = Instant::now();
    let original = observation(1, 100, 200);
    for value in [
        Ok(observation(2, 100, 200)),
        Ok(observation(1, 101, 200)),
        Ok(observation(1, 100, 201)),
        Ok(SessionObservation {
            active: false,
            ..original
        }),
        Ok(SessionObservation {
            unlocked: false,
            ..original
        }),
        Err(IdentityDenied),
    ] {
        let lease =
            SessionLease::admit_observation(original, now, Duration::from_secs(60)).unwrap();
        assert!(lease.check_observation(Ok(original), now).is_ok());
        assert!(lease.check_observation(value, now).is_err());
        assert!(lease.check_observation(Ok(original), now).is_err());
    }
}

#[test]
fn session_change_and_expiry_are_terminal() {
    let now = Instant::now();
    let original = observation(1, 100, 200);
    let lease = SessionLease::admit_observation(original, now, Duration::from_secs(60)).unwrap();
    lease.session_changed(2);
    assert!(lease.check_observation(Ok(original), now).is_ok());
    lease.session_changed(1);
    assert!(lease.check_observation(Ok(original), now).is_err());
    let lease = SessionLease::admit_observation(original, now, Duration::from_secs(1)).unwrap();
    assert!(lease
        .check_observation(Ok(original), now + Duration::from_secs(1))
        .is_err());
    assert!(lease.check_observation(Ok(original), now).is_err());
}

#[test]
fn explicit_revocation_is_terminal() {
    let now = Instant::now();
    let original = observation(1, 100, 200);
    let lease = SessionLease::admit_observation(original, now, Duration::from_secs(60)).unwrap();
    lease.revoke();
    assert!(lease.check_observation(Ok(original), now).is_err());
}

#[test]
fn actual_session_zero_is_not_an_interactive_grant() {
    assert!(SessionLease::admit(0, Duration::from_secs(1)).is_err());
}

fn own_process_handle() -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    // SYNCHRONIZE permits a zero-time liveness check on the retained handle.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            GetCurrentProcessId(),
        )
    };
    assert!(!raw.is_null());
    unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) }
}

#[test]
fn process_from_another_session_cannot_use_lease() {
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::System::{
        RemoteDesktop::ProcessIdToSessionId, Threading::GetCurrentProcessId,
    };
    let mut actual = 0;
    assert_ne!(
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut actual) },
        0
    );
    let different = if actual == 1 { 2 } else { 1 };
    let original = observation(different, 100, 200);
    let lease =
        SessionLease::admit_observation(original, Instant::now(), Duration::from_secs(10)).unwrap();
    let worker = own_process_handle();
    assert!(lease.check_worker(worker.as_handle()).is_err());
    assert!(lease
        .check_observation(Ok(original), Instant::now())
        .is_err());
}

#[test]
#[ignore = "requires a disposable interactive unlocked Windows test session"]
fn actual_current_session_has_a_live_stamp() {
    use windows_sys::Win32::System::{
        RemoteDesktop::ProcessIdToSessionId, Threading::GetCurrentProcessId,
    };
    let mut id = 0;
    assert_ne!(
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut id) },
        0
    );
    assert_ne!(id, 0);
    let lease = SessionLease::admit(id, Duration::from_secs(10)).unwrap();
    assert!(lease.check().is_ok());
    use std::os::windows::io::AsHandle;
    let worker = own_process_handle();
    assert!(lease.check_worker(worker.as_handle()).is_ok());
    lease.revoke();
    assert!(lease.check().is_err());
}

#[test]
fn wts_observation_reads_only_validated_level_one_fields() {
    let mut info: WTSINFOEXW = unsafe { std::mem::zeroed() };
    info.Level = 1;
    let state = unsafe { &mut info.Data.WTSInfoExLevel1 };
    state.SessionId = 7;
    state.SessionState = WTSActive;
    state.SessionFlags = WTS_SESSIONSTATE_UNLOCK as i32;
    state.LogonTime = 100;
    state.ConnectTime = 200;
    let raw = std::ptr::NonNull::from(&mut info);
    assert!(
        unsafe { decode_observation(raw, size_of::<WTSINFOEXW>(), 7) }.unwrap()
            == observation(7, 100, 200)
    );
    assert!(unsafe { decode_observation(raw, size_of::<WTSINFOEXW>() - 1, 7) }.is_err());
    assert!(unsafe { decode_observation(raw, size_of::<WTSINFOEXW>(), 8) }.is_err());
    info.Level = 2;
    let raw = std::ptr::NonNull::from(&mut info);
    assert!(unsafe { decode_observation(raw, size_of::<WTSINFOEXW>(), 7) }.is_err());
}
