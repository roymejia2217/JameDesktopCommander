//! Service-side session eligibility for an independently issued desktop grant.
//! An active WTS session is NOT a client identity, operator approval or grant.
//! The protected issuer must bind its own authenticated peer and revoke on
//! SCM session notifications. Never choose a session from an MCP request.
use crate::IdentityDenied;
use std::{
    mem::size_of,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx,
    WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_UNLOCK,
};
use windows_sys::Win32::System::Threading::{GetProcessId, WaitForSingleObject};

#[derive(Clone, Copy, PartialEq, Eq)]
struct SessionObservation {
    id: u32,
    logon: i64,
    connected: i64,
    active: bool,
    unlocked: bool,
}

impl SessionObservation {
    fn eligible(self) -> bool {
        self.id != 0
            && self.id != u32::MAX
            && self.logon > 0
            && self.connected > 0
            && self.active
            && self.unlocked
    }
}

struct WtsBuffer(*mut u16);
impl Drop for WtsBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
}

fn observe(id: u32) -> Result<SessionObservation, IdentityDenied> {
    if id == 0 || id == u32::MAX {
        return Err(IdentityDenied);
    }
    let mut buffer = ptr::null_mut();
    let mut bytes = 0;
    let result = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            id,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        )
    };
    let buffer = WtsBuffer(buffer);
    if result == 0 || buffer.0.is_null() || bytes as usize != size_of::<WTSINFOEXW>() {
        return Err(IdentityDenied);
    }
    // The API owns this bounded allocation until WTSFreeMemory; no raw
    // user/domain names or unbounded strings escape the observation.
    let info = unsafe { ptr::read_unaligned(buffer.0.cast::<WTSINFOEXW>()) };
    if info.Level != 1 {
        return Err(IdentityDenied);
    }
    let state = unsafe { info.Data.WTSInfoExLevel1 };
    if state.SessionId != id {
        return Err(IdentityDenied);
    }
    Ok(SessionObservation {
        id,
        logon: state.LogonTime,
        connected: state.ConnectTime,
        active: state.SessionState == WTSActive,
        unlocked: state.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32,
    })
}

/// Terminal eligibility fence for one logon/connection incarnation.
/// The caller is responsible for independent authorization and process custody.
/// A successful check never authenticates a peer, and is not transferable.
/// Check immediately before and after provider entry; do not replay an action
/// if the lease has been retired after entry.
pub struct SessionLease {
    original: SessionObservation,
    expires: Instant,
    revoked: AtomicBool,
}

impl SessionLease {
    pub fn admit(id: u32, duration: Duration) -> Result<Self, IdentityDenied> {
        Self::admit_observation(observe(id)?, Instant::now(), duration)
    }

    fn admit_observation(
        original: SessionObservation,
        now: Instant,
        duration: Duration,
    ) -> Result<Self, IdentityDenied> {
        if !original.eligible() || duration.is_zero() || duration > Duration::from_secs(3600) {
            return Err(IdentityDenied);
        }
        Ok(Self {
            original,
            expires: now.checked_add(duration).ok_or(IdentityDenied)?,
            revoked: AtomicBool::new(false),
        })
    }

    pub fn check(&self) -> Result<(), IdentityDenied> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(IdentityDenied);
        }
        self.check_observation(observe(self.original.id), Instant::now())
    }

    /// Recheck the real, retained worker process before and after WTS
    /// observation. The issuer must already have secured process custody.
    /// A matching session is necessary but not sufficient for authorization.
    pub fn check_worker(&self, process: BorrowedHandle<'_>) -> Result<(), IdentityDenied> {
        let matches = || {
            let raw = process.as_raw_handle();
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                return false;
            }
            if unsafe { WaitForSingleObject(raw, 0) } != WAIT_TIMEOUT {
                return false;
            }
            let pid = unsafe { GetProcessId(raw) };
            let mut session = 0;
            pid != 0
                && unsafe { ProcessIdToSessionId(pid, &mut session) } != 0
                && session == self.original.id
                && unsafe { WaitForSingleObject(raw, 0) } == WAIT_TIMEOUT
        };
        if !matches() || self.check().is_err() || !matches() || self.revoked.load(Ordering::Acquire)
        {
            self.revoke();
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn check_observation(
        &self,
        current: Result<SessionObservation, IdentityDenied>,
        now: Instant,
    ) -> Result<(), IdentityDenied> {
        if now >= self.expires || current != Ok(self.original) {
            self.revoke();
            return Err(IdentityDenied);
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    /// Called from the trusted SCM session-change notification handler.
    /// Conservative: every change to the admitted session retires the grant.
    /// No reconnect/unlock event can restore it. Other sessions are irrelevant.
    pub fn session_changed(&self, id: u32) {
        if id == self.original.id {
            self.revoke();
        }
    }

    /// Nonblocking so that the SCM handler never waits on a UIA provider.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }
}

#[cfg(test)]
#[path = "windows_interaction_session_tests.rs"]
mod tests;
