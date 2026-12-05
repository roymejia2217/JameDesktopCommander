//! Service-side session eligibility for an independently issued desktop grant.
//! An active WTS session is NOT a client identity, operator approval or grant.
//! The protected issuer must bind its own authenticated peer and revoke on
//! SCM session notifications. Never choose a session from an MCP request.
use crate::IdentityDenied;
use std::{
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx,
    WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_UNLOCK,
};
use windows_sys::Win32::System::Threading::{GetProcessId, SetEvent, WaitForSingleObject};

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

struct WtsBuffer(ptr::NonNull<u16>);
impl Drop for WtsBuffer {
    fn drop(&mut self) {
        // SAFETY: only a successful WTS query transfers this allocation.
        unsafe { WTSFreeMemory(self.0.as_ptr().cast()) };
    }
}

/// # Safety
/// The pointer is a live OS-owned (or test-owned) allocation of at least
/// the supplied byte count. Only the documented initialized level-one
/// scalar fields are read; no union, string array or padding is copied.
unsafe fn decode_observation(
    buffer: ptr::NonNull<WTSINFOEXW>,
    bytes: usize,
    id: u32,
) -> Result<SessionObservation, IdentityDenied> {
    if bytes != size_of::<WTSINFOEXW>() {
        return Err(IdentityDenied);
    }
    let info = buffer.as_ptr();
    if unsafe { ptr::addr_of!((*info).Level).read_unaligned() } != 1 {
        return Err(IdentityDenied);
    }
    let state = unsafe { ptr::addr_of!((*info).Data.WTSInfoExLevel1) };
    if unsafe { ptr::addr_of!((*state).SessionId).read_unaligned() } != id {
        return Err(IdentityDenied);
    }
    Ok(SessionObservation {
        id,
        logon: unsafe { ptr::addr_of!((*state).LogonTime).read_unaligned() },
        connected: unsafe { ptr::addr_of!((*state).ConnectTime).read_unaligned() },
        active: unsafe { ptr::addr_of!((*state).SessionState).read_unaligned() } == WTSActive,
        unlocked: unsafe { ptr::addr_of!((*state).SessionFlags).read_unaligned() }
            == WTS_SESSIONSTATE_UNLOCK as i32,
    })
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
    if result == 0 {
        return Err(IdentityDenied);
    }
    let buffer = WtsBuffer(ptr::NonNull::new(buffer).ok_or(IdentityDenied)?);
    // SAFETY: the successful API call reports the allocated byte count;
    // the nonnull RAII owner retains it until the scalar reads finish.
    unsafe { decode_observation(buffer.0.cast(), bytes as usize, id) }
}

/// Cloneable one-way revocation capability, not an admission capability.
/// A trusted service control callback can signal it without borrowing or
/// locking the worker, even during a pending native I/O operation.
#[derive(Clone)]
pub struct SessionRevocation {
    session: u32,
    state: Arc<RevocationState>,
}
struct RevocationState {
    revoked: AtomicBool,
    event: OwnedHandle,
}
impl SessionRevocation {
    pub(super) fn new(session: u32) -> Result<Self, IdentityDenied> {
        Ok(Self {
            session,
            state: Arc::new(RevocationState {
                revoked: AtomicBool::new(false),
                event: crate::windows_bounded_pipe_io::event()?,
            }),
        })
    }

    pub fn is_revoked(&self) -> bool {
        self.state.revoked.load(Ordering::Acquire)
    }

    pub fn revoke(&self) {
        self.state.revoked.store(true, Ordering::Release);
        // The event is retained for every outstanding wait. If the OS
        // refuses the signal, the atomic fence still denies later entry.
        unsafe { SetEvent(self.state.event.as_raw_handle()) };
    }

    pub fn session_changed(&self, id: u32) {
        if id == self.session {
            self.revoke();
        }
    }

    pub(super) fn event(&self) -> BorrowedHandle<'_> {
        self.state.event.as_handle()
    }
}

/// Terminal eligibility fence for one logon/connection incarnation.
/// The caller is responsible for independent authorization and process custody.
/// A successful check never authenticates a peer, and is not transferable.
/// Check immediately before and after provider entry; do not replay an action
/// if the lease has been retired after entry.
pub struct SessionLease {
    original: SessionObservation,
    expires: Instant,
    revocation: SessionRevocation,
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
            revocation: SessionRevocation::new(original.id)?,
        })
    }

    pub fn revocation(&self) -> SessionRevocation {
        self.revocation.clone()
    }

    pub(crate) fn session_id(&self) -> u32 {
        self.original.id
    }

    pub(crate) fn remaining_seconds(&self) -> Result<u32, IdentityDenied> {
        self.check()?;
        let remaining = self
            .expires
            .checked_duration_since(Instant::now())
            .ok_or(IdentityDenied)?;
        u32::try_from(remaining.as_secs()).map_err(|_| IdentityDenied)
    }

    pub fn check(&self) -> Result<(), IdentityDenied> {
        if self.revocation.is_revoked() {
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
        if !matches() || self.check().is_err() || !matches() || self.revocation.is_revoked() {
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
        if self.revocation.is_revoked() {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    /// Called from the trusted SCM session-change notification handler.
    /// Conservative: every change to the admitted session retires the grant.
    /// No reconnect/unlock event can restore it. Other sessions are irrelevant.
    pub fn session_changed(&self, id: u32) {
        self.revocation.session_changed(id);
    }

    /// Nonblocking so that the SCM handler never waits on a UIA provider.
    pub fn revoke(&self) {
        self.revocation.revoke();
    }
}

#[cfg(test)]
#[path = "windows_interaction_session_tests.rs"]
mod tests;
