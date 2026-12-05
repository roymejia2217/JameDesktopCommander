//! Progress-based startup timing; never extends the operator's absolute lease.
//! SCM Running means the control handler can accept STOP, not MCP readiness.
use crate::IdentityDenied;
use std::time::{Duration, Instant};

pub(super) const MAX_PAYLOAD_ENTRIES: u32 = 50_000;

#[derive(Clone, Copy)]
pub(super) struct StartupTiming {
    pub initial_idle: Duration,
    pub min_idle: Duration,
    pub max_idle: Duration,
}
impl Default for StartupTiming {
    fn default() -> Self {
        Self {
            initial_idle: Duration::from_secs(30),
            min_idle: Duration::from_secs(5),
            max_idle: Duration::from_secs(60),
        }
    }
}

pub(super) struct StartupBudget {
    timing: StartupTiming,
    ceiling: Instant,
    last: Instant,
    end: Instant,
    count: u32,
    verified: bool,
    ready: bool,
}
impl StartupBudget {
    pub(super) fn new(
        now: Instant,
        ceiling: Instant,
        timing: StartupTiming,
    ) -> Result<Self, IdentityDenied> {
        if now >= ceiling
            || timing.min_idle.is_zero()
            || timing.initial_idle < timing.min_idle
            || timing.initial_idle > timing.max_idle
        {
            return Err(IdentityDenied);
        }
        let end = now
            .checked_add(timing.initial_idle)
            .ok_or(IdentityDenied)?
            .min(ceiling);
        Ok(Self {
            timing,
            ceiling,
            last: now,
            end,
            count: 0,
            verified: false,
            ready: false,
        })
    }

    pub(super) fn deadline(&self, now: Instant) -> Result<Instant, IdentityDenied> {
        if now < self.last || now >= self.end || self.ready {
            Err(IdentityDenied)
        } else {
            Ok(self.end)
        }
    }

    pub(super) fn progress(
        &mut self,
        now: Instant,
        count: u32,
        verified: bool,
    ) -> Result<(), IdentityDenied> {
        self.deadline(now)?;
        if self.verified
            || count == 0
            || count > MAX_PAYLOAD_ENTRIES
            || count < self.count
            || (!verified && count == self.count)
        {
            return Err(IdentityDenied);
        }
        // Only a newly completed file batch may update the estimate. A final
        // verification marker is a one-time state transition, not a heartbeat.
        let elapsed = now.duration_since(self.last);
        let floor = if verified {
            self.timing.initial_idle
        } else {
            self.timing.min_idle
        };
        let idle = elapsed.saturating_mul(3).clamp(floor, self.timing.max_idle);
        self.end = now
            .checked_add(idle)
            .ok_or(IdentityDenied)?
            .min(self.ceiling);
        self.last = now;
        self.count = count;
        self.verified = verified;
        Ok(())
    }

    pub(super) fn ready(&mut self, now: Instant) -> Result<(), IdentityDenied> {
        self.deadline(now)?;
        if !self.verified {
            return Err(IdentityDenied);
        }
        self.ready = true;
        Ok(())
    }
}

// Native SCM notifications are state transitions, not periodic sampling.
// The subscription borrows the service and owns the callback event until
// UnsubscribeServiceChangeNotifications has drained every outstanding callback.
use std::{
    ffi::c_void,
    os::windows::io::{AsRawHandle, OwnedHandle},
};
use windows_service::service::{Service, ServiceControlAccept, ServiceState};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    System::{
        Services::{
            SubscribeServiceChangeNotifications, UnsubscribeServiceChangeNotifications,
            PSC_NOTIFICATION_REGISTRATION, SC_EVENT_STATUS_CHANGE,
        },
        Threading::{ResetEvent, SetEvent, WaitForSingleObject},
    },
};

struct ServiceChanges<'a> {
    _service: &'a Service,
    event: OwnedHandle,
    subscription: PSC_NOTIFICATION_REGISTRATION,
}
unsafe extern "system" fn service_changed(_mask: u32, context: *const c_void) {
    // SAFETY: the event is retained until subscription callbacks drain.
    unsafe { SetEvent(context.cast_mut()) };
}
impl<'a> ServiceChanges<'a> {
    fn subscribe(service: &'a Service) -> Result<Self, IdentityDenied> {
        let event = crate::windows_bounded_pipe_io::event()?;
        let mut subscription = 0;
        let result = unsafe {
            SubscribeServiceChangeNotifications(
                service.raw_handle(),
                SC_EVENT_STATUS_CHANGE,
                Some(service_changed),
                event.as_raw_handle().cast(),
                &mut subscription,
            )
        };
        if result != 0 || subscription == 0 {
            return Err(IdentityDenied);
        }
        Ok(Self {
            _service: service,
            event,
            subscription,
        })
    }
    fn reset(&self) -> Result<(), IdentityDenied> {
        if unsafe { ResetEvent(self.event.as_raw_handle()) } == 0 {
            return Err(IdentityDenied);
        }
        Ok(())
    }
    fn wait(&self, end: Instant) -> Result<(), IdentityDenied> {
        let millis = crate::windows_bounded_pipe_io::remaining(end)?;
        if unsafe { WaitForSingleObject(self.event.as_raw_handle(), millis) } != WAIT_OBJECT_0 {
            return Err(IdentityDenied);
        }
        Ok(())
    }
}
impl Drop for ServiceChanges<'_> {
    fn drop(&mut self) {
        // Documented synchronous drain. Never unsubscribe from the callback.
        unsafe { UnsubscribeServiceChangeNotifications(self.subscription) };
    }
}

/// Cancel only the service this launcher actually started. Wait for real SCM
/// changes, including a START_PENDING -> RUNNING transition accepting STOP.
/// No second start, process adoption or termination by an untrusted PID.
pub(super) fn retire_service(service: &Service, end: Instant) -> Result<(), IdentityDenied> {
    let changes = ServiceChanges::subscribe(service)?;
    let mut stop_sent = false;
    loop {
        // Reset BEFORE observing state, so a change racing with the query
        // either appears in the query or leaves the event signalled.
        changes.reset()?;
        let status = service.query_status().map_err(|_| IdentityDenied)?;
        if status.current_state == ServiceState::Stopped {
            return Ok(());
        }
        if !stop_sent
            && status
                .controls_accepted
                .contains(ServiceControlAccept::STOP)
        {
            stop_sent = true;
            if service.stop().is_err() {
                let current = service.query_status().map_err(|_| IdentityDenied)?;
                if current.current_state == ServiceState::Stopped {
                    return Ok(());
                }
                if current.current_state != ServiceState::StopPending {
                    return Err(IdentityDenied);
                }
            }
            // Re-observe once after a control request, not on a timer.
            continue;
        }
        changes.wait(end)?;
    }
}
