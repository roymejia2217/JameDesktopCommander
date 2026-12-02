//! Nonrelease Windows SDK lifecycle custody. An unnamed, noninheritable
//! job admits exactly one process at CreateProcessW time; no breakaway.
//! This local proof is not the cross-account SCM authority or a sandbox.
use crate::IdentityDenied;
use std::{
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetHandleInformation, GetLastError, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JobObjectAssociateCompletionPortInformation,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject,
            JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        SystemServices::JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
        Threading::{GetProcessMitigationPolicy, ProcessChildProcessPolicy},
        IO::{CreateIoCompletionPort, GetQueuedCompletionStatus},
    },
};
const LIMITS: u32 = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

// Drop the job before its private completion port. The port is a wake-up
// mechanism, never an authorization or process-exit witness.
pub(crate) struct SdkJob(OwnedHandle, OwnedHandle);
impl SdkJob {
    pub(crate) fn new_local() -> Result<Self, IdentityDenied> {
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(IdentityDenied);
        }
        let job_handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if port.is_null() {
            return Err(IdentityDenied);
        }
        let job = Self(job_handle, unsafe { OwnedHandle::from_raw_handle(port) });
        for handle in [raw, port] {
            let mut flags = 0;
            if unsafe { GetHandleInformation(handle, &mut flags) } == 0
                || flags & HANDLE_FLAG_INHERIT != 0
            {
                return Err(IdentityDenied);
            }
        }
        // Associate before admission, while the job is empty. The private
        // completion key is compared as a value and never dereferenced.
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: raw,
            CompletionPort: port,
        };
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectAssociateCompletionPortInformation,
                (&association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = LIMITS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        job.verify_limits()?;
        job.verify_counts(0, 0)?;
        Ok(job)
    }
    pub(crate) fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }

    fn verify_limits(&self) -> Result<(), IdentityDenied> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut used = 0;
        if unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                &mut used,
            )
        } == 0
            || used != size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32
            || limits.BasicLimitInformation.LimitFlags != LIMITS
            || limits.BasicLimitInformation.ActiveProcessLimit != 1
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn counts(&self) -> Result<(u32, u32), IdentityDenied> {
        let mut counts = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let mut used = 0;
        if unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut counts as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                &mut used,
            )
        } == 0
            || used != size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32
        {
            return Err(IdentityDenied);
        }
        Ok((counts.TotalProcesses, counts.ActiveProcesses))
    }

    fn verify_counts(&self, total: u32, active: u32) -> Result<(), IdentityDenied> {
        let observed = self.counts()?;
        if observed != (total, active) {
            #[cfg(test)]
            eprintln!("SDK_JOB_ACCOUNTING expected=({total},{active}) observed={observed:?}");
            return Err(IdentityDenied);
        }
        Ok(())
    }

    pub(crate) fn verify_member(&self, child: BorrowedHandle<'_>) -> Result<(), IdentityDenied> {
        self.verify_limits()?;
        let mut member = 0;
        if unsafe { IsProcessInJob(child.as_raw_handle(), self.0.as_raw_handle(), &mut member) }
            == 0
            || member == 0
        {
            return Err(IdentityDenied);
        }
        let mut policy = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                child.as_raw_handle(),
                ProcessChildProcessPolicy,
                (&mut policy as *mut u32).cast(),
                size_of::<u32>(),
            )
        } == 0
            || policy & 1 != 1
        {
            return Err(IdentityDenied);
        }
        self.verify_counts(1, 1)
    }

    pub(crate) fn terminate(&self) -> Result<(), IdentityDenied> {
        if unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0.as_raw_handle(), 1)
        } == 0
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    // Windows does not guarantee that process-handle signaling and job
    // accounting become observable atomically. Callers must already hold
    // their independent, signaled process-exit witness. Only the exact
    // single-admission/zero-active accounting can complete this check.
    pub(crate) fn verify_finished(&self) -> Result<(), IdentityDenied> {
        self.verify_limits()?;
        match self.counts()? {
            (1, 0) => Ok(()),
            (1, 1) => self.await_terminal_accounting(),
            _ => self.verify_counts(1, 0),
        }
    }

    fn await_terminal_accounting(&self) -> Result<(), IdentityDenied> {
        const BOUND: Duration = Duration::from_secs(5);
        let started = Instant::now();
        loop {
            let Some(remaining) = BOUND.checked_sub(started.elapsed()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let millis = u32::try_from(remaining.as_nanos().div_ceil(1_000_000))
                .map_err(|_| IdentityDenied)?;
            let mut message = 0;
            let mut key = 0;
            let mut payload = ptr::null_mut();
            let success = unsafe {
                GetQueuedCompletionStatus(
                    self.1.as_raw_handle(),
                    &mut message,
                    &mut key,
                    &mut payload,
                    millis,
                )
            };
            if success == 0 {
                if unsafe { GetLastError() } != WAIT_TIMEOUT {
                    return Err(IdentityDenied);
                }
                break;
            }
            if key != self.0.as_raw_handle() as usize {
                return Err(IdentityDenied);
            }
            if message == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO {
                if !payload.is_null() {
                    return Err(IdentityDenied);
                }
                break;
            }
            // Drain only actual kernel notifications; no timed retry or
            // periodic accounting query. The same absolute deadline applies.
        }
        // Ordinary job notifications are best effort. Even on a missing
        // notification, only the final authoritative kernel state can pass.
        self.verify_limits()?;
        self.verify_counts(1, 0)
    }
}
