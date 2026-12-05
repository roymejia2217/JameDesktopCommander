//! Startup exchange on a service-owned, first-instance local pipe.
//! Neither a channel identifier nor a matching account grants authority.
//! No action forwarding or SCM activation is implemented here.
use crate::windows_bounded_pipe_io as bounded_io;
use crate::{
    token_policy::bounded_sid_bytes, windows_pipe_disclosure::write_chunk, IdentityDenied,
};
use std::{
    os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    },
    System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    },
};

pub(super) fn channel_name(id: &str) -> Result<String, IdentityDenied> {
    if id.len() != 32
        || id.bytes().all(|b| b == b'0')
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(IdentityDenied);
    }
    Ok(format!(r"\\.\pipe\RDesktopCommander.Interaction.v1.{id}"))
}
pub(super) fn grant_bytes(
    pid: u32,
    hwnd: u64,
    created: i64,
    seconds: u32,
) -> Result<[u8; 28], IdentityDenied> {
    if pid == 0
        || pid > i32::MAX as u32
        || hwnd == 0
        || created <= 0
        || !(1..=3600).contains(&seconds)
    {
        return Err(IdentityDenied);
    }
    let mut bytes = [0; 28];
    bytes[..4].copy_from_slice(b"RDI1");
    bytes[4..8].copy_from_slice(&pid.to_be_bytes());
    bytes[8..16].copy_from_slice(&hwnd.to_be_bytes());
    bytes[16..24].copy_from_slice(&created.to_be_bytes());
    bytes[24..].copy_from_slice(&seconds.to_be_bytes());
    Ok(bytes)
}

fn sid_string(bytes: &[u8]) -> Result<String, IdentityDenied> {
    if bounded_sid_bytes(bytes) != Some(bytes.len()) || bytes[1] == 0 {
        return Err(IdentityDenied);
    }
    let mut authority = [0u8; 8];
    authority[2..].copy_from_slice(&bytes[2..8]);
    let mut text = format!("S-1-{}", u64::from_be_bytes(authority));
    for chunk in bytes[8..].chunks_exact(4) {
        text.push_str(&format!(
            "-{}",
            u32::from_le_bytes(chunk.try_into().map_err(|_| IdentityDenied)?)
        ));
    }
    if text == "S-1-5-18" || text == "S-1-5-32-544" {
        return Err(IdentityDenied);
    }
    Ok(text)
}

pub(super) struct InteractionPipe(OwnedHandle);
impl InteractionPipe {
    pub(super) fn create(id: &str, worker_sid: &[u8]) -> Result<Self, IdentityDenied> {
        let name = channel_name(id)?;
        let sid = sid_string(worker_sid)?;
        // Explicit duplex data + read attributes + synchronize, no
        // FILE_CREATE_PIPE_INSTANCE, WRITE_DAC or WRITE_OWNER.
        let sddl = format!("O:SYD:P(A;;GA;;;SY)(A;;0x00100083;;;{sid})");
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut raw = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut raw,
                ptr::null_mut(),
            )
        } == 0
            || raw.is_null()
        {
            return Err(IdentityDenied);
        }
        struct Descriptor(*mut std::ffi::c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                unsafe { LocalFree(self.0) };
            }
        }
        let descriptor = Descriptor(raw);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        Self::create_raw(&name, &attributes)
    }

    fn create_raw(
        name: &str,
        attributes: *const SECURITY_ATTRIBUTES,
    ) -> Result<Self, IdentityDenied> {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                attributes,
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(IdentityDenied);
        }
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    pub(super) fn handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.0.as_handle()
    }

    /// One startup exchange under an absolute deadline; callers must drop
    /// the pipe and worker on failure. Auth is checked after actual reads.
    pub(super) fn exchange(
        &self,
        grant: &[u8; 28],
        mut attest: impl FnMut() -> Result<(), IdentityDenied>,
        mut live: impl FnMut() -> Result<(), IdentityDenied>,
    ) -> Result<(), IdentityDenied> {
        let end = bounded_io::deadline(Duration::from_secs(5))?;
        live()?;
        bounded_io::connect(self.handle(), end)?;
        let mut ready = [0u8; 1];
        bounded_io::read_checked(self.handle(), &mut ready, end, &mut |_| {}, &mut attest)?;
        if ready != *b"R" {
            return Err(IdentityDenied);
        }
        live()?;
        write_chunk(self.handle(), grant, bounded_io::remaining(end)?)?;
        let mut ack = [0u8; 1];
        bounded_io::read_checked(self.handle(), &mut ack, end, &mut |_| {}, &mut attest)?;
        if ack != *b"A" || Instant::now() >= end {
            return Err(IdentityDenied);
        }
        live()
    }
}

#[cfg(test)]
#[path = "windows_interaction_pipe_tests.rs"]
mod tests;
