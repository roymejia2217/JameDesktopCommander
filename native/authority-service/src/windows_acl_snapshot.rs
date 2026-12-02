//! Bounded copies of Windows-owned DACLs. Never dereference a GetAce pointer.
use super::IdentityDenied;
use std::{ffi::c_void, mem::size_of};
use windows_sys::Win32::{
    Security::{AclSizeInformation, GetAclInformation, IsValidAcl, ACL, ACL_SIZE_INFORMATION},
    System::Memory::LocalSize,
};

fn parse_aces(bytes: &[u8], count: usize) -> Result<Vec<Vec<u8>>, IdentityDenied> {
    let header = bytes.get(..8).ok_or(IdentityDenied)?;
    let size = u16::from_le_bytes([header[2], header[3]]) as usize;
    let declared = u16::from_le_bytes([header[4], header[5]]) as usize;
    if !(1..=4).contains(&count)
        || declared != count
        || !matches!(header[0], 2 | 4)
        || size < bytes.len()
        || size > 4096
        || !size.is_multiple_of(4)
        || header[1] != 0
        || header[6..8] != [0, 0]
    {
        return Err(IdentityDenied);
    }
    let mut remaining = &bytes[8..];
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let header = remaining.get(..4).ok_or(IdentityDenied)?;
        let length = u16::from_le_bytes([header[2], header[3]]) as usize;
        if length < 4 || !length.is_multiple_of(4) {
            return Err(IdentityDenied);
        }
        let (entry, rest) = remaining.split_at_checked(length).ok_or(IdentityDenied)?;
        entries.push(entry.to_vec());
        remaining = rest;
    }
    if !remaining.is_empty() {
        return Err(IdentityDenied);
    }
    Ok(entries)
}

/// # Safety
/// `descriptor` is a live LocalFree-owned descriptor from a successful
/// Windows API call; `acl` is its DACL pointer. Both remain live and
/// immutable throughout this call. No caller-controlled pointers are valid.
pub unsafe fn copy_aces(
    descriptor: *mut c_void,
    acl: *mut ACL,
) -> Result<Vec<Vec<u8>>, IdentityDenied> {
    if descriptor.is_null() || acl.is_null() {
        return Err(IdentityDenied);
    }
    let allocation = unsafe { LocalSize(descriptor) };
    let offset = (acl as usize)
        .checked_sub(descriptor as usize)
        .ok_or(IdentityDenied)?;
    if !(20..=1024 * 1024).contains(&allocation)
        || offset < 20
        || !offset.is_multiple_of(4)
        || offset
            .checked_add(8)
            .filter(|end| *end <= allocation)
            .is_none()
    {
        return Err(IdentityDenied);
    }
    // Only fixed initialized fields of the OS-returned descriptor and ACL.
    let base = descriptor.cast::<u8>();
    let header = unsafe { std::slice::from_raw_parts(base, 20) };
    let control = u16::from_le_bytes([header[2], header[3]]);
    let dacl_offset =
        u32::from_le_bytes(header[16..20].try_into().map_err(|_| IdentityDenied)?) as usize;
    if header[0] != 1 || control & 0x8004 != 0x8004 || dacl_offset != offset {
        return Err(IdentityDenied);
    }
    let acl_start = unsafe { base.add(offset) };
    let header = unsafe { std::slice::from_raw_parts(acl_start, 8) };
    let size = u16::from_le_bytes([header[2], header[3]]) as usize;
    if !(8..=4096).contains(&size)
        || offset
            .checked_add(size)
            .filter(|end| *end <= allocation)
            .is_none()
        || unsafe { IsValidAcl(acl) } == 0
    {
        return Err(IdentityDenied);
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    let used = info.AclBytesInUse as usize;
    if !(8..=size).contains(&used) || used.checked_add(info.AclBytesFree as usize) != Some(size) {
        return Err(IdentityDenied);
    }
    // Bytes in use are initialized; never read the free ACL tail.
    parse_aces(
        unsafe { std::slice::from_raw_parts(acl_start, used) },
        info.AceCount as usize,
    )
}

/// Inspect an already-open file object; reject any non-administrative
/// owner, inherited DACL or malformed OS-returned ACL. No pathname lookup.
pub(crate) fn trusted_file_aces(file: &std::fs::File) -> Result<Vec<Vec<u8>>, IdentityDenied> {
    use std::{os::windows::io::AsRawHandle, ptr};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            EqualSid, GetSecurityDescriptorControl, IsValidSid, DACL_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        },
    };
    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocation returned by GetSecurityInfo.
                unsafe { LocalFree(self.0) };
            }
        }
    }
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    let mut raw = ptr::null_mut();
    // SAFETY: the retained File owns the handle and all output slots are live.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut raw,
        )
    };
    let descriptor = Local(raw);
    if status != 0 || raw.is_null() || owner.is_null() || acl.is_null() {
        return Err(IdentityDenied);
    }
    let mut system = [0x00000101u32, 0x05000000, 18];
    let mut admins = [0x00000201u32, 0x05000000, 32, 544];
    let (mut control, mut revision) = (0u16, 0u32);
    // SAFETY: the returned descriptor remains live; the well-known SID
    // buffers contain complete aligned Windows SID structures.
    if unsafe {
        IsValidSid(owner) == 0
            || (EqualSid(owner, system.as_mut_ptr().cast()) == 0
                && EqualSid(owner, admins.as_mut_ptr().cast()) == 0)
            || GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
    } || control & SE_DACL_PROTECTED == 0
    {
        return Err(IdentityDenied);
    }
    // SAFETY: owner retains descriptor and its DACL for the entire copy.
    unsafe { copy_aces(descriptor.0, acl) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_acl_snapshot_rejects_truncation_and_inconsistent_ace_lengths() {
        // One ACCESS_ALLOWED_ACE with a real Everyone SID.
        let valid = [
            2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
        ];
        assert_eq!(parse_aces(&valid, 1).unwrap(), vec![valid[8..].to_vec()]);
        for length in 0..valid.len() {
            assert!(parse_aces(&valid[..length], 1).is_err());
        }
        for size in [0u8, 3, 5, 16, 255] {
            let mut bad = valid;
            bad[10] = size;
            assert!(parse_aces(&bad, 1).is_err());
        }
        assert!(parse_aces(&valid, 2).is_err());
        assert!(parse_aces(&valid, 0).is_err());
        let mut extra = valid.to_vec();
        extra.extend_from_slice(&[0; 4]);
        assert!(parse_aces(&extra, 1).is_err());
    }
}
