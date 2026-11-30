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
pub(super) unsafe fn copy_aces(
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
