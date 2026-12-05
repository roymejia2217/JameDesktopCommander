//! Windows-only read-only token observation for T011-C4o (non-release).
//! No public SCM authorization or service lifecycle is changed here.
use crate::token_policy::{
    bounded_buffer_span, bounded_sid_bytes, bounded_token_array, classify_token, integrity_sid_rid,
    validated_enabled_privilege_indices, PrivilegeRecord, TokenEvidence, TokenFinding,
};
use std::{collections::HashSet, ffi::c_void, iter, mem, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, HANDLE},
    Security::{
        EqualSid, GetTokenInformation, IsWellKnownSid, LookupAccountNameW, LookupPrivilegeNameW,
        TokenGroups, TokenIntegrityLevel, TokenPrimary, TokenPrivileges, TokenRestrictedSids,
        TokenType, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, LUID_AND_ATTRIBUTES,
        SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES,
        TOKEN_QUERY, TOKEN_TYPE, TOKEN_USER,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
const SERVICE_NAME: &str = "NT SERVICE\\RDesktopCommanderAuthority";

/// Fixed identities for the disposable cross-principal SCM experiment.
/// No arbitrary account string is accepted from an IPC caller.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScmFixtureRole {
    Authority,
    Issuer,
    OfficialHost,
}
impl ScmFixtureRole {
    pub fn service_name(self) -> &'static str {
        match self {
            Self::Authority => "RDesktopCommanderAuthority",
            Self::Issuer => "RDesktopCommanderIssuer",
            Self::OfficialHost => "RDesktopCommanderOfficialHost",
        }
    }
    fn account(self) -> &'static str {
        match self {
            Self::Authority => SERVICE_NAME,
            Self::Issuer => "NT SERVICE\\RDesktopCommanderIssuer",
            Self::OfficialHost => "NT SERVICE\\RDesktopCommanderOfficialHost",
        }
    }
}
const MAX_INFO_BYTES: usize = 16_384;
const MAX_SID_BYTES: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenUnverifiable;
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct RawInfo {
    words: Vec<usize>,
    used: usize,
}

// Owned SID bytes and attributes, never a pointer to GetTokenInformation memory.
// Private, deliberately not Debug or Serializable and never an authorization grant.
struct OwnedSidGroup {
    sid: Vec<u8>,
    attributes: u32,
}
impl OwnedSidGroup {
    fn is_consistent(&self) -> bool {
        const ENABLED: u32 = 0x4;
        const DENY_ONLY: u32 = 0x10;
        bounded_sid_bytes(&self.sid) == Some(self.sid.len())
            && self.attributes & (ENABLED | DENY_ONLY) != (ENABLED | DENY_ONLY)
    }
}
impl RawInfo {
    fn addr(&self) -> usize {
        self.words.as_ptr() as usize
    }
    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.used) }
    }
    fn fixed<T: Copy>(&self) -> Result<T, TokenUnverifiable> {
        if self.used < mem::size_of::<T>() {
            return Err(TokenUnverifiable);
        }
        Ok(unsafe { ptr::read_unaligned(self.words.as_ptr().cast::<T>()) })
    }
    // The SID must be entirely inside this allocation before any OS SID API.
    fn sid(&self, sid: *mut c_void) -> Result<&[u8], TokenUnverifiable> {
        let addr = sid as usize;
        if !bounded_buffer_span(self.addr(), self.used, addr, 8, 1) {
            return Err(TokenUnverifiable);
        }
        let offset = addr - self.addr();
        let remaining = &self.bytes()[offset..];
        let len = bounded_sid_bytes(remaining).ok_or(TokenUnverifiable)?;
        Ok(&remaining[..len])
    }
    fn copied_sid_group(
        &self,
        group: SID_AND_ATTRIBUTES,
    ) -> Result<OwnedSidGroup, TokenUnverifiable> {
        let observed = OwnedSidGroup {
            sid: self.sid(group.Sid)?.to_vec(),
            attributes: group.Attributes,
        };
        if !observed.is_consistent() {
            return Err(TokenUnverifiable);
        }
        Ok(observed)
    }
    fn sid_groups(&self) -> Result<Vec<SID_AND_ATTRIBUTES>, TokenUnverifiable> {
        let prefix = mem::offset_of!(TOKEN_GROUPS, Groups);
        if self.used < prefix {
            return Err(TokenUnverifiable);
        }
        let count: u32 = self.fixed()?;
        let count = count as usize;
        if !bounded_token_array(
            self.used,
            prefix,
            mem::size_of::<SID_AND_ATTRIBUTES>(),
            count,
        ) {
            return Err(TokenUnverifiable);
        }
        let base = unsafe { self.words.as_ptr().cast::<u8>().add(prefix) };
        let mut groups = Vec::with_capacity(count);
        let mut seen_sids = HashSet::with_capacity(count);
        for i in 0..count {
            let item = unsafe {
                ptr::read_unaligned(
                    base.add(i * mem::size_of::<SID_AND_ATTRIBUTES>())
                        .cast::<SID_AND_ATTRIBUTES>(),
                )
            };
            // Canonical SID bytes, not pointer identity, define uniqueness.
            // Reject duplicates before the buffer is passed to any OS SID API.
            if !seen_sids.insert(self.sid(item.Sid)?) {
                return Err(TokenUnverifiable);
            }
            groups.push(item);
        }
        Ok(groups)
    }
}
fn query(token: HANDLE, kind: i32) -> Result<RawInfo, TokenUnverifiable> {
    let mut required = 0u32;
    let first = unsafe { GetTokenInformation(token, kind, ptr::null_mut(), 0, &mut required) };
    if first != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || required == 0
        || (required as usize) > MAX_INFO_BYTES
    {
        return Err(TokenUnverifiable);
    }
    let mut words = vec![0usize; (required as usize).div_ceil(mem::size_of::<usize>())];
    let mut received = 0u32;
    if unsafe {
        GetTokenInformation(
            token,
            kind,
            words.as_mut_ptr().cast(),
            required,
            &mut received,
        )
    } == 0
        || received == 0
        || received > required
    {
        return Err(TokenUnverifiable);
    }
    Ok(RawInfo {
        words,
        used: received as usize,
    })
}
fn service_sid() -> Result<RawInfo, TokenUnverifiable> {
    fixture_role_sid(ScmFixtureRole::Authority)
}
fn fixture_role_sid(role: ScmFixtureRole) -> Result<RawInfo, TokenUnverifiable> {
    lookup_account_sid(role.account())
}
fn lookup_account_sid(account: &str) -> Result<RawInfo, TokenUnverifiable> {
    let name: Vec<u16> = account.encode_utf16().chain(iter::once(0)).collect();
    let (mut sid_bytes, mut domain_chars, mut use_type) = (0u32, 0u32, 0 as SID_NAME_USE);
    let first = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            ptr::null_mut(),
            &mut sid_bytes,
            ptr::null_mut(),
            &mut domain_chars,
            &mut use_type,
        )
    };
    if first != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || sid_bytes == 0
        || sid_bytes > MAX_SID_BYTES
        || domain_chars > 256
    {
        return Err(TokenUnverifiable);
    }
    let allocated_sid_bytes = sid_bytes;
    let mut words = vec![0usize; (sid_bytes as usize).div_ceil(mem::size_of::<usize>())];
    let mut domain = vec![0u16; (domain_chars as usize).max(1)];
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            words.as_mut_ptr().cast(),
            &mut sid_bytes,
            domain.as_mut_ptr(),
            &mut domain_chars,
            &mut use_type,
        )
    } == 0
        || sid_bytes == 0
        || sid_bytes > allocated_sid_bytes
    {
        return Err(TokenUnverifiable);
    }
    let sid = RawInfo {
        words,
        used: sid_bytes as usize,
    };
    sid.sid(sid.words.as_ptr().cast_mut().cast())?;
    Ok(sid)
}
// Resolve the complete inventory (including disabled entries) before
// classifying enabled names. Missing or duplicate native names deny.
fn resolve_enabled_privilege_names<F>(
    records: &[PrivilegeRecord],
    mut lookup: F,
) -> Result<Vec<String>, TokenUnverifiable>
where
    F: FnMut(usize) -> Result<String, TokenUnverifiable>,
{
    let enabled = validated_enabled_privilege_indices(records).ok_or(TokenUnverifiable)?;
    let mut seen_names = HashSet::with_capacity(records.len());
    let mut names = Vec::with_capacity(enabled.len());
    for index in 0..records.len() {
        let name = lookup(index)?;
        if name.is_empty() || !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(TokenUnverifiable);
        }
        if enabled.binary_search(&index).is_ok() {
            names.push(name);
        }
    }
    Ok(names)
}

fn native_privilege_records(
    info: &RawInfo,
) -> Result<(Vec<LUID_AND_ATTRIBUTES>, Vec<PrivilegeRecord>), TokenUnverifiable> {
    let prefix = mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    let count: u32 = info.fixed()?;
    let count = count as usize;
    if !bounded_token_array(
        info.used,
        prefix,
        mem::size_of::<LUID_AND_ATTRIBUTES>(),
        count,
    ) {
        return Err(TokenUnverifiable);
    }
    let base = unsafe { info.words.as_ptr().cast::<u8>().add(prefix) };
    let mut slots = Vec::with_capacity(count);
    let mut records = Vec::with_capacity(count);
    for index in 0..count {
        let slot = unsafe {
            ptr::read_unaligned(
                base.add(index * mem::size_of::<LUID_AND_ATTRIBUTES>())
                    .cast::<LUID_AND_ATTRIBUTES>(),
            )
        };
        records.push(PrivilegeRecord {
            luid_low: slot.Luid.LowPart,
            luid_high: slot.Luid.HighPart,
            attributes: slot.Attributes,
        });
        slots.push(slot);
    }
    validated_enabled_privilege_indices(&records).ok_or(TokenUnverifiable)?;
    Ok((slots, records))
}

fn enabled_privileges(info: &RawInfo) -> Result<Vec<String>, TokenUnverifiable> {
    let (slots, records) = native_privilege_records(info)?;
    resolve_enabled_privilege_names(&records, |index| {
        let mut buf = [0u16; 256];
        let mut chars = buf.len() as u32;
        if unsafe {
            LookupPrivilegeNameW(
                ptr::null(),
                &slots[index].Luid,
                buf.as_mut_ptr(),
                &mut chars,
            )
        } == 0
            || chars == 0
            || chars as usize > buf.len()
        {
            return Err(TokenUnverifiable);
        }
        String::from_utf16(&buf[..chars as usize]).map_err(|_| TokenUnverifiable)
    })
}
#[cfg(test)]
#[path = "windows_fixture_token_tests.rs"]
mod fixture_tests;

fn integrity_rid(info: &RawInfo) -> Result<u32, TokenUnverifiable> {
    let label: TOKEN_MANDATORY_LABEL = info.fixed()?;
    // RawInfo::sid performs pointer and complete-length checks first.
    // Pure parser insists on exactly one mandatory-integrity subauthority.
    let sid = info.sid(label.Label.Sid)?;
    integrity_sid_rid(sid).ok_or(TokenUnverifiable)
}
// Both C4g preflight and C4o SCM observation use these exact bounded
// Windows primitives, but each independent API owns and closes its handle.
fn open_current_process_token() -> Result<Handle, TokenUnverifiable> {
    open_process_token(unsafe { GetCurrentProcess() })
}

fn open_process_token(process: HANDLE) -> Result<Handle, TokenUnverifiable> {
    let mut raw: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(TokenUnverifiable);
    }
    Ok(Handle(raw))
}

fn token_user_matches_service(
    token: HANDLE,
    expected: &RawInfo,
) -> Result<Option<Vec<u8>>, TokenUnverifiable> {
    let identity_info = query(token, TokenUser)?;
    let user: TOKEN_USER = identity_info.fixed()?;
    // Validate the entire kernel-supplied SID before calling EqualSid.
    let validated_sid = identity_info.sid(user.User.Sid)?;
    let expected_sid = expected.words.as_ptr().cast_mut().cast();
    if unsafe { EqualSid(user.User.Sid, expected_sid) } == 0 {
        return Ok(None);
    }
    // Copy only the verified matching identity; never retain a native pointer.
    Ok(Some(validated_sid.to_vec()))
}

/// Standalone C4g process identity preflight. It never grants access.
/// Any missing, forged or corrupt identity is rejected without disclosure.
pub(crate) fn verify_current_process_identity() -> Result<(), TokenUnverifiable> {
    let token = open_current_process_token()?;
    let expected = service_sid()?;
    if token_user_matches_service(token.0, &expected)?.is_some() {
        Ok(())
    } else {
        Err(TokenUnverifiable)
    }
}

// Sensitive token attributes remain exclusively in this Windows module.
// No Debug, serialization, persistence or public getter: a future evidence
// writer must first pass a separate, independently reviewed confidentiality
// and provenance contract. This structure itself cannot grant I/O.
struct VerifiedScmTokenSnapshot {
    is_primary: bool,
    restricted_service_sid_attributes: Option<u32>,
    elevated_group_enabled: bool,
    integrity_rid: u32,
    enabled_privileges: Vec<String>,
    normal_groups: Vec<OwnedSidGroup>,
    restricted_groups: Vec<OwnedSidGroup>,
    token_user_sid: Vec<u8>,
    service_account_sid: Vec<u8>,
}

fn unique_group_sids(groups: &[OwnedSidGroup]) -> bool {
    let mut seen = HashSet::with_capacity(groups.len());
    groups.iter().all(|group| seen.insert(group.sid.as_slice()))
}

impl VerifiedScmTokenSnapshot {
    fn classify(&self) -> TokenFinding {
        if bounded_sid_bytes(&self.token_user_sid) != Some(self.token_user_sid.len())
            || bounded_sid_bytes(&self.service_account_sid) != Some(self.service_account_sid.len())
            || self.token_user_sid != self.service_account_sid
        {
            return TokenFinding::Unverifiable;
        }
        if !unique_group_sids(&self.normal_groups)
            || !unique_group_sids(&self.restricted_groups)
            || self
                .normal_groups
                .iter()
                .chain(self.restricted_groups.iter())
                .any(|group| !group.is_consistent())
        {
            return TokenFinding::Unverifiable;
        }
        let names: Vec<&str> = self.enabled_privileges.iter().map(String::as_str).collect();
        classify_token(&TokenEvidence {
            identity_matches: true,
            is_primary: self.is_primary,
            restricted_service_sid_attributes: self.restricted_service_sid_attributes,
            elevated_group_enabled: self.elevated_group_enabled,
            integrity_rid: Some(self.integrity_rid),
            enabled_privileges: &names,
        })
    }
}

// All attributes originate from the one kernel-issued token handle.
// No raw SID pointers survive the query buffers; only copied, validated
// names/flags remain in this in-process snapshot.
fn verified_snapshot(
    token: HANDLE,
    expected: &RawInfo,
    matched_user_sid: Vec<u8>,
) -> Result<VerifiedScmTokenSnapshot, TokenUnverifiable> {
    let expected_sid = expected.words.as_ptr().cast_mut().cast();
    let service_account_sid = expected.sid(expected_sid)?.to_vec();
    let token_type: TOKEN_TYPE = query(token, TokenType)?.fixed()?;
    let groups = query(token, TokenGroups)?;
    let normal_groups = groups.sid_groups()?;
    let mut copied_normal_groups = Vec::with_capacity(normal_groups.len());
    let mut elevated = false;
    for group in normal_groups {
        // The native API checks the original bounded kernel SID pointer.
        if group.Attributes & 0x4 != 0
            && (unsafe { IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) } != 0
                || unsafe { IsWellKnownSid(group.Sid, WinLocalSystemSid) } != 0)
        {
            elevated = true;
        }
        copied_normal_groups.push(groups.copied_sid_group(group)?);
    }
    let restricted = query(token, TokenRestrictedSids)?;
    let restricted_groups = restricted.sid_groups()?;
    let mut copied_restricted_groups = Vec::with_capacity(restricted_groups.len());
    let mut matching_attributes = None;
    for group in restricted_groups {
        if unsafe { EqualSid(group.Sid, expected_sid) } != 0
            && matching_attributes.replace(group.Attributes).is_some()
        {
            return Err(TokenUnverifiable);
        }
        copied_restricted_groups.push(restricted.copied_sid_group(group)?);
    }
    let integrity = integrity_rid(&query(token, TokenIntegrityLevel)?)?;
    let enabled = enabled_privileges(&query(token, TokenPrivileges)?)?;
    Ok(VerifiedScmTokenSnapshot {
        is_primary: token_type == TokenPrimary,
        restricted_service_sid_attributes: matching_attributes,
        elevated_group_enabled: elevated,
        integrity_rid: integrity,
        enabled_privileges: enabled,
        normal_groups: copied_normal_groups,
        restricted_groups: copied_restricted_groups,
        token_user_sid: matched_user_sid,
        service_account_sid,
    })
}

/// Nonrelease fixture: resolve the fixed virtual service SID from the OS,
/// not from a serialized token or a caller-supplied account name.
pub fn scm_fixture_sid(role: ScmFixtureRole) -> Result<Vec<u8>, TokenUnverifiable> {
    let expected = fixture_role_sid(role)?;
    Ok(expected
        .sid(expected.words.as_ptr().cast_mut().cast())?
        .to_vec())
}

/// Nonrelease fixture: independently verify the actual primary token.
/// Only the traversal privilege may exist, even disabled.
pub fn verify_scm_fixture_identity(role: ScmFixtureRole) -> Result<(), TokenUnverifiable> {
    let token = open_current_process_token()?;
    verify_scm_fixture_token(role, token.0)
}

/// Verify the fixed role using a kernel process handle, never a reported SID.
pub fn verify_scm_fixture_process_identity(
    role: ScmFixtureRole,
    process: std::os::windows::io::BorrowedHandle<'_>,
) -> Result<(), TokenUnverifiable> {
    use std::os::windows::io::AsRawHandle;
    let token = open_process_token(process.as_raw_handle())?;
    verify_scm_fixture_token(role, token.0)
}

pub(crate) fn verify_scm_fixture_token(
    role: ScmFixtureRole,
    token: HANDLE,
) -> Result<(), TokenUnverifiable> {
    let expected = fixture_role_sid(role)?;
    verify_restricted_service_token(token, &expected)
}

/// Fixed independent host service; no arbitrary account may select this role.
pub(crate) const INTERACTION_HOST_ACCOUNT: &str = r"NT SERVICE\RDesktopCommanderInteractionHost";

pub(crate) fn interaction_host_sid() -> Result<Vec<u8>, TokenUnverifiable> {
    let sid = lookup_account_sid(INTERACTION_HOST_ACCOUNT)?;
    Ok(sid.sid(sid.words.as_ptr().cast_mut().cast())?.to_vec())
}

pub(crate) fn verify_interaction_host_process_identity(
    process: std::os::windows::io::BorrowedHandle<'_>,
) -> Result<(), TokenUnverifiable> {
    use std::os::windows::io::AsRawHandle;
    let token = open_process_token(process.as_raw_handle())?;
    verify_interaction_host_token(&token)
}

pub(crate) fn verify_interaction_host_current_identity() -> Result<(), TokenUnverifiable> {
    verify_interaction_host_token(&open_current_process_token()?)
}

fn verify_interaction_host_token(token: &Handle) -> Result<(), TokenUnverifiable> {
    use windows_sys::Win32::Security::TokenSessionId;
    if query(token.0, TokenSessionId)?.fixed::<u32>()? != 0 {
        return Err(TokenUnverifiable);
    }
    let expected = lookup_account_sid(INTERACTION_HOST_ACCOUNT)?;
    verify_restricted_service_token(token.0, &expected)
}

fn verify_restricted_service_token(
    token: HANDLE,
    expected: &RawInfo,
) -> Result<(), TokenUnverifiable> {
    use windows_sys::Win32::Security::LookupPrivilegeValueW;
    let user = token_user_matches_service(token, expected)?.ok_or(TokenUnverifiable)?;
    let snapshot = verified_snapshot(token, expected, user)?;
    if !matches!(
        snapshot.classify(),
        TokenFinding::ObservedDenyOnly | TokenFinding::PrivilegeBaselineUnreviewed
    ) {
        return Err(TokenUnverifiable);
    }
    let (_, records) = native_privilege_records(&query(token, TokenPrivileges)?)?;
    let name: Vec<u16> = "SeChangeNotifyPrivilege"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut allowed = windows_sys::Win32::Foundation::LUID::default();
    if unsafe { LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut allowed) } == 0
        || records.iter().any(|record| {
            record.luid_low != allowed.LowPart || record.luid_high != allowed.HighPart
        })
    {
        return Err(TokenUnverifiable);
    }
    Ok(())
}

/// Read actual kernel-issued process token; caller cannot supply SID or claims.
/// SCM attests all attributes on one handle and remains deny-only.
pub fn observe_current_process_token() -> Result<TokenFinding, TokenUnverifiable> {
    let token = open_current_process_token()?;
    let expected = service_sid()?;
    let Some(user_sid) = token_user_matches_service(token.0, &expected)? else {
        return Ok(TokenFinding::IdentityMismatch);
    };
    let snapshot = verified_snapshot(token.0, &expected, user_sid)?;
    Ok(snapshot.classify())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token_policy::scm_terminal_denial_code;

    fn synthetic_groups() -> RawInfo {
        let mut info = RawInfo {
            words: vec![0usize; 32],
            used: 32 * mem::size_of::<usize>(),
        };
        let sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0];
        let field = mem::offset_of!(TOKEN_GROUPS, Groups);
        let sid_offset = field + mem::size_of::<SID_AND_ATTRIBUTES>() + 8;
        unsafe {
            let base = info.words.as_mut_ptr().cast::<u8>();
            ptr::write_unaligned(base.cast::<u32>(), 1);
            ptr::write_unaligned(
                base.add(field).cast::<SID_AND_ATTRIBUTES>(),
                SID_AND_ATTRIBUTES {
                    Sid: base.add(sid_offset).cast(),
                    Attributes: 0x4,
                },
            );
            ptr::copy_nonoverlapping(sid.as_ptr(), base.add(sid_offset), sid.len());
        }
        info
    }

    #[test]
    fn duplicate_native_group_sid_is_unverifiable_even_with_identical_attributes() {
        let mut info = RawInfo {
            words: vec![0usize; 64],
            used: 64 * mem::size_of::<usize>(),
        };
        let offset = mem::offset_of!(TOKEN_GROUPS, Groups);
        let sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0];
        // Distinct, non-overlapping native SID allocations with identical
        // canonical content: both are structurally valid before duplicate check.
        unsafe {
            let base = info.words.as_mut_ptr().cast::<u8>();
            ptr::write_unaligned(base.cast::<u32>(), 2);
            for (index, sid_offset) in [128usize, 160usize].into_iter().enumerate() {
                ptr::copy_nonoverlapping(sid.as_ptr(), base.add(sid_offset), sid.len());
                ptr::write_unaligned(
                    base.add(offset + index * mem::size_of::<SID_AND_ATTRIBUTES>())
                        .cast::<SID_AND_ATTRIBUTES>(),
                    SID_AND_ATTRIBUTES {
                        Sid: base.add(sid_offset).cast(),
                        Attributes: 0x4,
                    },
                );
                assert_eq!(info.sid(base.add(sid_offset).cast()).unwrap(), sid);
            }
        }
        assert!(info.sid_groups().is_err());
    }

    #[test]
    fn copied_group_sid_survives_original_kernel_buffer_mutation() {
        let mut raw = synthetic_groups();
        let item = raw.sid_groups().unwrap().remove(0);
        let copied = raw.copied_sid_group(item).unwrap();
        let expected = [1u8, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0];
        assert_eq!(copied.sid, expected);
        assert_eq!(copied.attributes, 0x4);
        assert!(copied.is_consistent());
        // Alter the originating token allocation after copying.
        let sid_offset = item.Sid as usize - raw.addr();
        unsafe {
            *raw.words.as_mut_ptr().cast::<u8>().add(sid_offset + 8) = 42;
        }
        assert_eq!(
            copied.sid, expected,
            "a copied SID must not alias the raw buffer"
        );
        assert_ne!(raw.sid(item.Sid).unwrap(), copied.sid.as_slice());
        let mut impossible = copied;
        impossible.attributes = 0x14; // enabled and deny-only simultaneously
        assert!(!impossible.is_consistent());
        let invalid_pointer = SID_AND_ATTRIBUTES {
            Sid: (raw.addr() + raw.used + 8) as *mut c_void,
            Attributes: 0x4,
        };
        assert!(raw.copied_sid_group(invalid_pointer).is_err());
    }

    #[test]
    fn kernel_buffer_sid_must_be_inside_allocation() {
        let mut info = synthetic_groups();
        assert_eq!(info.sid_groups().unwrap().len(), 1);
        let header = mem::offset_of!(TOKEN_GROUPS, Groups);
        let outside = (info.addr() + info.used + 8) as *mut c_void;
        unsafe {
            let base = info.words.as_mut_ptr().cast::<u8>();
            ptr::write_unaligned(
                base.add(header).cast::<SID_AND_ATTRIBUTES>(),
                SID_AND_ATTRIBUTES {
                    Sid: outside,
                    Attributes: 0x4,
                },
            );
        }
        assert!(info.sid_groups().is_err());
    }

    #[test]
    fn kernel_buffer_count_and_sid_revision_are_checked() {
        let mut info = synthetic_groups();
        unsafe {
            ptr::write_unaligned(info.words.as_mut_ptr().cast::<u32>(), 129);
        }
        assert!(info.sid_groups().is_err());
        let mut info = synthetic_groups();
        let sid_offset =
            mem::offset_of!(TOKEN_GROUPS, Groups) + mem::size_of::<SID_AND_ATTRIBUTES>() + 8;
        unsafe {
            *info.words.as_mut_ptr().cast::<u8>().add(sid_offset) = 2;
        }
        assert!(info.sid_groups().is_err());
    }

    #[test]
    fn token_user_sid_pointer_and_complete_length_are_bounded() {
        // A synthetic TOKEN_USER layout must not make a forged kernel
        // pointer readable just because its fixed-size header is present.
        let mut info = RawInfo {
            words: vec![0usize; 16],
            used: 16 * mem::size_of::<usize>(),
        };
        let base = info.words.as_mut_ptr().cast::<u8>();
        let forged = TOKEN_USER {
            User: SID_AND_ATTRIBUTES {
                Sid: (info.addr() + info.used + 8) as *mut c_void,
                Attributes: 0,
            },
        };
        unsafe {
            ptr::write_unaligned(base.cast::<TOKEN_USER>(), forged);
        }
        let user: TOKEN_USER = info.fixed().unwrap();
        assert!(info.sid(user.User.Sid).is_err());

        let sid_offset = mem::size_of::<TOKEN_USER>() + 8;
        let incomplete = [1u8, 2, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0];
        unsafe {
            ptr::write_unaligned(
                base.cast::<TOKEN_USER>(),
                TOKEN_USER {
                    User: SID_AND_ATTRIBUTES {
                        Sid: base.add(sid_offset).cast(),
                        Attributes: 0,
                    },
                },
            );
            ptr::copy_nonoverlapping(incomplete.as_ptr(), base.add(sid_offset), incomplete.len());
        }
        // One subauthority is missing; never call EqualSid.
        info.used = sid_offset + incomplete.len();
        let user: TOKEN_USER = info.fixed().unwrap();
        assert!(info.sid(user.User.Sid).is_err());
    }
    #[test]
    fn standalone_preflight_rejects_ordinary_process_identity() {
        // The CI process is not the temporary SCM virtual service account.
        assert!(verify_current_process_identity().is_err());
    }

    #[test]
    fn native_integrity_label_rejects_invalid_sid_pointer_and_extra_authority() {
        let mut info = RawInfo {
            words: vec![0usize; 16],
            used: 16 * mem::size_of::<usize>(),
        };
        let sid_offset = mem::size_of::<TOKEN_MANDATORY_LABEL>() + 8;
        let base = info.words.as_mut_ptr().cast::<u8>();
        let medium = [1u8, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0];
        unsafe {
            ptr::write_unaligned(
                base.cast::<TOKEN_MANDATORY_LABEL>(),
                TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES {
                        Sid: base.add(sid_offset).cast(),
                        Attributes: 0,
                    },
                },
            );
            ptr::copy_nonoverlapping(medium.as_ptr(), base.add(sid_offset), medium.len());
        }
        assert_eq!(integrity_rid(&info), Ok(0x2000));
        unsafe {
            *base.add(sid_offset + 1) = 2;
        }
        // The declared second subauthority has not been provided.
        info.used = sid_offset + 12;
        assert!(integrity_rid(&info).is_err());

        unsafe {
            ptr::write_unaligned(
                base.cast::<TOKEN_MANDATORY_LABEL>(),
                TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES {
                        Sid: (info.addr() + info.used + 8) as *mut c_void,
                        Attributes: 0,
                    },
                },
            );
        }
        assert!(integrity_rid(&info).is_err());
    }

    #[test]
    fn native_name_resolution_fails_closed_even_for_disabled_luids() {
        let records = [
            PrivilegeRecord {
                luid_low: 3,
                luid_high: 0,
                attributes: 0,
            },
            PrivilegeRecord {
                luid_low: 4,
                luid_high: 0,
                attributes: 0x2,
            },
        ];
        assert_eq!(
            resolve_enabled_privilege_names(&records, |i| {
                Ok(["SeChangeNotifyPrivilege", "SeImpersonatePrivilege"][i].into())
            }),
            Ok(vec!["SeImpersonatePrivilege".to_string()])
        );
        assert_eq!(
            resolve_enabled_privilege_names(&records, |i| {
                if i == 0 {
                    Err(TokenUnverifiable)
                } else {
                    Ok("SeImpersonatePrivilege".into())
                }
            }),
            Err(TokenUnverifiable)
        );
        assert_eq!(
            resolve_enabled_privilege_names(&records, |_| Ok("SeChangeNotifyPrivilege".into())),
            Err(TokenUnverifiable)
        );
        assert_eq!(
            resolve_enabled_privilege_names(&records, |_| Ok(String::new())),
            Err(TokenUnverifiable)
        );
    }

    #[test]
    fn in_process_verified_snapshot_keeps_privilege_names_private_and_deny_only() {
        let mut snapshot = VerifiedScmTokenSnapshot {
            is_primary: true,
            restricted_service_sid_attributes: Some(0x4),
            elevated_group_enabled: false,
            integrity_rid: 0x2000,
            enabled_privileges: vec!["SeChangeNotifyPrivilege".to_owned()],
            normal_groups: vec![],
            restricted_groups: vec![],
            token_user_sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0],
            service_account_sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0],
        };
        assert_eq!(
            snapshot.classify(),
            TokenFinding::PrivilegeBaselineUnreviewed
        );
        assert_eq!(scm_terminal_denial_code(Some(snapshot.classify())), 3);
        snapshot.enabled_privileges = vec!["SeDebugPrivilege".to_owned()];
        assert_eq!(snapshot.classify(), TokenFinding::BoundaryViolation);
        snapshot.enabled_privileges.clear();
        assert_eq!(snapshot.classify(), TokenFinding::ObservedDenyOnly);
        assert_eq!(scm_terminal_denial_code(Some(snapshot.classify())), 1);
        snapshot.restricted_groups.push(OwnedSidGroup {
            sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0],
            attributes: 0x14, // structurally inconsistent: enabled + deny-only
        });
        assert_eq!(snapshot.classify(), TokenFinding::Unverifiable);
        snapshot.restricted_groups.clear();
        let sid = vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0];
        snapshot.normal_groups = vec![
            OwnedSidGroup {
                sid: sid.clone(),
                attributes: 0x4,
            },
            OwnedSidGroup {
                sid: sid.clone(),
                attributes: 0x4,
            },
        ];
        assert_eq!(snapshot.classify(), TokenFinding::Unverifiable);
        snapshot.normal_groups.clear();
        snapshot.restricted_groups = vec![
            OwnedSidGroup {
                sid: sid.clone(),
                attributes: 0x4,
            },
            OwnedSidGroup {
                sid,
                attributes: 0x10,
            },
        ];
        assert_eq!(snapshot.classify(), TokenFinding::Unverifiable);
        snapshot.restricted_groups.clear();
        // The two TOKEN_GROUPS classes are distinct inventories: overlap
        // between their SIDs is permitted, duplication within either is not.
        snapshot.normal_groups = vec![OwnedSidGroup {
            sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0],
            attributes: 0x4,
        }];
        snapshot.restricted_groups = vec![OwnedSidGroup {
            sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0],
            attributes: 0x4,
        }];
        assert_eq!(snapshot.classify(), TokenFinding::ObservedDenyOnly);
        snapshot.normal_groups.clear();
        snapshot.restricted_groups.clear();
        snapshot.token_user_sid[8] = 99;
        assert_eq!(snapshot.classify(), TokenFinding::Unverifiable);
        snapshot.token_user_sid[8] = 80;
        snapshot.service_account_sid.truncate(9);
        assert_eq!(snapshot.classify(), TokenFinding::Unverifiable);
        snapshot.service_account_sid = vec![1, 1, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0];
        snapshot.integrity_rid = 0;
        assert_eq!(snapshot.classify(), TokenFinding::Unverifiable);
    }

    #[test]
    fn invalid_kernel_token_handle_never_produces_a_snapshot() {
        assert!(query(ptr::null_mut(), TokenType).is_err());
    }
}

// Kernel-observed token stamp, never a caller-supplied identity claim.
#[derive(Clone, PartialEq, Eq)]
struct InteractiveTokenStamp {
    user: Vec<u8>,
    authentication: (u32, i32),
    session: u32,
}

pub(crate) fn require_interaction_launcher_identity() -> Result<(), TokenUnverifiable> {
    verify_interaction_launcher_token(&open_current_process_token()?)
}

pub(crate) fn require_interaction_launcher_process_identity(
    process: std::os::windows::io::BorrowedHandle<'_>,
) -> Result<(), TokenUnverifiable> {
    use std::os::windows::io::AsRawHandle;
    verify_interaction_launcher_token(&open_process_token(process.as_raw_handle())?)
}

fn verify_interaction_launcher_token(token: &Handle) -> Result<(), TokenUnverifiable> {
    use windows_sys::Win32::Security::TokenSessionId;
    let info = query(token.0, TokenUser)?;
    let user: TOKEN_USER = info.fixed()?;
    info.sid(user.User.Sid)?;
    let session: u32 = query(token.0, TokenSessionId)?.fixed()?;
    let kind: TOKEN_TYPE = query(token.0, TokenType)?.fixed()?;
    if session != 0
        || kind != TokenPrimary
        || unsafe { IsWellKnownSid(user.User.Sid, WinLocalSystemSid) } == 0
    {
        return Err(TokenUnverifiable);
    }
    // LocalSystem alone is not the configured launcher identity. SCM
    // must enable this fixed service SID in its own process token.
    let service = lookup_account_sid(r"NT SERVICE\RDesktopCommanderInteractionLauncher")?;
    let expected = service.sid(service.words.as_ptr().cast_mut().cast())?;
    let groups = query(token.0, TokenGroups)?;
    let mut matches = 0;
    for group in groups.sid_groups()? {
        let checked = groups.copied_sid_group(group)?;
        if checked.sid == expected && checked.attributes & 4 != 0 {
            matches += 1;
        }
    }
    if matches != 1 {
        return Err(TokenUnverifiable);
    }
    Ok(())
}

// TokenElevation and TokenUIAccess are documented DWORD outputs.
// Read exact fixed-size fields without relying on the variable-length
// sizing probe used for SID/group/privilege allocations.
fn query_worker_flag(token: HANDLE, kind: i32) -> Result<u32, TokenUnverifiable> {
    use windows_sys::Win32::Security::{TokenElevation, TokenUIAccess};
    if kind != TokenElevation && kind != TokenUIAccess {
        return Err(TokenUnverifiable);
    }
    let mut value = 0u32;
    let mut used = 0u32;
    if unsafe {
        GetTokenInformation(
            token,
            kind,
            (&mut value as *mut u32).cast(),
            mem::size_of::<u32>() as u32,
            &mut used,
        )
    } == 0
        || used != mem::size_of::<u32>() as u32
    {
        return Err(TokenUnverifiable);
    }
    Ok(value)
}

fn observe_interactive_worker_token(
    token: HANDLE,
    session: u32,
) -> Result<InteractiveTokenStamp, TokenUnverifiable> {
    observe_worker_token_policy(token, session).map_err(|_| TokenUnverifiable)
}

fn observe_worker_token_policy(
    token: HANDLE,
    session: u32,
) -> Result<InteractiveTokenStamp, InteractiveTokenFailure> {
    use windows_sys::Win32::{
        Foundation::LUID,
        Security::{
            LookupPrivilegeValueW, TokenElevation, TokenOwner, TokenSessionId, TokenStatistics,
            TokenUIAccess, WinLocalServiceSid, WinNetworkServiceSid, TOKEN_OWNER, TOKEN_STATISTICS,
        },
    };
    use InteractiveTokenFailure as F;
    if session == 0 || session == u32::MAX {
        return Err(F::TokenShape);
    }
    let shape = || -> Result<_, TokenUnverifiable> {
        let kind: TOKEN_TYPE = query(token, TokenType)?.fixed()?;
        let observed_session: u32 = query(token, TokenSessionId)?.fixed()?;
        let elevation = query_worker_flag(token, TokenElevation)?;
        let ui_access = query_worker_flag(token, TokenUIAccess)?;
        let integrity = integrity_rid(&query(token, TokenIntegrityLevel)?)?;
        Ok((kind, observed_session, elevation, ui_access, integrity))
    };
    let (kind, observed_session, elevation, ui_access, integrity) =
        shape().map_err(|_| F::TokenShape)?;
    if kind != TokenPrimary
        || observed_session != session
        || elevation != 0
        || ui_access != 0
        || !(0x2000..0x3000).contains(&integrity)
    {
        return Err(F::TokenShape);
    }
    let info = query(token, TokenUser).map_err(|_| F::TokenIdentity)?;
    let user: TOKEN_USER = info.fixed().map_err(|_| F::TokenIdentity)?;
    let sid = info.sid(user.User.Sid).map_err(|_| F::TokenIdentity)?;
    if [
        WinLocalSystemSid,
        WinLocalServiceSid,
        WinNetworkServiceSid,
        WinBuiltinAdministratorsSid,
    ]
    .iter()
    .any(|&kind| unsafe { IsWellKnownSid(user.User.Sid, kind) } != 0)
    {
        return Err(F::TokenIdentity);
    }
    let owner_info = query(token, TokenOwner).map_err(|_| F::TokenOwner)?;
    let owner: TOKEN_OWNER = owner_info.fixed().map_err(|_| F::TokenOwner)?;
    if owner_info.sid(owner.Owner).map_err(|_| F::TokenOwner)? != sid {
        return Err(F::TokenOwner);
    }
    let groups = query(token, TokenGroups).map_err(|_| F::TokenGroups)?;
    for group in groups.sid_groups().map_err(|_| F::TokenGroups)? {
        let checked = groups.copied_sid_group(group).map_err(|_| F::TokenGroups)?;
        if checked.attributes & 4 != 0
            && unsafe {
                IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) != 0
                    || IsWellKnownSid(group.Sid, WinLocalSystemSid) != 0
            }
        {
            return Err(F::TokenGroups);
        }
    }
    // A worker never needs powerful privileges, even disabled. No changes
    // to the user's token, privilege assignments or desktop ACLs are made.
    let (_, records) =
        native_privilege_records(&query(token, TokenPrivileges).map_err(|_| F::TokenPrivileges)?)
            .map_err(|_| F::TokenPrivileges)?;
    for name in [
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
        "SeDebugPrivilege",
        "SeTcbPrivilege",
        "SeCreateTokenPrivilege",
        "SeImpersonatePrivilege",
        "SeLoadDriverPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
        "SeSecurityPrivilege",
        "SeManageVolumePrivilege",
    ] {
        let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut luid = LUID::default();
        if unsafe { LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) } == 0
            || records
                .iter()
                .any(|r| r.luid_low == luid.LowPart && r.luid_high == luid.HighPart)
        {
            return Err(F::TokenPrivileges);
        }
    }
    let stats: TOKEN_STATISTICS = query(token, TokenStatistics)
        .and_then(|info| info.fixed())
        .map_err(|_| F::TokenLogon)?;
    let authentication = (
        stats.AuthenticationId.LowPart,
        stats.AuthenticationId.HighPart,
    );
    if authentication == (0, 0) {
        return Err(F::TokenLogon);
    }
    Ok(InteractiveTokenStamp {
        user: sid.to_vec(),
        authentication,
        session,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerTokenSelection {
    Direct,
    LinkedLimited,
}

fn worker_token_selection(
    kind: windows_sys::Win32::Security::TOKEN_ELEVATION_TYPE,
    elevated: u32,
) -> Result<WorkerTokenSelection, TokenUnverifiable> {
    use windows_sys::Win32::Security::{
        TokenElevationTypeDefault, TokenElevationTypeFull, TokenElevationTypeLimited,
    };
    if elevated == 0 && (kind == TokenElevationTypeDefault || kind == TokenElevationTypeLimited) {
        Ok(WorkerTokenSelection::Direct)
    } else if elevated == 1 && kind == TokenElevationTypeFull {
        Ok(WorkerTokenSelection::LinkedLimited)
    } else {
        Err(TokenUnverifiable)
    }
}

// GetTokenInformation transfers ownership of a successful linked-token handle.
// Never promote an identification/impersonation token or adjust its privileges.
fn linked_worker_token(source: HANDLE) -> Result<Handle, TokenUnverifiable> {
    use windows_sys::Win32::Security::{TokenLinkedToken, TOKEN_LINKED_TOKEN};
    let mut linked = TOKEN_LINKED_TOKEN {
        LinkedToken: ptr::null_mut(),
    };
    let mut used = 0u32;
    if unsafe {
        GetTokenInformation(
            source,
            TokenLinkedToken,
            (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
            mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut used,
        )
    } == 0
        || linked.LinkedToken.is_null()
        || linked.LinkedToken == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
    {
        return Err(TokenUnverifiable);
    }
    let token = Handle(linked.LinkedToken);
    if used as usize != mem::size_of::<TOKEN_LINKED_TOKEN>() {
        return Err(TokenUnverifiable);
    }
    Ok(token)
}

fn select_interactive_worker_token(
    source: Handle,
    session: u32,
) -> Result<(Handle, InteractiveTokenStamp), InteractiveTokenFailure> {
    use windows_sys::Win32::Security::{
        TokenElevation, TokenElevationType, TokenElevationTypeLimited, TokenSessionId,
        TOKEN_ELEVATION_TYPE,
    };
    use InteractiveTokenFailure as F;
    let kind: TOKEN_TYPE = query(source.0, TokenType)
        .and_then(|info| info.fixed())
        .map_err(|_| F::SourceIdentity)?;
    let observed_session: u32 = query(source.0, TokenSessionId)
        .and_then(|info| info.fixed())
        .map_err(|_| F::SourceIdentity)?;
    if session == 0 || session == u32::MAX || kind != TokenPrimary || observed_session != session {
        return Err(F::SourceIdentity);
    }
    let elevation_type: TOKEN_ELEVATION_TYPE = query(source.0, TokenElevationType)
        .and_then(|info| info.fixed())
        .map_err(|_| F::ElevationSelection)?;
    let elevation =
        query_worker_flag(source.0, TokenElevation).map_err(|_| F::ElevationSelection)?;
    let token = match worker_token_selection(elevation_type, elevation)
        .map_err(|_| F::ElevationSelection)?
    {
        WorkerTokenSelection::Direct => source,
        WorkerTokenSelection::LinkedLimited => {
            // A full split token is never admitted. Only its OS-provided
            // limited counterpart for this same account/session is eligible.
            let linked = (|| -> Result<Handle, TokenUnverifiable> {
                let info = query(source.0, TokenUser)?;
                let user: TOKEN_USER = info.fixed()?;
                let source_sid = info.sid(user.User.Sid)?;
                let linked = linked_worker_token(source.0)?;
                let linked_type: TOKEN_ELEVATION_TYPE =
                    query(linked.0, TokenElevationType)?.fixed()?;
                let linked_info = query(linked.0, TokenUser)?;
                let linked_user: TOKEN_USER = linked_info.fixed()?;
                if linked_type != TokenElevationTypeLimited
                    || linked_info.sid(linked_user.User.Sid)? != source_sid
                {
                    return Err(TokenUnverifiable);
                }
                Ok(linked)
            })()
            .map_err(|_| F::LinkedToken)?;
            linked
        }
    };
    // The entire existing policy (primary token, session, elevation,
    // integrity, owner, groups, privileges and logon stamp) is unchanged.
    let stamp = observe_worker_token_policy(token.0, session)?;
    Ok((token, stamp))
}

/// Private token custody for the dedicated cross-session launcher. No token
/// export, account/password selection, privilege enabling or automatic
/// authorization. The issuer must separately hold an approved session grant.
pub struct InteractiveWorkerToken {
    token: Handle,
    stamp: InteractiveTokenStamp,
}
// Bounded non-sensitive classification, used only for nonrelease acceptance.
// No token data, raw Win32 messages, or permissions are returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum InteractiveTokenFailure {
    Issuer = 120,
    Session = 121,
    Query = 122,
    SourceIdentity = 125,
    ElevationSelection = 126,
    LinkedToken = 127,
    TokenShape = 128,
    TokenIdentity = 129,
    TokenOwner = 130,
    TokenGroups = 131,
    TokenPrivileges = 132,
    TokenLogon = 133,
}

impl InteractiveWorkerToken {
    pub fn acquire(
        lease: &crate::windows_interaction_session::SessionLease,
    ) -> Result<Self, TokenUnverifiable> {
        Self::acquire_checked(lease).map_err(|_| TokenUnverifiable)
    }

    #[cfg(feature = "scm-interaction-proof")]
    pub(crate) fn acquire_for_proof(
        lease: &crate::windows_interaction_session::SessionLease,
    ) -> Result<Self, u32> {
        Self::acquire_checked(lease).map_err(|reason| reason as u32)
    }

    fn acquire_checked(
        lease: &crate::windows_interaction_session::SessionLease,
    ) -> Result<Self, InteractiveTokenFailure> {
        use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
        use InteractiveTokenFailure as F;
        require_interaction_launcher_identity().map_err(|_| F::Issuer)?;
        lease.check().map_err(|_| F::Session)?;
        let mut raw = ptr::null_mut();
        if unsafe { WTSQueryUserToken(lease.session_id(), &mut raw) } == 0 || raw.is_null() {
            return Err(F::Query);
        }
        let (token, stamp) = select_interactive_worker_token(Handle(raw), lease.session_id())?;
        lease.check().map_err(|_| F::Session)?;
        Ok(Self { token, stamp })
    }

    pub(crate) fn borrow_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        // SAFETY: this view is tied to the owning token allocation.
        unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(self.token.0) }
    }

    pub(crate) fn user_sid(&self) -> &[u8] {
        &self.stamp.user
    }

    /// Observe the launched process through the retained creation handle,
    /// including its actual logon LUID, not merely the same account SID.
    pub fn verify_worker(
        &self,
        process: std::os::windows::io::BorrowedHandle<'_>,
        lease: &crate::windows_interaction_session::SessionLease,
    ) -> Result<(), TokenUnverifiable> {
        use std::os::windows::io::AsRawHandle;
        lease.check_worker(process).map_err(|_| TokenUnverifiable)?;
        let token = open_process_token(process.as_raw_handle())?;
        if observe_interactive_worker_token(self.token.0, lease.session_id())? != self.stamp
            || observe_interactive_worker_token(token.0, lease.session_id())? != self.stamp
        {
            return Err(TokenUnverifiable);
        }
        lease.check_worker(process).map_err(|_| TokenUnverifiable)
    }
}

#[cfg(test)]
mod interactive_worker_token_tests {

    #[test]
    fn worker_token_policy_diagnosis_is_bounded_and_preserves_denial() {
        use InteractiveTokenFailure as F;
        assert_eq!(
            observe_worker_token_policy(ptr::null_mut(), 0).err(),
            Some(F::TokenShape)
        );
        assert_eq!(
            observe_worker_token_policy(ptr::null_mut(), 1).err(),
            Some(F::TokenShape)
        );
        let token = open_current_process_token().unwrap();
        assert_eq!(
            observe_worker_token_policy(token.0, u32::MAX).err(),
            Some(F::TokenShape)
        );
        assert!(observe_interactive_worker_token(token.0, u32::MAX).is_err());
        let codes = [
            F::SourceIdentity,
            F::ElevationSelection,
            F::LinkedToken,
            F::TokenShape,
            F::TokenIdentity,
            F::TokenOwner,
            F::TokenGroups,
            F::TokenPrivileges,
            F::TokenLogon,
        ];
        assert_eq!(
            codes.map(|v| v as u32),
            [125, 126, 127, 128, 129, 130, 131, 132, 133]
        );
    }

    #[test]
    fn elevated_or_session_zero_token_cannot_be_accepted_as_interactive_worker() {
        let token = open_current_process_token().unwrap();
        assert!(observe_interactive_worker_token(token.0, 0).is_err());
        // No token contents or names are serialized.
        assert_ne!(
            InteractiveTokenFailure::Issuer as u32,
            InteractiveTokenFailure::TokenShape as u32
        );
        assert_ne!(
            InteractiveTokenFailure::Query as u32,
            InteractiveTokenFailure::TokenShape as u32
        );
    }

    use super::*;
    use std::time::Duration;
    use windows_sys::Win32::System::{
        RemoteDesktop::ProcessIdToSessionId, Threading::GetCurrentProcessId,
    };

    #[test]
    fn interactive_worker_launch_rejects_unapproved_image_before_token_acquisition() {
        use crate::windows_issued_client::CrossSessionInteractionWorker;
        let path = std::env::current_exe().unwrap();
        assert!(CrossSessionInteractionWorker::validate_image_path(&path).is_err());
        assert!(
            CrossSessionInteractionWorker::validate_image_path(std::path::Path::new(
                "DesktopCommander.UiBridge.exe"
            ))
            .is_err()
        );
    }

    #[test]
    fn worker_image_acl_requires_only_admin_system_and_bound_worker_read_execute() {
        use crate::windows_issued_client::CrossSessionInteractionWorker;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
        };
        let system = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let admins = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        let worker = [1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
        let ace = |sid: &[u8], rights: u32, flags: u8| {
            let mut bytes = vec![0, flags];
            bytes.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
            bytes.extend_from_slice(&rights.to_le_bytes());
            bytes.extend_from_slice(sid);
            bytes
        };
        let mut aces = vec![
            ace(&system, FILE_ALL_ACCESS, 0),
            ace(&admins, FILE_ALL_ACCESS, 0),
            ace(&worker, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, 0),
        ];
        assert!(CrossSessionInteractionWorker::exact_image_acl(
            &aces, &worker
        ));
        aces[2] = ace(&worker, FILE_ALL_ACCESS, 0);
        assert!(!CrossSessionInteractionWorker::exact_image_acl(
            &aces, &worker
        ));
    }

    #[test]
    fn worker_token_selection_never_admits_elevated_or_unknown_tokens() {
        use windows_sys::Win32::Security::{
            TokenElevationTypeDefault, TokenElevationTypeFull, TokenElevationTypeLimited,
        };
        use WorkerTokenSelection::{Direct, LinkedLimited};
        assert_eq!(
            worker_token_selection(TokenElevationTypeDefault, 0),
            Ok(Direct)
        );
        assert_eq!(
            worker_token_selection(TokenElevationTypeLimited, 0),
            Ok(Direct)
        );
        assert_eq!(
            worker_token_selection(TokenElevationTypeFull, 1),
            Ok(LinkedLimited)
        );
        for (kind, elevated) in [
            (TokenElevationTypeDefault, 1),
            (TokenElevationTypeLimited, 1),
            (TokenElevationTypeFull, 0),
            (TokenElevationTypeFull, 2),
            (0, 0),
        ] {
            assert!(worker_token_selection(kind, elevated).is_err());
        }
    }

    #[test]
    fn invalid_token_and_wrong_session_never_admit_worker() {
        assert!(observe_interactive_worker_token(ptr::null_mut(), 1).is_err());
        let token = open_current_process_token().unwrap();
        assert!(observe_interactive_worker_token(token.0, 0).is_err());
        assert!(observe_interactive_worker_token(token.0, u32::MAX).is_err());
    }

    #[test]
    fn ordinary_process_cannot_acquire_wts_worker_token() {
        // A non-System caller must fail even before attempting to select a
        // user token. No privilege is enabled or assigned by this test.
        assert!(require_interaction_launcher_identity().is_err());
    }

    #[test]
    #[ignore = "requires non-elevated unlocked interactive Windows session"]
    fn actual_worker_token_is_bound_to_session_and_logon() {
        let mut session = 0;
        assert_ne!(
            unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) },
            0
        );
        let token = open_current_process_token().unwrap();
        let expected = observe_interactive_worker_token(token.0, session).unwrap();
        let (selected, actual) = select_interactive_worker_token(token, session).unwrap();
        assert!(actual == expected);
        let token = selected;
        assert!(observe_interactive_worker_token(token.0, session).unwrap() == expected);
        assert!(observe_interactive_worker_token(token.0, session.saturating_add(1)).is_err());
        let lease = crate::windows_interaction_session::SessionLease::admit(
            session,
            Duration::from_secs(15),
        )
        .unwrap();
        assert!(
            InteractiveWorkerToken::acquire(&lease).is_err(),
            "ordinary user cannot mint an issued WTS token"
        );
    }
}
