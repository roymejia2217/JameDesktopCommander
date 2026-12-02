//! Managed SCM acceptance: independent administrator policy custody.
//! Not a production policy publisher or general client pathname resolver.
use super::object_security_for;
use jdc_authority_service::{
    epoch_anchor_wire::parse_epoch_digest_wire,
    managed_policy::{ManagedPolicy, Operation},
    windows_opened_read::read_opened_regular,
    windows_token::{scm_fixture_sid, verify_scm_fixture_identity, ScmFixtureRole},
    IdentityDenied,
};
use jdc_authority_store::policy_bytes::PolicyBytesStore;
use std::{
    fs::{File, OpenOptions},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsHandle,
    },
    path::Path,
};
use windows_sys::Win32::{
    Security::Authorization::SE_FILE_OBJECT,
    Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_SHARE_READ,
    },
};

const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

fn exact_acl(aces: &[Vec<u8>], authority: &[u8], issuer: Option<&[u8]>, directory: bool) -> bool {
    let mut expected = vec![
        (SYSTEM, FILE_ALL_ACCESS),
        (ADMINS, FILE_ALL_ACCESS),
        (authority, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
    ];
    if let Some(issuer) = issuer {
        expected.push((issuer, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE));
    }
    if aces.len() != expected.len() {
        return false;
    }
    let flags = if directory { 3 } else { 0 };
    for ace in aces {
        if ace.len() < 16
            || ace[0] != 0
            || ace[1] != flags
            || usize::from(u16::from_le_bytes([ace[2], ace[3]])) != ace.len()
        {
            return false;
        }
        let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
        let Some(index) = expected
            .iter()
            .position(|(sid, rights)| *sid == &ace[8..] && *rights == mask)
        else {
            return false;
        };
        expected.swap_remove(index);
    }
    expected.is_empty()
}

pub(super) fn open_protected(
    path: &Path,
    directory: bool,
    issuer: bool,
) -> Result<File, IdentityDenied> {
    let mut options = OpenOptions::new();
    options.read(true).share_mode(FILE_SHARE_READ).custom_flags(
        FILE_FLAG_OPEN_REPARSE_POINT
            | if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            },
    );
    let file = options.open(path).map_err(|_| IdentityDenied)?;
    let metadata = file.metadata().map_err(|_| IdentityDenied)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(IdentityDenied);
    }
    let (owner, aces, protected) = object_security_for(file.as_handle(), SE_FILE_OBJECT)?;
    let authority = scm_fixture_sid(ScmFixtureRole::Authority).map_err(|_| IdentityDenied)?;
    let issuer_sid = if issuer {
        Some(scm_fixture_sid(ScmFixtureRole::Issuer).map_err(|_| IdentityDenied)?)
    } else {
        None
    };
    if !protected
        || !matches!(owner.as_str(), "S-1-5-18" | "S-1-5-32-544")
        || !exact_acl(&aces, &authority, issuer_sid.as_deref(), directory)
    {
        return Err(IdentityDenied);
    }
    Ok(file)
}

pub(super) struct ManagedPolicyLease {
    _stage: File,
    _root: File,
    _source: File,
    _witness: File,
    _database: File,
    _anchor: File,
    epoch: u64,
}

impl ManagedPolicyLease {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    // The input comes only from the SCM's fixed staged executable path.
    // Retain directory and policy handles with no write/delete sharing for
    // the entire request; these do not defeat a privileged offline rollback.
    pub(super) fn acquire(root: &Path) -> Result<Self, IdentityDenied> {
        verify_scm_fixture_identity(ScmFixtureRole::Authority).map_err(|_| IdentityDenied)?;
        let stage = root.parent().ok_or(IdentityDenied)?;
        let stage_pin = open_protected(stage, true, true)?;
        let held_root = open_protected(root, true, false)?;
        let source = stage.join("policy-source");
        let witness = stage.join("policy-witness");
        let source_pin = open_protected(&source, true, false)?;
        let witness_pin = open_protected(&witness, true, false)?;
        let database = open_protected(&source.join("policy.sqlite3"), false, false)?;
        let anchor = open_protected(&witness.join("policy-anchor"), false, false)?;
        let image = read_opened_regular(database.try_clone().map_err(|_| IdentityDenied)?)
            .map_err(|_| IdentityDenied)?;
        let anchor_bytes = read_opened_regular(anchor.try_clone().map_err(|_| IdentityDenied)?)
            .map_err(|_| IdentityDenied)?;
        let (epoch, digest) = parse_epoch_digest_wire(&anchor_bytes)?;
        let snapshot = PolicyBytesStore::read_matching_serialized(&image, epoch, &digest)
            .map_err(|_| IdentityDenied)?;
        let policy = ManagedPolicy::decode(snapshot.bytes())?;
        if policy.roots().len() != 1
            || Path::new(policy.roots()[0].absolute_path()) != root
            || !policy.permits(
                policy.roots()[0].root_ref(),
                &held_root,
                Operation::ReadRegular,
            )?
        {
            return Err(IdentityDenied);
        }
        Ok(Self {
            _stage: stage_pin,
            _root: held_root,
            _source: source_pin,
            _witness: witness_pin,
            _database: database,
            _anchor: anchor,
            epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(sid: &[u8], rights: u32, flags: u8) -> Vec<u8> {
        let mut ace = vec![0, flags];
        ace.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
        ace.extend_from_slice(&rights.to_le_bytes());
        ace.extend_from_slice(sid);
        ace
    }

    #[test]
    fn exact_policy_acl_denies_extra_write_and_inherited_grants() {
        let authority = &[1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0];
        let mut aces = vec![
            allow(SYSTEM, FILE_ALL_ACCESS, 0),
            allow(ADMINS, FILE_ALL_ACCESS, 0),
            allow(authority, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, 0),
        ];
        assert!(exact_acl(&aces, authority, None, false));
        aces[2] = allow(authority, FILE_ALL_ACCESS, 0);
        assert!(!exact_acl(&aces, authority, None, false));
        aces[2] = allow(authority, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, 16);
        assert!(!exact_acl(&aces, authority, None, false));
        aces[2] = allow(authority, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, 0);
        aces.push(allow(authority, FILE_GENERIC_READ, 0));
        assert!(!exact_acl(&aces, authority, None, false));
    }
}
