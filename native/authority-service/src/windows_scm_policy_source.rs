//! Managed SCM acceptance: independent administrator policy custody.
//! Not a production policy publisher or general client pathname resolver.
use crate::{
    epoch_anchor_wire::parse_epoch_digest_wire,
    managed_policy::{ManagedPolicy, Operation},
    windows_acl_snapshot::trusted_file_aces,
    windows_opened_read::read_opened_regular,
    windows_token::{scm_fixture_sid, verify_scm_fixture_identity, ScmFixtureRole},
    IdentityDenied,
};
use jdc_authority_store::policy_bytes::{PolicyBytesStore, VerifiedPolicy};
use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_SHARE_READ,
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

pub fn open_protected(path: &Path, directory: bool, issuer: bool) -> Result<File, IdentityDenied> {
    open_protected_access(path, directory, issuer, false)
}

fn open_protected_access(
    path: &Path,
    directory: bool,
    issuer: bool,
    exclusive: bool,
) -> Result<File, IdentityDenied> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(exclusive)
        .share_mode(if exclusive { 0 } else { FILE_SHARE_READ })
        .custom_flags(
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
    let aces = trusted_file_aces(&file)?;
    let authority = scm_fixture_sid(ScmFixtureRole::Authority).map_err(|_| IdentityDenied)?;
    let issuer_sid = if issuer {
        Some(scm_fixture_sid(ScmFixtureRole::Issuer).map_err(|_| IdentityDenied)?)
    } else {
        None
    };
    if !exact_acl(&aces, &authority, issuer_sid.as_deref(), directory) {
        return Err(IdentityDenied);
    }
    Ok(file)
}

pub struct ManagedPolicyLease {
    _stage: File,
    _root: Option<File>,
    _source: File,
    _witness: File,
    _transition: File,
    _database: File,
    _anchor: File,
    snapshot: VerifiedPolicy,
}

impl ManagedPolicyLease {
    pub fn epoch(&self) -> u64 {
        self.snapshot.epoch()
    }

    #[cfg(feature = "scm-storage-proof")]
    pub(crate) fn snapshot(&self) -> &VerifiedPolicy {
        &self.snapshot
    }

    // The input comes only from the SCM's fixed staged executable path.
    // Retain directory and policy handles with no write/delete sharing for
    // the entire request; these do not defeat a privileged offline rollback.
    pub fn acquire(root: &Path) -> Result<Self, IdentityDenied> {
        let stage = root.parent().ok_or(IdentityDenied)?;
        let mut lease = Self::acquire_stage(stage)?;
        let held_root = open_protected(root, true, false)?;
        let policy = ManagedPolicy::decode(lease.snapshot.bytes())?;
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
        lease._root = Some(held_root);
        Ok(lease)
    }

    #[cfg(feature = "scm-storage-proof")]
    pub(crate) fn acquire_storage() -> Result<Self, IdentityDenied> {
        // Fixed SCM executable, never caller-selected policy storage.
        let exe = std::env::current_exe().map_err(|_| IdentityDenied)?;
        if exe.file_name().and_then(|name| name.to_str())
            != Some("jdc-authority-scm-issued-proof.exe")
        {
            return Err(IdentityDenied);
        }
        let stage = exe.parent().ok_or(IdentityDenied)?;
        let program_data = std::env::var_os("ProgramData").ok_or(IdentityDenied)?;
        if stage.parent() != Some(Path::new(&program_data)) {
            return Err(IdentityDenied);
        }
        let id = stage
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("JDC-T011-SCM-"))
            .ok_or(IdentityDenied)?;
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdentityDenied);
        }
        Self::acquire_stage(stage)
    }

    fn acquire_stage(stage: &Path) -> Result<Self, IdentityDenied> {
        verify_scm_fixture_identity(ScmFixtureRole::Authority).map_err(|_| IdentityDenied)?;
        let stage_pin = open_protected(stage, true, true)?;
        let source = stage.join("policy-source");
        let witness = stage.join("policy-witness");
        let source_pin = open_protected(&source, true, false)?;
        let witness_pin = open_protected(&witness, true, false)?;
        let transition = open_protected(&source.join("policy-transition"), false, false)?;
        if !read_opened_regular(transition.try_clone().map_err(|_| IdentityDenied)?)
            .map_err(|_| IdentityDenied)?
            .is_empty()
        {
            return Err(IdentityDenied);
        }
        let database = open_protected(&source.join("policy.sqlite3"), false, false)?;
        let anchor = open_protected(&witness.join("policy-anchor"), false, false)?;
        let image = read_opened_regular(database.try_clone().map_err(|_| IdentityDenied)?)
            .map_err(|_| IdentityDenied)?;
        let anchor_bytes = read_opened_regular(anchor.try_clone().map_err(|_| IdentityDenied)?)
            .map_err(|_| IdentityDenied)?;
        let (epoch, digest) = parse_epoch_digest_wire(&anchor_bytes)?;
        let snapshot = PolicyBytesStore::read_matching_serialized(&image, epoch, &digest)
            .map_err(|_| IdentityDenied)?;
        ManagedPolicy::decode(snapshot.bytes())?;
        Ok(Self {
            _stage: stage_pin,
            _root: None,
            _source: source_pin,
            _witness: witness_pin,
            _transition: transition,
            _database: database,
            _anchor: anchor,
            snapshot,
        })
    }
}

type Generation = (u64, [u8; 32]);

fn witness_bytes(generation: Generation) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..8].copy_from_slice(&generation.0.to_be_bytes());
    bytes[8..].copy_from_slice(&generation.1);
    bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Transition {
    old: Generation,
    next: Generation,
}

impl Transition {
    fn new(old: Generation, next: Generation) -> Result<Self, IdentityDenied> {
        if old.0 == 0 || next.0 <= old.0 || old.1 == [0; 32] || next.1 == [0; 32] || old.1 == next.1
        {
            return Err(IdentityDenied);
        }
        Ok(Self { old, next })
    }

    fn encode(self) -> [u8; 88] {
        let mut raw = [0; 88];
        raw[..8].copy_from_slice(b"JDC-POL1");
        raw[8..48].copy_from_slice(&witness_bytes(self.old));
        raw[48..].copy_from_slice(&witness_bytes(self.next));
        raw
    }

    fn decode(raw: &[u8]) -> Result<Self, IdentityDenied> {
        if raw.len() != 88 || &raw[..8] != b"JDC-POL1" {
            return Err(IdentityDenied);
        }
        Self::new(
            parse_epoch_digest_wire(&raw[8..48])?,
            parse_epoch_digest_wire(&raw[48..])?,
        )
    }
}

fn read_pinned(file: &File) -> Result<Vec<u8>, IdentityDenied> {
    read_opened_regular(file.try_clone().map_err(|_| IdentityDenied)?).map_err(|_| IdentityDenied)
}

fn verified_image(raw: &[u8]) -> Result<VerifiedPolicy, IdentityDenied> {
    let value = PolicyBytesStore::read_verified_serialized(raw).map_err(|_| IdentityDenied)?;
    ManagedPolicy::decode(value.bytes())?;
    Ok(value)
}

fn generation(value: &VerifiedPolicy) -> Generation {
    (value.epoch(), *value.digest())
}

fn write_synced(file: &mut File, bytes: &[u8]) -> Result<(), IdentityDenied> {
    file.seek(SeekFrom::Start(0)).map_err(|_| IdentityDenied)?;
    file.write_all(bytes).map_err(|_| IdentityDenied)?;
    file.set_len(bytes.len() as u64)
        .map_err(|_| IdentityDenied)?;
    file.sync_all().map_err(|_| IdentityDenied)?;
    if read_pinned(file)? != bytes {
        return Err(IdentityDenied);
    }
    Ok(())
}

/// Caller holds the exclusive transition, policy and witness handles. The
/// transition record is flushed before changing either object. Recovery
/// accepts only an exact forward transition with both objects in a known
/// old/new state; torn or ambiguous objects stay denied for investigation.
fn publish_generation(
    transition: &mut File,
    database: &mut File,
    anchor: &mut File,
    next_image: &[u8],
    recover: bool,
) -> Result<(), IdentityDenied> {
    let next = generation(&verified_image(next_image)?);
    let old_db = generation(&verified_image(&read_pinned(database)?)?);
    let old_anchor = parse_epoch_digest_wire(&read_pinned(anchor)?)?;
    let pending = read_pinned(transition)?;
    let record = if recover {
        let record = Transition::decode(&pending)?;
        if next != record.next
            || ![record.old, record.next].contains(&old_db)
            || ![record.old, record.next].contains(&old_anchor)
        {
            return Err(IdentityDenied);
        }
        record
    } else {
        if !pending.is_empty() || old_db != old_anchor {
            return Err(IdentityDenied);
        }
        let record = Transition::new(old_db, next)?;
        write_synced(transition, &record.encode())?;
        record
    };
    write_synced(database, next_image)?;
    write_synced(anchor, &witness_bytes(record.next))?;
    if generation(&verified_image(&read_pinned(database)?)?) != record.next
        || parse_epoch_digest_wire(&read_pinned(anchor)?)? != record.next
        || read_pinned(transition)? != record.encode()
    {
        return Err(IdentityDenied);
    }
    write_synced(transition, &[])
}

/// CI-only administrator entry. No caller-selected path, no creation of
/// authority, no elevation; the existing protected stage must already exist.
pub fn publish_revocation(root: &Path, recover: bool) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::Security::CheckTokenMembership;
    let mut admin = 0;
    // The aligned SID is S-1-5-32-544 (BUILTIN Administrators).
    let mut sid = [0x00000201u32, 0x05000000, 32, 544];
    // SAFETY: SID buffer is aligned, complete and live; membership is
    // evaluated against the effective token, not the environment.
    if unsafe { CheckTokenMembership(std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut admin) }
        == 0
        || admin == 0
    {
        return Err(IdentityDenied);
    }
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
        || std::env::var("GITHUB_REPOSITORY").as_deref() != Ok("roymejia2217/RDesktopCommander")
    {
        return Err(IdentityDenied);
    }
    let stage = root.parent().ok_or(IdentityDenied)?;
    let program_data = std::env::var_os("ProgramData").ok_or(IdentityDenied)?;
    if stage.parent() != Some(Path::new(&program_data)) {
        return Err(IdentityDenied);
    }
    let _stage = open_protected(stage, true, true)?;
    let _root = open_protected(root, true, false)?;
    let source = stage.join("policy-source");
    let witness = stage.join("policy-witness");
    let revoked = stage.join("policy-revoked");
    let _source = open_protected(&source, true, false)?;
    let _witness = open_protected(&witness, true, false)?;
    let _revoked = open_protected(&revoked, true, false)?;
    let next = open_protected(&revoked.join("policy.sqlite3"), false, false)?;
    let next_image = read_pinned(&next)?;
    if verified_image(&next_image)?.bytes() != ManagedPolicy::revoked().encode()? {
        return Err(IdentityDenied);
    }
    let mut transition =
        open_protected_access(&source.join("policy-transition"), false, false, true)?;
    let mut database = open_protected_access(&source.join("policy.sqlite3"), false, false, true)?;
    let mut anchor = open_protected_access(&witness.join("policy-anchor"), false, false, true)?;
    publish_generation(
        &mut transition,
        &mut database,
        &mut anchor,
        &next_image,
        recover,
    )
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
    fn publication_record_rejects_invalid_or_backward_generations() {
        let old = (7, [1; 32]);
        let next = (8, [2; 32]);
        let record = Transition::new(old, next).unwrap();
        assert_eq!(Transition::decode(&record.encode()).unwrap(), record);
        assert!(Transition::new(old, (6, [2; 32])).is_err());
        assert!(Transition::new(old, (8, [0; 32])).is_err());
        assert!(Transition::decode(&record.encode()[..87]).is_err());
        let mut corrupt = record.encode();
        corrupt[0] ^= 1;
        assert!(Transition::decode(&corrupt).is_err());
    }

    fn policy_image(path: &Path, epoch: u64, policy: &ManagedPolicy) -> Vec<u8> {
        let db = rusqlite::Connection::open(path).unwrap();
        db.execute_batch(
            "PRAGMA application_id=0x4A444332;
             PRAGMA user_version=2;
             CREATE TABLE protected_policy (slot INTEGER PRIMARY KEY CHECK(slot=1), epoch BLOB NOT NULL CHECK(length(epoch)=8), digest BLOB NOT NULL CHECK(length(digest)=32), policy_bytes BLOB NOT NULL CHECK(typeof(policy_bytes)='blob' AND length(policy_bytes)<=65536));
             INSERT INTO protected_policy VALUES(1,zeroblob(8),zeroblob(32),x'');",
        ).unwrap();
        drop(db);
        let mut store = PolicyBytesStore::open_existing(path).unwrap();
        store
            .commit_after(0, epoch, &policy.encode().unwrap())
            .unwrap();
        drop(store);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn exclusive_publication_and_recovery_preserve_exact_forward_generation() {
        use crate::managed_policy::{NativeRootIdentity, RootSpec};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&root)
            .unwrap();
        let policy = ManagedPolicy::new(vec![RootSpec::new(
            "0123456789abcdef0123456789abcdef".to_owned(),
            root.to_str().unwrap().to_owned(),
            NativeRootIdentity::observe(&held).unwrap(),
            vec![Operation::ReadRegular],
        )
        .unwrap()])
        .unwrap();
        let old = policy_image(&temp.path().join("old.sqlite3"), 7, &policy);
        let next = policy_image(
            &temp.path().join("next.sqlite3"),
            8,
            &ManagedPolicy::revoked(),
        );
        let old_generation = generation(&verified_image(&old).unwrap());
        let next_generation = generation(&verified_image(&next).unwrap());
        let record = Transition::new(old_generation, next_generation).unwrap();
        let lock_path = temp.path().join("policy-transition");
        let db_path = temp.path().join("policy.sqlite3");
        let anchor_path = temp.path().join("policy-anchor");
        let exclusive = |path: &Path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(path)
        };
        std::fs::write(&lock_path, []).unwrap();
        std::fs::write(&db_path, &old).unwrap();
        std::fs::write(&anchor_path, witness_bytes(old_generation)).unwrap();
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&lock_path)
            .unwrap();
        assert_eq!(exclusive(&lock_path).unwrap_err().raw_os_error(), Some(32));
        drop(reader);

        let mut lock = exclusive(&lock_path).unwrap();
        let mut db = exclusive(&db_path).unwrap();
        let mut anchor = exclusive(&anchor_path).unwrap();
        assert!(publish_generation(&mut lock, &mut db, &mut anchor, &old, false).is_err());
        assert!(read_pinned(&lock).unwrap().is_empty());
        publish_generation(&mut lock, &mut db, &mut anchor, &next, false).unwrap();
        assert!(read_pinned(&lock).unwrap().is_empty());
        assert_eq!(read_pinned(&db).unwrap(), next);
        assert_eq!(
            read_pinned(&anchor).unwrap(),
            witness_bytes(next_generation)
        );
        assert!(publish_generation(&mut lock, &mut db, &mut anchor, &old, false).is_err());

        // A persisted intent and new database, but old witness, model the
        // exact interrupted transition; no other generation may recover it.
        write_synced(&mut lock, &record.encode()).unwrap();
        write_synced(&mut anchor, &witness_bytes(old_generation)).unwrap();
        assert!(publish_generation(&mut lock, &mut db, &mut anchor, &next, false).is_err());
        assert!(publish_generation(&mut lock, &mut db, &mut anchor, &old, true).is_err());
        assert_eq!(read_pinned(&lock).unwrap(), record.encode());
        publish_generation(&mut lock, &mut db, &mut anchor, &next, true).unwrap();
        assert!(read_pinned(&lock).unwrap().is_empty());
        assert_eq!(
            read_pinned(&anchor).unwrap(),
            witness_bytes(next_generation)
        );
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
