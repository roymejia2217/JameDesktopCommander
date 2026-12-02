//! Versioned, exact-byte policy data bound to retained native directory objects.
//! The publisher and OS custody are independent prerequisites. This module
//! never opens a client path, authenticates a peer or grants filesystem I/O.
use crate::IdentityDenied;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs::File, path::Path};

const VERSION: u32 = 2;
const MAX_ROOTS: usize = 16;
const MAX_POLICY_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    ReadRegular,
    Create,
    Append,
    Rewrite,
    Rename,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeRootIdentity {
    Linux {
        device: u64,
        inode: u64,
    },
    Windows {
        volume_serial: u64,
        file_id: [u8; 16],
    },
}

impl NativeRootIdentity {
    fn valid(&self) -> bool {
        match self {
            Self::Linux { device, inode } => {
                cfg!(target_os = "linux") && *device != 0 && *inode != 0
            }
            Self::Windows {
                volume_serial,
                file_id,
            } => cfg!(windows) && *volume_serial != 0 && *file_id != [0; 16],
        }
    }

    /// Observe only the already-held directory; no ambient pathname reopen.
    /// A matching identity is not proof of an isolated storage domain.
    pub fn observe(file: &File) -> Result<Self, IdentityDenied> {
        let metadata = file.metadata().map_err(|_| IdentityDenied)?;
        if !metadata.is_dir() {
            return Err(IdentityDenied);
        }
        #[cfg(target_os = "linux")]
        let id = {
            use std::os::unix::fs::MetadataExt;
            Self::Linux {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        };
        #[cfg(windows)]
        let id = {
            use std::{
                mem::{size_of, MaybeUninit},
                os::windows::{fs::MetadataExt, io::AsRawHandle},
            };
            use windows_sys::Win32::Storage::FileSystem::{
                FileIdInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT,
                FILE_ID_INFO,
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(IdentityDenied);
            }
            let mut result = MaybeUninit::<FILE_ID_INFO>::uninit();
            // SAFETY: File owns a live handle and the API initializes the
            // complete fixed-size structure only on a successful return.
            if unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle(),
                    FileIdInfo,
                    result.as_mut_ptr().cast(),
                    size_of::<FILE_ID_INFO>() as u32,
                )
            } == 0
            {
                return Err(IdentityDenied);
            }
            let result = unsafe { result.assume_init() };
            Self::Windows {
                volume_serial: result.VolumeSerialNumber,
                file_id: result.FileId.Identifier,
            }
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        return Err(IdentityDenied);
        #[cfg(any(windows, target_os = "linux"))]
        if id.valid() {
            Ok(id)
        } else {
            Err(IdentityDenied)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootSpec {
    root_ref: String,
    absolute_path: String,
    object_identity: NativeRootIdentity,
    operations: Vec<Operation>,
}

fn valid_root_ref(s: &str) -> bool {
    s.len() == 32
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Policy paths are administrator-supplied data only. Identity is verified
// separately on the retained handle; lexical acceptance is not confinement.
#[cfg(windows)]
pub(crate) fn valid_windows_volume_root(s: &str) -> bool {
    let Some(id) = s
        .strip_prefix(r"\\?\Volume{")
        .and_then(|x| x.strip_suffix("}\\"))
    else {
        return false;
    };
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn valid_path(s: &str) -> bool {
    #[cfg(windows)]
    if valid_windows_volume_root(s) {
        return true;
    }
    if s.is_empty() || s.len() > 4096 || s.contains('\0') || !Path::new(s).is_absolute() {
        return false;
    }
    #[cfg(windows)]
    let (suffix, separator) = {
        let b = s.as_bytes();
        if b.len() < 4
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || b[2] != b'\\'
            || s.contains('/')
        {
            return false;
        }
        (&s[3..], '\\')
    };
    #[cfg(not(windows))]
    let (suffix, separator) = (&s[1..], '/');
    let mut count = 0;
    for part in suffix.split(separator) {
        count += 1;
        if count > 64 || part.is_empty() || part == "." || part == ".." {
            return false;
        }
        #[cfg(windows)]
        if part.contains([':', '<', '>', '"', '|', '?', '*']) || part.ends_with(['.', ' ']) {
            return false;
        }
    }
    count > 0
}

impl RootSpec {
    pub fn new(
        root_ref: String,
        absolute_path: String,
        object_identity: NativeRootIdentity,
        operations: Vec<Operation>,
    ) -> Result<Self, IdentityDenied> {
        let root = Self {
            root_ref,
            absolute_path,
            object_identity,
            operations,
        };
        root.validate()?;
        Ok(root)
    }

    fn validate(&self) -> Result<(), IdentityDenied> {
        let unique: HashSet<_> = self.operations.iter().collect();
        if !valid_root_ref(&self.root_ref)
            || !valid_path(&self.absolute_path)
            || !self.object_identity.valid()
            || self.operations.is_empty()
            || unique.len() != self.operations.len()
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    pub fn root_ref(&self) -> &str {
        &self.root_ref
    }
    pub fn absolute_path(&self) -> &str {
        &self.absolute_path
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Restricted,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPolicy {
    version: u32,
    mode: Mode,
    roots: Vec<RootSpec>,
}

impl ManagedPolicy {
    pub fn new(roots: Vec<RootSpec>) -> Result<Self, IdentityDenied> {
        let policy = Self {
            version: VERSION,
            mode: Mode::Restricted,
            roots,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Explicit deny-all generation, never the legacy unrestricted config.
    pub fn revoked() -> Self {
        Self {
            version: VERSION,
            mode: Mode::Revoked,
            roots: Vec::new(),
        }
    }

    fn validate(&self) -> Result<(), IdentityDenied> {
        if self.version != VERSION {
            return Err(IdentityDenied);
        }
        if self.mode == Mode::Revoked {
            return if self.roots.is_empty() {
                Ok(())
            } else {
                Err(IdentityDenied)
            };
        }
        if self.roots.is_empty() || self.roots.len() > MAX_ROOTS {
            return Err(IdentityDenied);
        }
        let mut refs = HashSet::new();
        let mut paths = HashSet::new();
        let mut identities = HashSet::new();
        for root in &self.roots {
            root.validate()?;
            #[cfg(windows)]
            let path = root.absolute_path.to_lowercase();
            #[cfg(not(windows))]
            let path = root.absolute_path.clone();
            if !refs.insert(&root.root_ref)
                || !paths.insert(path)
                || !identities.insert(&root.object_identity)
            {
                return Err(IdentityDenied);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, IdentityDenied> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| IdentityDenied)?;
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(IdentityDenied);
        }
        Ok(bytes)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, IdentityDenied> {
        if raw.is_empty() || raw.len() > MAX_POLICY_BYTES {
            return Err(IdentityDenied);
        }
        let policy: Self = serde_json::from_slice(raw).map_err(|_| IdentityDenied)?;
        if policy.encode()?.as_slice() != raw {
            return Err(IdentityDenied);
        }
        Ok(policy)
    }

    pub fn roots(&self) -> &[RootSpec] {
        &self.roots
    }

    /// Data-only policy matching. A broker must also establish publisher
    /// custody, current epoch, authenticated peer and native domain isolation.
    pub fn permits(
        &self,
        root_ref: &str,
        held: &File,
        operation: Operation,
    ) -> Result<bool, IdentityDenied> {
        let Some(root) = self.roots.iter().find(|root| root.root_ref == root_ref) else {
            return Ok(false);
        };
        Ok(root.operations.contains(&operation)
            && root.object_identity == NativeRootIdentity::observe(held)?)
    }
}

#[cfg(all(test, windows))]
mod windows_volume_policy_tests {
    use super::*;
    #[test]
    fn canonical_volume_root_is_allowed_without_general_device_namespace() {
        assert!(valid_path(
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\"
        ));
        for rejected in [
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\child",
            r"\\?\Volume{not-a-guid}\",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\",
            r"\\.\C:\",
            r"C:\",
        ] {
            assert!(!valid_path(rejected), "{rejected}");
        }
    }
}
