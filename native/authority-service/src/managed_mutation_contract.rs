//! Common nonshipping managed-object contract; admission remains separate.
pub(super) const MAX_BYTES: usize = 1024 * 1024;
pub(super) const STAGE: &str = ".jdc-stage";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MutationError {
    Denied,
    Collision,
    RecoveryRequired,
}

pub(super) enum Operation<'a> {
    Create { name: &'a str, bytes: &'a [u8] },
    Append { name: &'a str, bytes: &'a [u8] },
    Rewrite { name: &'a str, bytes: &'a [u8] },
    Rename { from: &'a str, to: &'a str },
}

// Deliberately narrow flat, portable experimental namespace. No streams,
// separator, private staging names, or DOS device aliases.
pub(super) fn valid_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
}

pub(super) type RecoveryArm<'a> = &'a mut dyn FnMut(&RecoveryWitness) -> Result<(), MutationError>;

// Bounded, protected journal evidence, never supplied by an MCP caller.
// A stamp describes the exact native object and its complete bounded bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ObjectStamp {
    identity: [u64; 2],
    digest: [u8; 32],
}

impl ObjectStamp {
    pub(super) fn read(file: &std::fs::File, identity: [u64; 2]) -> Result<Self, MutationError> {
        use sha2::{Digest, Sha256};
        use std::io::{Read, Seek, SeekFrom};
        let mut reader = file;
        let len = file
            .metadata()
            .map_err(|_| MutationError::RecoveryRequired)?
            .len();
        if len > MAX_BYTES as u64 {
            return Err(MutationError::RecoveryRequired);
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|_| MutationError::RecoveryRequired)?;
        let mut bytes = Vec::new();
        reader
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| MutationError::RecoveryRequired)?;
        if bytes.len() as u64 != len
            || file
                .metadata()
                .map_err(|_| MutationError::RecoveryRequired)?
                .len()
                != len
        {
            return Err(MutationError::RecoveryRequired);
        }
        Ok(Self {
            identity,
            digest: Sha256::digest(bytes).into(),
        })
    }

    fn encode(self, out: &mut Vec<u8>) {
        for id in self.identity {
            out.extend_from_slice(&id.to_be_bytes());
        }
        out.extend_from_slice(&self.digest);
    }

    #[cfg(test)]
    fn decode(input: &mut &[u8]) -> Option<Self> {
        let (stamp, tail) = input.split_at_checked(48)?;
        *input = tail;
        Some(Self {
            identity: [
                u64::from_be_bytes(stamp[..8].try_into().ok()?),
                u64::from_be_bytes(stamp[8..16].try_into().ok()?),
            ],
            digest: stamp[16..].try_into().ok()?,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct RecoveryWitness {
    pub source: String,
    pub destination: String,
    pub source_before: ObjectStamp,
    pub destination_before: Option<ObjectStamp>,
}

impl RecoveryWitness {
    pub(super) fn new(
        source: &str,
        destination: &str,
        source_before: ObjectStamp,
        destination_before: Option<ObjectStamp>,
    ) -> Result<Self, MutationError> {
        if !(source == STAGE || valid_name(source))
            || !valid_name(destination)
            || source == destination
            || destination_before.is_some_and(|stamp| stamp.identity == source_before.identity)
        {
            return Err(MutationError::RecoveryRequired);
        }
        Ok(Self {
            source: source.into(),
            destination: destination.into(),
            source_before,
            destination_before,
        })
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1, self.source.len() as u8];
        bytes.extend_from_slice(self.source.as_bytes());
        bytes.push(self.destination.len() as u8);
        bytes.extend_from_slice(self.destination.as_bytes());
        self.source_before.encode(&mut bytes);
        bytes.push(u8::from(self.destination_before.is_some()));
        if let Some(stamp) = self.destination_before {
            stamp.encode(&mut bytes);
        }
        bytes
    }

    #[cfg(test)]
    pub(super) fn decode(mut bytes: &[u8]) -> Result<Self, MutationError> {
        fn name<'a>(bytes: &mut &'a [u8]) -> Option<&'a str> {
            let (&len, rest) = bytes.split_first()?;
            let (field, rest) = rest.split_at_checked(len as usize)?;
            *bytes = rest;
            std::str::from_utf8(field).ok()
        }
        let mut parse = || {
            if bytes.split_first()?.0 != &1 {
                return None;
            }
            bytes = &bytes[1..];
            let source = name(&mut bytes)?;
            let destination = name(&mut bytes)?;
            let stamp = ObjectStamp::decode(&mut bytes)?;
            let (&flag, tail) = bytes.split_first()?;
            bytes = tail;
            let before = match flag {
                0 => None,
                1 => Some(ObjectStamp::decode(&mut bytes)?),
                _ => return None,
            };
            if !bytes.is_empty() {
                return None;
            }
            Self::new(source, destination, stamp, before).ok()
        };
        parse().ok_or(MutationError::RecoveryRequired)
    }

    #[cfg(test)]
    pub(super) fn classify(
        &self,
        source: Option<ObjectStamp>,
        destination: Option<ObjectStamp>,
    ) -> Result<jdc_authority_store::mutation_journal::Outcome, MutationError> {
        use jdc_authority_store::mutation_journal::Outcome;
        if source.is_none() && destination == Some(self.source_before) {
            return Ok(Outcome::Committed);
        }
        // A private stage may have been cleaned before the terminal journal
        // update. A public source of a rename must still exist unchanged.
        if destination == self.destination_before
            && (source == Some(self.source_before) || (self.source == STAGE && source.is_none()))
        {
            return Ok(Outcome::Rejected);
        }
        Err(MutationError::RecoveryRequired)
    }
}

#[test]
fn portable_flat_names_deny_device_and_stream_aliases() {
    for rejected in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        ".jdc-stage",
        "a:stream",
        "a.",
        "CON",
        "nul.txt",
        "COM1.bin",
        "LPT9",
    ] {
        assert!(!valid_name(rejected), "{rejected}");
    }
    assert!(valid_name("report-1_2.txt"));
}
