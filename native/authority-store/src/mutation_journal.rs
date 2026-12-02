//! Nonshipping v4 transaction engine for one independently admitted domain.
//! This is not authorization or a protected VFS. The existing pathname-based
//! SQLite custody restrictions still apply to the database and its journal.
//! Never migrate, provision or reconcile unknown outcomes automatically.
use crate::StoreDenied;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::{path::Path, time::Duration};

const SCHEMA: &str = "CREATE TABLE protected_state (slot INTEGER PRIMARY KEY CHECK(slot=1), domain BLOB NOT NULL CHECK(typeof(domain)='blob' AND length(domain)=32), epoch BLOB NOT NULL CHECK(typeof(epoch)='blob' AND length(epoch)=8), digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32), sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8), phase INTEGER NOT NULL CHECK(phase IN (0,1,2,3)), operation_epoch BLOB NOT NULL CHECK(typeof(operation_epoch)='blob' AND length(operation_epoch)=8), request_digest BLOB NOT NULL CHECK(typeof(request_digest)='blob' AND length(request_digest)=32), recovery BLOB CHECK(recovery IS NULL OR (typeof(recovery)='blob' AND length(recovery)<=1024)), policy_bound INTEGER NOT NULL CHECK(policy_bound IN (0,1)))";
const MAX_RECOVERY_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Phase {
    Initial,
    Pending,
    Committed,
    Rejected,
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Outcome {
    Committed,
    Rejected,
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Snapshot {
    pub epoch: u64,
    pub digest: [u8; 32],
    pub policy_bound: bool,
    pub sequence: u64,
    /// Epoch of the last operation, not the current policy epoch.
    pub operation_epoch: u64,
    pub request_digest: [u8; 32],
    pub phase: Phase,
}
pub struct Journal {
    conn: Connection,
    domain: [u8; 32],
}

fn snapshot(conn: &Connection, domain: &[u8; 32]) -> Result<Snapshot, StoreDenied> {
    let (bound, epoch, digest, sequence, phase, operation_epoch, request_digest, recovery, policy_bound) = conn
        .query_row(
            "SELECT domain,epoch,digest,sequence,phase,operation_epoch,request_digest,recovery,policy_bound FROM protected_state WHERE slot=1",
            [],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, i64>(4)?, r.get::<_, Vec<u8>>(5)?, r.get::<_, Vec<u8>>(6)?, r.get::<_, Option<Vec<u8>>>(7)?, r.get::<_, i64>(8)?)),
        )
        .map_err(|_| StoreDenied)?;
    if bound.as_slice() != domain || *domain == [0; 32] {
        return Err(StoreDenied);
    }
    let epoch = u64::from_be_bytes(epoch.try_into().map_err(|_| StoreDenied)?);
    let sequence = u64::from_be_bytes(sequence.try_into().map_err(|_| StoreDenied)?);
    let digest = digest.try_into().map_err(|_| StoreDenied)?;
    let operation_epoch = u64::from_be_bytes(operation_epoch.try_into().map_err(|_| StoreDenied)?);
    let request_digest: [u8; 32] = request_digest.try_into().map_err(|_| StoreDenied)?;
    let phase = match phase {
        0 if sequence == 0 => Phase::Initial,
        1 if sequence != 0 => Phase::Pending,
        2 if sequence != 0 => Phase::Committed,
        3 if sequence != 0 => Phase::Rejected,
        _ => return Err(StoreDenied),
    };
    let policy_bound = match policy_bound {
        0 => false,
        1 => true,
        _ => return Err(StoreDenied),
    };
    if epoch == 0
        || (policy_bound && digest == [0; 32])
        || operation_epoch > epoch
        || (phase == Phase::Initial && (operation_epoch != 0 || request_digest != [0; 32]))
        || (phase != Phase::Initial && (operation_epoch == 0 || request_digest == [0; 32]))
        || (phase == Phase::Pending && operation_epoch != epoch)
        || (phase != Phase::Pending && recovery.is_some())
        || recovery
            .as_ref()
            .is_some_and(|r| r.len() > MAX_RECOVERY_BYTES)
    {
        return Err(StoreDenied);
    }
    Ok(Snapshot {
        epoch,
        digest,
        policy_bound,
        sequence,
        operation_epoch,
        request_digest,
        phase,
    })
}

impl Journal {
    /// Explicitly initialize a new, empty, independently protected database.
    /// Never migrate or overwrite an existing policy or journal.
    pub fn provision_empty(conn: &Connection, domain: [u8; 32]) -> Result<(), StoreDenied> {
        if domain == [0; 32] {
            return Err(StoreDenied);
        }
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
            .map_err(|_| StoreDenied)?;
        let objects: i64 = tx
            .query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        let app: i64 = tx
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        let version: i64 = tx
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        if objects != 0 || app != 0 || version != 0 {
            return Err(StoreDenied);
        }
        tx.execute(SCHEMA, []).map_err(|_| StoreDenied)?;
        tx.execute("INSERT INTO protected_state VALUES(1,?1,x'0000000000000001',zeroblob(32),zeroblob(8),0,zeroblob(8),zeroblob(32),NULL,0)",
            [domain.as_slice()]).map_err(|_| StoreDenied)?;
        tx.pragma_update(None, "application_id", 0x4A444331_i64)
            .map_err(|_| StoreDenied)?;
        tx.pragma_update(None, "user_version", 4_i64)
            .map_err(|_| StoreDenied)?;
        tx.commit().map_err(|_| StoreDenied)
    }

    /// Opens an explicitly provisioned, separately protected database.
    /// A caller-supplied domain ID alone is not proof of volume identity.
    pub fn open_existing(path: &Path, domain: [u8; 32]) -> Result<Self, StoreDenied> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| StoreDenied)?;
        conn.busy_timeout(Duration::from_secs(3))
            .map_err(|_| StoreDenied)?;
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(StoreDenied);
        }
        conn.pragma_update(None, "synchronous", "EXTRA")
            .map_err(|_| StoreDenied)?;
        let sync: i64 = conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        let app: i64 = conn
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        if sync != 3 || app != 0x4A444331 || version != 4 {
            return Err(StoreDenied);
        }
        let unexpected:i64=conn.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE type <> 'table' OR name <> 'protected_state'",[],|r|r.get(0)).map_err(|_|StoreDenied)?;
        let schema: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type='table' AND name='protected_state'",
                [],
                |r| r.get(0),
            )
            .map_err(|_| StoreDenied)?;
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM protected_state", [], |r| r.get(0))
            .map_err(|_| StoreDenied)?;
        if unexpected != 0 || schema != SCHEMA || rows != 1 {
            return Err(StoreDenied);
        }
        snapshot(&conn, &domain)?;
        Ok(Self { conn, domain })
    }
    pub fn snapshot(&self) -> Result<Snapshot, StoreDenied> {
        snapshot(&self.conn, &self.domain)
    }

    /// Persist intent BEFORE any irreversible native operation. No work
    /// begins while an earlier intent remains unresolved. The trusted issuer
    /// must bind this sequence to the complete request and never renumber a retry.
    pub fn begin(
        &mut self,
        epoch: u64,
        sequence: u64,
        request_digest: [u8; 32],
    ) -> Result<(), StoreDenied> {
        self.begin_inner(epoch, sequence, request_digest, None, None)
    }

    /// The caller holds the exclusive admitted native owner and has verified
    /// the reserved stage is absent. Empty evidence means no commit entered.
    pub fn begin_recoverable(
        &mut self,
        epoch: u64,
        sequence: u64,
        request_digest: [u8; 32],
    ) -> Result<(), StoreDenied> {
        self.begin_inner(epoch, sequence, request_digest, Some(&[]), None)
    }

    /// Record a recoverable operation only against the exact previously
    /// bound policy generation. The caller retains the independent policy
    /// lease, authenticated peer and admitted native domain throughout I/O.
    pub fn begin_bound_recoverable(
        &mut self,
        epoch: u64,
        policy_digest: [u8; 32],
        sequence: u64,
        request_digest: [u8; 32],
    ) -> Result<(), StoreDenied> {
        if policy_digest == [0; 32] {
            return Err(StoreDenied);
        }
        self.begin_inner(
            epoch,
            sequence,
            request_digest,
            Some(&[]),
            Some(policy_digest),
        )
    }

    fn begin_inner(
        &mut self,
        epoch: u64,
        sequence: u64,
        request_digest: [u8; 32],
        recovery: Option<&[u8]>,
        policy_digest: Option<[u8; 32]>,
    ) -> Result<(), StoreDenied> {
        if request_digest == [0; 32] {
            return Err(StoreDenied);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreDenied)?;
        let state = snapshot(&tx, &self.domain)?;
        if state.epoch != epoch
            || state.policy_bound != policy_digest.is_some()
            || policy_digest.is_some_and(|expected| state.digest != expected)
            || state.phase == Phase::Pending
            || state.sequence.checked_add(1) != Some(sequence)
        {
            return Err(StoreDenied);
        }
        let changed = tx
            .execute(
                "UPDATE protected_state SET sequence=?1,phase=1,operation_epoch=?2,request_digest=?3,recovery=?4 WHERE slot=1",
                params![sequence.to_be_bytes().as_slice(), epoch.to_be_bytes().as_slice(), request_digest.as_slice(), recovery],
            )
            .map_err(|_| StoreDenied)?;
        if changed != 1 {
            return Err(StoreDenied);
        }
        tx.commit().map_err(|_| StoreDenied)
    }

    /// Read the bounded witness. NULL is an intent without recovery evidence,
    /// not a proof of nonpublication. An empty blob is the unarmed state.
    pub fn pending_recovery(&self) -> Result<Option<Vec<u8>>, StoreDenied> {
        snapshot(&self.conn, &self.domain)?;
        self.conn
            .query_row(
                "SELECT recovery FROM protected_state WHERE slot=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| StoreDenied)
    }

    /// Persist the exact native pre-publication witness once, before rename.
    /// The journal alone cannot certify its meaning; only the native owner can.
    pub fn arm_recovery(
        &mut self,
        epoch: u64,
        sequence: u64,
        request_digest: [u8; 32],
        witness: &[u8],
    ) -> Result<(), StoreDenied> {
        if witness.is_empty() || witness.len() > MAX_RECOVERY_BYTES {
            return Err(StoreDenied);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreDenied)?;
        let state = snapshot(&tx, &self.domain)?;
        if state.phase != Phase::Pending
            || state.epoch != epoch
            || state.sequence != sequence
            || state.request_digest != request_digest
        {
            return Err(StoreDenied);
        }
        let changed = tx.execute(
            "UPDATE protected_state SET recovery=?1 WHERE slot=1 AND typeof(recovery)='blob' AND length(recovery)=0",
            [witness]).map_err(|_| StoreDenied)?;
        if changed != 1 {
            return Err(StoreDenied);
        }
        tx.commit().map_err(|_| StoreDenied)
    }

    /// Only a trusted broker/reconciler that knows the native outcome may
    /// finish an intent. A disconnect, timeout or unknown result is NOT
    /// Rejected. A failed transaction is itself uncertain to the caller.
    pub fn finish(
        &mut self,
        epoch: u64,
        sequence: u64,
        request_digest: [u8; 32],
        outcome: Outcome,
    ) -> Result<(), StoreDenied> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreDenied)?;
        let state = snapshot(&tx, &self.domain)?;
        if state.epoch != epoch
            || state.operation_epoch != epoch
            || state.sequence != sequence
            || state.request_digest != request_digest
            || state.phase != Phase::Pending
        {
            return Err(StoreDenied);
        }
        let phase = match outcome {
            Outcome::Committed => 2i64,
            Outcome::Rejected => 3i64,
        };
        let changed = tx
            .execute(
                "UPDATE protected_state SET phase=?1,recovery=NULL WHERE slot=1",
                [phase],
            )
            .map_err(|_| StoreDenied)?;
        if changed != 1 {
            return Err(StoreDenied);
        }
        tx.commit().map_err(|_| StoreDenied)
    }

    /// Bind the journal to the exact independently witnessed generation.
    /// This is data consistency, not authorization. Caller must retain the
    /// protected policy lease and exclusive native owner. Never silently
    /// adopt unbound legacy operation history or discard pending recovery.
    pub fn bind_generation(&mut self, epoch: u64, digest: [u8; 32]) -> Result<(), StoreDenied> {
        if epoch == 0 || digest == [0; 32] {
            return Err(StoreDenied);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreDenied)?;
        let state = snapshot(&tx, &self.domain)?;
        if state.phase == Phase::Pending || epoch < state.epoch {
            return Err(StoreDenied);
        }
        let fresh = !state.policy_bound
            && state.phase == Phase::Initial
            && state.sequence == 0
            && state.epoch == 1
            && state.digest == [0; 32];
        if (!fresh && !state.policy_bound)
            || (state.policy_bound && epoch == state.epoch && digest != state.digest)
        {
            return Err(StoreDenied);
        }
        if state.policy_bound && state.epoch == epoch && state.digest == digest {
            return tx.commit().map_err(|_| StoreDenied);
        }
        let changed = tx
            .execute(
                "UPDATE protected_state SET epoch=?1,digest=?2,policy_bound=1 WHERE slot=1",
                params![epoch.to_be_bytes().as_slice(), digest.as_slice()],
            )
            .map_err(|_| StoreDenied)?;
        if changed != 1 {
            return Err(StoreDenied);
        }
        tx.commit().map_err(|_| StoreDenied)
    }

    /// Advance policy and digest atomically without resetting replay history
    /// or allowing a policy edit to discard unresolved native mutations.
    pub fn advance(
        &mut self,
        expected: u64,
        next: u64,
        digest: [u8; 32],
    ) -> Result<(), StoreDenied> {
        if next <= expected {
            return Err(StoreDenied);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreDenied)?;
        let state = snapshot(&tx, &self.domain)?;
        if state.policy_bound || state.epoch != expected || state.phase == Phase::Pending {
            return Err(StoreDenied);
        }
        let changed = tx
            .execute(
                "UPDATE protected_state SET epoch=?1,digest=?2 WHERE slot=1",
                params![next.to_be_bytes().as_slice(), digest.as_slice()],
            )
            .map_err(|_| StoreDenied)?;
        if changed != 1 {
            return Err(StoreDenied);
        }
        tx.commit().map_err(|_| StoreDenied)
    }
}
