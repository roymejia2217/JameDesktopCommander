//! Real native engine + SQLite process-exit integration. No production grant.
use super::*;
use jdc_authority_store::mutation_journal::Phase;
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
const ID: [u8; 32] = [7; 32];

fn provision(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    provision_fixture_journal(&conn, ID).unwrap();
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "jdc-journal-native-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::create_dir(p.join("objects")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p.join("objects"), fs::Permissions::from_mode(0o700)).unwrap();
        }
        provision(&p.join("policy.sqlite3"));
        Self(p)
    }
    fn open(&self) -> JournaledDomain {
        JournaledDomain::open_fixture(&self.0.join("objects"), &self.0.join("policy.sqlite3"), ID)
            .unwrap()
    }
    fn bytes(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join("objects").join(name)).unwrap()
    }
    fn state(&self) -> Snapshot {
        Journal::open_existing(&self.0.join("policy.sqlite3"), ID)
            .unwrap()
            .snapshot()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(d: &JournaledDomain, sequence: u64, op: Operation<'_>) -> Result<(), MutationError> {
    d.execute(1, sequence, op, &AtomicBool::new(false), || {}, || {})
}

#[test]
fn all_native_operations_are_durably_bound_and_replays_do_not_mutate() {
    let f = Fixture::new();
    let d = f.open();
    let create = Operation::Create {
        name: "a",
        bytes: b"one",
    };
    let expected = request_digest(ID, 1, 1, &create).unwrap();
    run(&d, 1, create).unwrap();
    assert_eq!(f.state().request_digest, expected);
    assert_eq!(f.state().phase, Phase::Committed);
    assert_eq!(
        run(
            &d,
            1,
            Operation::Append {
                name: "a",
                bytes: b"replay"
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(f.bytes("a"), b"one");
    run(
        &d,
        2,
        Operation::Append {
            name: "a",
            bytes: &[0, 255],
        },
    )
    .unwrap();
    assert_eq!(f.bytes("a"), b"one\0\xff");
    run(
        &d,
        3,
        Operation::Rewrite {
            name: "a",
            bytes: b"replacement",
        },
    )
    .unwrap();
    run(&d, 4, Operation::Rename { from: "a", to: "b" }).unwrap();
    assert_eq!(f.bytes("b"), b"replacement");
    assert_eq!(
        run(
            &d,
            5,
            Operation::Create {
                name: "b",
                bytes: b"collision"
            }
        ),
        Err(MutationError::Collision)
    );
    assert_eq!(f.state().phase, Phase::Rejected);
    assert_eq!(f.state().sequence, 5);
    drop(d);
    let d = f.open();
    assert_eq!(
        run(&d, 4, Operation::Rename { from: "b", to: "a" }),
        Err(MutationError::Denied)
    );
    run(
        &d,
        6,
        Operation::Append {
            name: "b",
            bytes: b"!",
        },
    )
    .unwrap();
    assert_eq!(f.bytes("b"), b"replacement!");
}

#[test]
fn pending_is_persisted_before_staging_and_cancelled_operation_is_terminal() {
    let f = Fixture::new();
    let d = f.open();
    let cancelled = AtomicBool::new(false);
    let op = Operation::Create {
        name: "a",
        bytes: b"PRIVATE",
    };
    let digest = request_digest(ID, 1, 1, &op).unwrap();
    assert_eq!(
        d.execute(
            1,
            1,
            op,
            &cancelled,
            || {
                assert_eq!(f.state().phase, Phase::Pending);
                assert_eq!(f.state().request_digest, digest);
                assert!(!f.0.join("objects/a").exists());
                cancelled.store(true, Ordering::Release);
            },
            || {}
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(f.state().phase, Phase::Rejected);
    assert!(!f.0.join("objects/a").exists());
    run(
        &d,
        2,
        Operation::Create {
            name: "a",
            bytes: b"NEXT",
        },
    )
    .unwrap();
    assert_eq!(f.bytes("a"), b"NEXT");
}

#[test]
fn actual_native_commit_without_ack_blocks_after_process_restart() {
    const CHILD: &str = "JDC_NATIVE_JOURNAL_CRASH";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        let d =
            JournaledDomain::open_fixture(&root.join("objects"), &root.join("policy.sqlite3"), ID)
                .unwrap();
        d.execute(
            1,
            1,
            Operation::Create {
                name: "a",
                bytes: b"APPLIED",
            },
            &AtomicBool::new(false),
            || {},
            || std::process::exit(77),
        )
        .unwrap();
        panic!("must terminate before journal finish");
    }
    let f = Fixture::new();
    let status=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","journaled_mutations::tests::actual_native_commit_without_ack_blocks_after_process_restart"])
        .env(CHILD,&f.0).status().unwrap();
    assert_eq!(status.code(), Some(77));
    assert_eq!(f.bytes("a"), b"APPLIED");
    assert!(!f.0.join("objects/.jdc-stage").exists());
    assert_eq!(f.state().phase, Phase::Pending);
    let d = f.open();
    assert_eq!(
        run(
            &d,
            1,
            Operation::Create {
                name: "a",
                bytes: b"RETRY"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    assert_eq!(
        run(
            &d,
            2,
            Operation::Create {
                name: "b",
                bytes: b"NEXT"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    assert_eq!(f.bytes("a"), b"APPLIED");
    assert!(!f.0.join("objects/b").exists());
}

#[test]
fn restart_reconciles_real_native_publication_or_staging_without_replay() {
    const CHILD: &str = "JDC_NATIVE_RECOVERY_CRASH";
    fn operation(kind: &str) -> Operation<'static> {
        match kind {
            "create" => Operation::Create {
                name: "new",
                bytes: b"NEW",
            },
            "append" => Operation::Append {
                name: "old",
                bytes: b"+",
            },
            "rewrite" => Operation::Rewrite {
                name: "old",
                bytes: b"NEW",
            },
            "rename" => Operation::Rename {
                from: "old",
                to: "new",
            },
            _ => panic!("unknown fixture operation"),
        }
    }
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        let kind = std::env::var("JDC_NATIVE_RECOVERY_KIND").unwrap();
        let before = std::env::var("JDC_NATIVE_RECOVERY_POINT").unwrap() == "staged";
        let d =
            JournaledDomain::open_fixture(&root.join("objects"), &root.join("policy.sqlite3"), ID)
                .unwrap();
        d.execute(
            1,
            1,
            operation(&kind),
            &AtomicBool::new(false),
            || {
                if before {
                    std::process::exit(76);
                }
            },
            || std::process::exit(77),
        )
        .unwrap();
        panic!("must terminate at selected boundary");
    }
    for kind in ["create", "append", "rewrite", "rename"] {
        for point in ["staged", "published"] {
            let f = Fixture::new();
            fs::write(f.0.join("objects/old"), b"OLD").unwrap();
            let outside = f.0.join("outside");
            fs::write(&outside, b"OUTSIDE").unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "journaled_mutations::tests::restart_reconciles_real_native_publication_or_staging_without_replay"])
                .env(CHILD, &f.0).env("JDC_NATIVE_RECOVERY_KIND", kind)
                .env("JDC_NATIVE_RECOVERY_POINT", point).status().unwrap();
            let published = point == "published";
            assert_eq!(status.code(), Some(if published { 77 } else { 76 }));
            assert_eq!(f.state().phase, Phase::Pending);
            let d = f.open();
            assert_eq!(d.recover_pending(), Ok(()), "{kind}/{point}");
            assert_eq!(
                f.state().phase,
                if published {
                    Phase::Committed
                } else {
                    Phase::Rejected
                }
            );
            assert!(!f.0.join("objects/.jdc-stage").exists());
            assert_eq!(run(&d, 1, operation(kind)), Err(MutationError::Denied));
            match (kind, published) {
                ("create", true) => assert_eq!(f.bytes("new"), b"NEW"),
                ("append", true) => assert_eq!(f.bytes("old"), b"OLD+"),
                ("rewrite", true) => assert_eq!(f.bytes("old"), b"NEW"),
                ("rename", true) => {
                    assert_eq!(f.bytes("new"), b"OLD");
                    assert!(!f.0.join("objects/old").exists());
                }
                _ => {
                    assert_eq!(f.bytes("old"), b"OLD");
                    assert!(!f.0.join("objects/new").exists());
                }
            }
            assert_eq!(fs::read(outside).unwrap(), b"OUTSIDE");
            run(
                &d,
                2,
                Operation::Create {
                    name: "next",
                    bytes: b"NEXT",
                },
            )
            .unwrap();
            assert_eq!(f.bytes("next"), b"NEXT");
        }
    }
}

// Exercise the real native preparation and journal arm boundary, without
// pretending a Rust panic models abrupt process termination.
fn exit_during_stage_arm(
    d: &JournaledDomain,
    objects: &Path,
    sequence: u64,
    op: Operation<'_>,
    armed: bool,
) -> ! {
    d.revalidate_recovery_domain().unwrap();
    let digest = request_digest(d.domain, d.epoch, sequence, &op).unwrap();
    let mut state = d.state.lock().unwrap();
    d.native.require_clear_stage().unwrap();
    match &d.binding {
        Some(policy) => {
            assert!(policy.permits(d.native.retained_root(), mutation_grant(&op)));
            state
                .journal
                .begin_bound_recoverable(d.epoch, policy.digest, sequence, digest)
        }
        None => state.journal.begin_recoverable(d.epoch, sequence, digest),
    }
    .unwrap();
    let mut arm = |witness: &RecoveryWitness| {
        if cfg!(target_os = "linux") {
            assert!(!objects.join(".jdc-stage").exists());
        }
        if armed {
            state
                .journal
                .arm_recovery(d.epoch, sequence, digest, &witness.encode())
                .unwrap();
        }
        std::process::exit(78);
    };
    d.native
        .execute_recorded(
            &d.native.issue().unwrap(),
            op,
            &AtomicBool::new(false),
            || panic!("must not reach commit"),
            Some(&mut arm),
        )
        .unwrap();
    panic!("must terminate before stage retention");
}

#[test]
fn restart_recovers_real_exit_before_stage_is_linked_without_unidentified_entry() {
    const CHILD: &str = "JDC_T011_UNLINKED_RECOVERY_CHILD";
    const ARMED: &str = "JDC_T011_UNLINKED_RECOVERY_ARMED";
    if let Some(path) = std::env::var_os(CHILD) {
        let root = PathBuf::from(path);
        let d =
            JournaledDomain::open_fixture(&root.join("objects"), &root.join("policy.sqlite3"), ID)
                .unwrap();
        let op = Operation::Create {
            name: "a",
            bytes: b"NEVER",
        };
        exit_during_stage_arm(
            &d,
            &root.join("objects"),
            1,
            op,
            std::env::var(ARMED).as_deref() == Ok("yes"),
        );
    }
    for armed in ["no", "yes"] {
        let f = Fixture::new();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "journaled_mutations::tests::restart_recovers_real_exit_before_stage_is_linked_without_unidentified_entry"])
            .env(CHILD, &f.0).env(ARMED, armed).status().unwrap();
        assert_eq!(status.code(), Some(78));
        assert_eq!(f.state().phase, Phase::Pending);
        assert!(!f.0.join("objects/.jdc-stage").exists());
        assert!(!f.0.join("objects/a").exists());
        let journal = Journal::open_existing(&f.0.join("policy.sqlite3"), ID).unwrap();
        assert_eq!(
            journal.pending_recovery().unwrap().unwrap().is_empty(),
            armed == "no"
        );
        drop(journal);
        let d = f.open();
        d.recover_pending().unwrap();
        assert_eq!(f.state().phase, Phase::Rejected);
        assert_eq!(
            run(
                &d,
                1,
                Operation::Create {
                    name: "a",
                    bytes: b"REPLAY"
                }
            ),
            Err(MutationError::Denied)
        );
        run(
            &d,
            2,
            Operation::Create {
                name: "a",
                bytes: b"NEXT",
            },
        )
        .unwrap();
        assert_eq!(f.bytes("a"), b"NEXT");
    }
}

#[test]
fn startup_only_returns_a_ready_owner_after_reconciliation() {
    let f = Fixture::new();
    let db = f.0.join("policy.sqlite3");
    let mut journal = Journal::open_existing(&db, ID).unwrap();
    journal.begin_recoverable(1, 1, [9; 32]).unwrap();
    drop(journal);
    let ready: ReadyDomain = f.open().into_ready().unwrap();
    assert_eq!(f.state().phase, Phase::Rejected);
    assert_eq!(
        run(
            &ready,
            1,
            Operation::Create {
                name: "a",
                bytes: b"REPLAY"
            }
        ),
        Err(MutationError::Denied)
    );
    run(
        &ready,
        2,
        Operation::Create {
            name: "a",
            bytes: b"NEXT",
        },
    )
    .unwrap();
    drop(ready);

    // A terminal journal alone is insufficient: a foreign stage must
    // block readiness, preserve bytes, and release the exclusive owner.
    let stage = f.0.join("objects/.jdc-stage");
    fs::write(&stage, b"UNKNOWN").unwrap();
    let before = f.state();
    assert!(matches!(
        f.open().into_ready(),
        Err(MutationError::RecoveryRequired)
    ));
    assert_eq!(f.state(), before);
    assert_eq!(fs::read(&stage).unwrap(), b"UNKNOWN");
    let reopened = f.open();
    assert_eq!(
        run(
            &reopened,
            3,
            Operation::Create {
                name: "b",
                bytes: b"NEVER"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    assert!(!f.0.join("objects/b").exists());
}

#[test]
fn recovery_denies_unproven_stage_and_never_removes_aliased_outside_object() {
    for linked in [false, true] {
        let f = Fixture::new();
        let db = f.0.join("policy.sqlite3");
        let stage = f.0.join("objects/.jdc-stage");
        let outside = f.0.join("outside");
        fs::write(&outside, b"OUTSIDE").unwrap();
        let mut journal = Journal::open_existing(&db, ID).unwrap();
        journal.begin_recoverable(1, 1, [9; 32]).unwrap();
        drop(journal);
        if linked {
            fs::hard_link(&outside, &stage).unwrap();
        } else {
            fs::write(&stage, b"UNKNOWN").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let d = f.open();
        assert_eq!(d.recover_pending(), Err(MutationError::RecoveryRequired));
        assert_eq!(f.state().phase, Phase::Pending);
        assert_eq!(
            fs::read(&stage).unwrap(),
            if linked {
                &b"OUTSIDE"[..]
            } else {
                &b"UNKNOWN"[..]
            }
        );
        assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE");
    }
}

#[test]
fn recovery_rejects_altered_published_bytes_and_malformed_witness() {
    for malformed in [false, true] {
        let f = Fixture::new();
        let db = f.0.join("policy.sqlite3");
        let target = f.0.join("objects/a");
        let d = f.open();
        let blocker = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(
            d.execute(
                1,
                1,
                Operation::Create {
                    name: "a",
                    bytes: b"ORIGINAL"
                },
                &AtomicBool::new(false),
                || {},
                || blocker.execute_batch("BEGIN IMMEDIATE").unwrap()
            ),
            Err(MutationError::RecoveryRequired)
        );
        blocker.execute_batch("ROLLBACK").unwrap();
        drop(d);
        if malformed {
            blocker
                .execute("UPDATE protected_state SET recovery=x'0101'", [])
                .unwrap();
        } else {
            fs::write(&target, b"ALTERED!").unwrap();
        }
        drop(blocker);
        let d = f.open();
        assert_eq!(d.recover_pending(), Err(MutationError::RecoveryRequired));
        assert_eq!(f.state().phase, Phase::Pending);
        assert_eq!(
            fs::read(&target).unwrap(),
            if malformed {
                &b"ORIGINAL"[..]
            } else {
                &b"ALTERED!"[..]
            }
        );
    }
}

#[test]
fn request_digest_is_bound_to_domain_epoch_sequence_operation_and_bytes() {
    let op = Operation::Append {
        name: "a",
        bytes: b"abc",
    };
    let a = request_digest(ID, 1, 1, &op).unwrap();
    assert_ne!(a, request_digest([8; 32], 1, 1, &op).unwrap());
    assert_ne!(a, request_digest(ID, 2, 1, &op).unwrap());
    assert_ne!(a, request_digest(ID, 1, 2, &op).unwrap());
    assert_ne!(
        a,
        request_digest(
            ID,
            1,
            1,
            &Operation::Create {
                name: "a",
                bytes: b"abc"
            }
        )
        .unwrap()
    );
    assert_ne!(
        a,
        request_digest(
            ID,
            1,
            1,
            &Operation::Append {
                name: "ab",
                bytes: b"c"
            }
        )
        .unwrap()
    );
    assert_ne!(
        a,
        request_digest(
            ID,
            1,
            1,
            &Operation::Append {
                name: "a",
                bytes: b"ab!"
            }
        )
        .unwrap()
    );
    assert!(request_digest(
        ID,
        1,
        1,
        &Operation::Create {
            name: "CON",
            bytes: b"x"
        }
    )
    .is_err());
}

#[test]
fn failed_terminal_transaction_never_acknowledges_applied_native_work() {
    let f = Fixture::new();
    let d = f.open();
    let blocker = rusqlite::Connection::open(f.0.join("policy.sqlite3")).unwrap();
    assert_eq!(
        d.execute(
            1,
            1,
            Operation::Create {
                name: "a",
                bytes: b"APPLIED"
            },
            &AtomicBool::new(false),
            || {},
            || {
                // Actual competing SQLite transaction, held until execute returns.
                // The production custody contract must prevent unrelated writers;
                // this fixture exercises the database failure boundary.
                blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    assert_eq!(f.bytes("a"), b"APPLIED");
    assert_eq!(f.state().phase, Phase::Pending);
    assert_eq!(
        run(
            &d,
            2,
            Operation::Create {
                name: "b",
                bytes: b"next"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    drop(d);
    let reopened = f.open();
    assert_eq!(
        run(
            &reopened,
            2,
            Operation::Create {
                name: "b",
                bytes: b"next"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    assert!(!f.0.join("objects/b").exists());
}

#[test]
fn failed_begin_does_not_start_native_work() {
    let f = Fixture::new();
    let d = f.open();
    let blocker = rusqlite::Connection::open(f.0.join("policy.sqlite3")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        d.execute(
            1,
            1,
            Operation::Create {
                name: "a",
                bytes: b"NEVER"
            },
            &AtomicBool::new(false),
            || panic!("native preparation must not run"),
            || panic!("native operation must not run")
        ),
        Err(MutationError::RecoveryRequired)
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    assert_eq!(f.state().phase, Phase::Initial);
    assert!(!f.0.join("objects/a").exists());
    assert!(!f.0.join("objects/.jdc-stage").exists());
    assert_eq!(
        run(
            &d,
            1,
            Operation::Create {
                name: "a",
                bytes: b"retry"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires fresh root-admin-provisioned dedicated ext4 and actual dedicated service identity"]
fn hosted_verified_mount_executes_journaled_native_mutations() {
    use std::os::unix::fs::PermissionsExt;
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").expect("hosted mount"));
    crate::verify_service_identity().unwrap();
    let state = root.join(".jdc-state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let db = state.join("policy.sqlite3");
    provision(&db);
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    let narrower = root.join("narrower");
    fs::create_dir(&narrower).unwrap();
    fs::set_permissions(&narrower, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(JournaledDomain::open_verified_linux(&narrower, ID).is_err());
    assert!(JournaledDomain::open_verified_linux(&state, ID).is_err());
    let domain = JournaledDomain::open_verified_linux(&root, ID).unwrap();
    assert!(JournaledDomain::open_verified_linux(&root, ID).is_err());
    run(
        &domain,
        1,
        Operation::Create {
            name: "admission-proof.bin",
            bytes: b"BEGIN",
        },
    )
    .unwrap();
    run(
        &domain,
        2,
        Operation::Append {
            name: "admission-proof.bin",
            bytes: b"-APPEND",
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("admission-proof.bin")).unwrap(),
        b"BEGIN-APPEND"
    );
    run(
        &domain,
        3,
        Operation::Rewrite {
            name: "admission-proof.bin",
            bytes: b"REWRITE",
        },
    )
    .unwrap();
    run(
        &domain,
        4,
        Operation::Rename {
            from: "admission-proof.bin",
            to: "admission-final.bin",
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert!(!root.join("admission-proof.bin").exists());
    drop(domain);
    let reopened = JournaledDomain::open_verified_linux(&root, ID).unwrap();
    assert_eq!(
        run(
            &reopened,
            4,
            Operation::Append {
                name: "admission-final.bin",
                bytes: b"REPLAY"
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert_eq!(
        Journal::open_existing(&db, ID)
            .unwrap()
            .snapshot()
            .unwrap()
            .sequence,
        4
    );
    let before = Journal::open_existing(&db, ID).unwrap().snapshot().unwrap();
    reopened
        .disclose_read(1, "admission-final.bin", &AtomicBool::new(false), |bytes| {
            assert_eq!(bytes, b"REWRITE");
            Ok(())
        })
        .unwrap();
    assert_eq!(
        Journal::open_existing(&db, ID).unwrap().snapshot().unwrap(),
        before
    );
    assert_eq!(
        reopened.disclose_read(1, "admission-proof.bin", &AtomicBool::new(false), |_| {
            panic!("renamed source disclosed bytes")
        }),
        Err(MutationError::Denied)
    );
    println!("\nT011_LINUX_ADMITTED_JOURNALED_MUTATIONS_PASS_NONRELEASE");
}

// Exercise actual process termination under the independently admitted OS
// principal and protected storage. The parent never grants a result to the
// child; it observes the terminal kernel namespace and persisted intent.
fn admitted_recovery_cases(
    root: &Path,
    base_sequence: u64,
    open: impl Fn() -> JournaledDomain,
    test_name: &str,
) {
    const POINT: &str = "JDC_T011_ADMITTED_RECOVERY_POINT";
    let db = root.join(".jdc-state/policy.sqlite3");
    let snapshot = || Journal::open_existing(&db, ID).unwrap().snapshot().unwrap();
    let op = || Operation::Create {
        name: "recovery-proof.bin",
        bytes: b"RECOVERED",
    };
    if let Ok(point) = std::env::var(POINT) {
        let (sequence, before) = match point.as_str() {
            "unarmed" => exit_during_stage_arm(&open(), root, base_sequence + 1, op(), false),
            "armed" => exit_during_stage_arm(&open(), root, base_sequence + 2, op(), true),
            "staged" => (base_sequence + 3, true),
            "published" => (base_sequence + 4, false),
            _ => panic!("invalid recovery boundary"),
        };
        let domain = open();
        domain
            .execute(
                1,
                sequence,
                op(),
                &AtomicBool::new(false),
                || {
                    if before {
                        std::process::exit(76);
                    }
                },
                || std::process::exit(77),
            )
            .unwrap();
        panic!("child did not terminate at requested boundary");
    }
    let final_file = root.join("recovery-proof.bin");
    assert_eq!(snapshot().sequence, base_sequence);
    assert!(!final_file.exists());
    for (offset, point, exit_code, phase) in [
        (1, "unarmed", 78, Phase::Rejected),
        (2, "armed", 78, Phase::Rejected),
        (3, "staged", 76, Phase::Rejected),
        (4, "published", 77, Phase::Committed),
    ] {
        let sequence = base_sequence + offset;
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(POINT, point)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(exit_code));
        assert_eq!(snapshot().phase, Phase::Pending);
        assert_eq!(snapshot().sequence, sequence);
        let journal = Journal::open_existing(&db, ID).unwrap();
        assert_eq!(
            journal.pending_recovery().unwrap().unwrap().is_empty(),
            point == "unarmed"
        );
        drop(journal);
        if matches!(point, "unarmed" | "armed") {
            assert!(!root.join(".jdc-stage").exists());
        }
        let domain = open();
        assert_eq!(
            run(&domain, sequence + 1, op()),
            Err(MutationError::RecoveryRequired)
        );
        let domain = domain.into_ready().unwrap();
        assert_eq!(snapshot().phase, phase);
        assert_eq!(snapshot().sequence, sequence);
        assert!(!root.join(".jdc-stage").exists());
        assert_eq!(run(&domain, sequence, op()), Err(MutationError::Denied));
        if phase == Phase::Committed {
            assert_eq!(fs::read(&final_file).unwrap(), b"RECOVERED");
        } else {
            assert!(!final_file.exists());
        }
    }
    let domain = open().into_ready().unwrap();
    run(
        &domain,
        base_sequence + 5,
        Operation::Append {
            name: "recovery-proof.bin",
            bytes: b"-NEXT",
        },
    )
    .unwrap();
    assert_eq!(fs::read(&final_file).unwrap(), b"RECOVERED-NEXT");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the same admitted ext4 volume after the complete SDK acceptance"]
fn hosted_admitted_mount_recovers_process_exit() {
    crate::verify_service_identity().unwrap();
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").unwrap());
    admitted_recovery_cases(
        &root,
        11,
        || JournaledDomain::open_verified_linux(&root, ID).unwrap(),
        "journaled_mutations::tests::hosted_admitted_mount_recovers_process_exit",
    );
    println!("\nT011_LINUX_ADMITTED_PROCESS_EXIT_RECOVERY_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires the same admitted NTFS VHD and independent service SID"]
fn hosted_admitted_volume_recovers_process_exit() {
    let input = fs::read_to_string("admission-input.txt").unwrap();
    let fields: Vec<_> = input.lines().collect();
    let [drive, guid, service, owner] = fields.as_slice() else {
        panic!("invalid hosted input")
    };
    admitted_recovery_cases(
        Path::new(guid),
        5,
        || JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).unwrap(),
        "journaled_mutations::tests::hosted_admitted_volume_recovers_process_exit",
    );
    println!("\nT011_WINDOWS_ADMITTED_PROCESS_EXIT_RECOVERY_PASS_NONRELEASE");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires actual administrator-imported child bind mount in disposable hosted volume"]
fn hosted_verified_mount_rejects_child_bind_mount() {
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").expect("hosted mount"));
    crate::verify_service_identity().unwrap();
    // The earlier positive fixture provisioned the actual DB; the shell
    // fixture independently proves the child mount and exact alias bytes.
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert!(JournaledDomain::open_verified_linux(&root, ID).is_err());
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    println!("\nT011_LINUX_ADMITTED_MOUNT_CHILD_DENIED_NONRELEASE");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the same real hosted mount after administrator removes the child bind mount"]
fn hosted_verified_mount_readmits_after_child_removed() {
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").expect("hosted mount"));
    let domain = JournaledDomain::open_verified_linux(&root, ID).unwrap();
    run(
        &domain,
        5,
        Operation::Append {
            name: "admission-final.bin",
            bytes: b"-READMITTED",
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE-READMITTED"
    );
    println!("\nT011_LINUX_ADMITTED_MOUNT_RESTORED_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires trusted administrator-provisioned NTFS VHD and independent service SID"]
fn hosted_verified_volume_executes_journaled_native_mutations() {
    // Administrator-controlled working directory and input file, not IPC.
    let input = fs::read_to_string("admission-input.txt").unwrap();
    let fields: Vec<_> = input.lines().collect();
    let [drive, guid, service, owner] = fields.as_slice() else {
        panic!("invalid hosted input")
    };
    let root = Path::new(guid);
    let state = root.join(".jdc-state");
    fs::create_dir(&state).unwrap();
    let db = state.join("policy.sqlite3");
    provision(&db);
    assert!(JournaledDomain::open_verified_windows(drive, guid, owner, service, ID).is_err());
    assert!(JournaledDomain::open_verified_windows(
        drive,
        &format!("{guid}.jdc-state"),
        service,
        owner,
        ID
    )
    .is_err());
    let domain = JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).unwrap();
    assert!(JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).is_err());
    run(
        &domain,
        1,
        Operation::Create {
            name: "admission-proof.bin",
            bytes: b"BEGIN",
        },
    )
    .unwrap();
    run(
        &domain,
        2,
        Operation::Append {
            name: "admission-proof.bin",
            bytes: b"-APPEND",
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("admission-proof.bin")).unwrap(),
        b"BEGIN-APPEND"
    );
    run(
        &domain,
        3,
        Operation::Rewrite {
            name: "admission-proof.bin",
            bytes: b"REWRITE",
        },
    )
    .unwrap();
    run(
        &domain,
        4,
        Operation::Rename {
            from: "admission-proof.bin",
            to: "admission-final.bin",
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert!(!root.join("admission-proof.bin").exists());
    drop(domain);
    let reopened = JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).unwrap();
    assert_eq!(
        run(
            &reopened,
            4,
            Operation::Append {
                name: "admission-final.bin",
                bytes: b"REPLAY"
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert_eq!(
        Journal::open_existing(&db, ID)
            .unwrap()
            .snapshot()
            .unwrap()
            .sequence,
        4
    );
    println!("\nT011_WINDOWS_ADMITTED_JOURNALED_MUTATIONS_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires the same hosted VHD after administrator adds a second mounted path"]
fn hosted_verified_volume_rejects_alternate_mount() {
    let input = fs::read_to_string("admission-input.txt").unwrap();
    let fields: Vec<_> = input.lines().collect();
    let [drive, guid, service, owner] = fields.as_slice() else {
        panic!("invalid hosted input")
    };
    assert_eq!(
        fs::read(Path::new(guid).join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert!(JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).is_err());
    println!("\nT011_WINDOWS_ADMITTED_VOLUME_ALIAS_DENIED_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires same hosted VHD after administrator removes alternate mounted path"]
fn hosted_verified_volume_readmits_after_alias_removed() {
    let input = fs::read_to_string("admission-input.txt").unwrap();
    let fields: Vec<_> = input.lines().collect();
    let [drive, guid, service, owner] = fields.as_slice() else {
        panic!("invalid hosted input")
    };
    let domain = JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).unwrap();
    run(
        &domain,
        5,
        Operation::Append {
            name: "admission-final.bin",
            bytes: b"-READMITTED",
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(Path::new(guid).join("admission-final.bin")).unwrap(),
        b"REWRITE-READMITTED"
    );
    println!("\nT011_WINDOWS_ADMITTED_VOLUME_RESTORED_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires real hosted VHD and issuer-controlled alias transition while service owns the journal"]
fn hosted_verified_volume_active_owner_rejects_alias() {
    use std::io::{self, Write};
    let input = fs::read_to_string("admission-input.txt").unwrap();
    let fields: Vec<_> = input.lines().collect();
    let [drive, guid, service, owner] = fields.as_slice() else {
        panic!("invalid hosted input")
    };
    let root = Path::new(guid);
    let db = root.join(".jdc-state/policy.sqlite3");
    let domain = JournaledDomain::open_verified_windows(drive, guid, service, owner, ID).unwrap();
    let before = Journal::open_existing(&db, ID).unwrap().snapshot().unwrap();
    assert_eq!(before.sequence, 4);
    assert_eq!(before.phase, Phase::Committed);
    println!("\nT011_WINDOWS_ACTIVE_VOLUME_OWNER_READY_NONRELEASE");
    io::stdout().flush().unwrap();
    // The trusted parent drives the real mount transition and owns a bounded
    // process wait. No client input or production authorization is involved.
    let mut signal = String::new();
    io::stdin().read_line(&mut signal).unwrap();
    assert_eq!(signal.trim_end(), "CHECK");
    assert_eq!(
        run(
            &domain,
            5,
            Operation::Append {
                name: "admission-final.bin",
                bytes: b"FORBIDDEN"
            }
        ),
        Err(MutationError::RecoveryRequired)
    );
    assert_eq!(
        fs::read(root.join("admission-final.bin")).unwrap(),
        b"REWRITE"
    );
    assert_eq!(
        Journal::open_existing(&db, ID).unwrap().snapshot().unwrap(),
        before
    );
    assert!(!root.join(".jdc-stage").exists());
    println!("\nT011_WINDOWS_ACTIVE_VOLUME_ALIAS_DENIED_NONRELEASE");
}

#[cfg(target_os = "linux")]
struct LocalIssuedChild(std::process::Child);
#[cfg(target_os = "linux")]
impl Drop for LocalIssuedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Local end-to-end proof: actual MCP SDK + JDC dispatcher + Linux kernel
// writer authentication + native journaled mutation. Same-UID disposable
// processes are deliberately not evidence of protected issuer enrollment.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the repository npm build and JDC_T011_NODE absolute Node executable"]
fn local_real_jdc_sdk_to_journaled_native_mutations() {
    use std::{
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::net::UnixListener,
        },
        process::Command,
    };

    for session in [false, true] {
        let f = Fixture::new();
        let domain = if session {
            use crate::managed_policy::{NativeRootIdentity, RootSpec};
            use jdc_authority_store::policy_bytes::PolicyBytesStore;
            let root = f.0.join("objects");
            let held = open_policy_fixture_root(&root).unwrap();
            let root_ref = "0123456789abcdef0123456789abcdef";
            let policy = ManagedPolicy::new(vec![RootSpec::new(
                root_ref.into(),
                root.to_str().unwrap().into(),
                NativeRootIdentity::observe(&held).unwrap(),
                vec![
                    Grant::ReadRegular,
                    Grant::Create,
                    Grant::Append,
                    Grant::Rewrite,
                    Grant::Rename,
                ],
            )
            .unwrap()])
            .unwrap();
            let image = PolicyBytesStore::compile_serialized(1, &policy.encode().unwrap()).unwrap();
            let snapshot = PolicyBytesStore::read_verified_serialized(&image).unwrap();
            JournaledDomain::open_policy_fixture(
                &root,
                &f.0.join("policy.sqlite3"),
                ID,
                BoundMutationPolicy::from_snapshot(&snapshot, root_ref).unwrap(),
            )
            .unwrap()
        } else {
            f.open()
        }
        .into_ready()
        .unwrap();
        let socket = f.0.join("proof.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let home = f.0.join("client-state");
        fs::create_dir(&home).unwrap();
        let node =
            PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
        assert!(node.is_absolute());
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs")
            .canonicalize()
            .unwrap();
        let mut command = Command::new(node);
        command.arg(script).arg(&socket).arg(&home);
        if session {
            command.arg("--local-domain-session");
        }
        let mut child = LocalIssuedChild(command.spawn().unwrap());
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id() as libc::pid_t, 0u32) };
        assert!(raw >= 0 && raw <= i64::from(i32::MAX));
        let pinned = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        if session {
            let peer = crate::peer_policy::KernelPeer {
                pid: child.0.id() as i32,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            };
            for _ in 0..9 {
                assert!(sdk_ready(listener.as_raw_fd(), libc::POLLIN, 10000));
                let conn = listener.accept().unwrap().0;
                domain
                    .serve_unix_request(conn, peer, |conn| linux_sdk_commit_allowed(conn, &pinned))
                    .unwrap();
            }
            assert!(sdk_ready(pinned.as_raw_fd(), libc::POLLIN, 10000));
            assert!(child.0.wait().unwrap().success());
            assert!(!sdk_ready(listener.as_raw_fd(), libc::POLLIN, 0));
            assert_eq!(f.bytes("session-final.txt"), b"REVISED");
            assert!(!f.0.join("objects/session-2026.txt").exists());
            assert_eq!(f.state().sequence, 5);
            assert_eq!(f.state().phase, Phase::Committed);
            continue;
        }
        exercise_sdk_mutation_plan(
            &domain,
            &f.0.join("objects"),
            &f.0.join("policy.sqlite3"),
            &listener,
            &pinned,
            crate::peer_policy::KernelPeer {
                pid: child.0.id() as i32,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            },
            false,
        );
        assert!(
            sdk_ready(pinned.as_raw_fd(), libc::POLLIN, 10000),
            "issued SDK did not finish"
        );
        assert!(child.0.wait().unwrap().success());
        assert!(
            !sdk_ready(listener.as_raw_fd(), libc::POLLIN, 0),
            "unexpected retry"
        );
        assert!(!f.0.join("objects/report.txt").exists());
        assert_eq!(f.bytes("final.txt"), b"REWRITE-LOST");
        assert_eq!(f.state().sequence, 5);
    }
    println!("T011_LINUX_LOCAL_SDK_NATIVE_JOURNAL_EXACT_BYTES_PASS_NONRELEASE");
}

// A genuine SDK cancellation closes the request transport while its issued
// process remains alive. Reject the staged operation, persist rejection,
// and leave both the destination and the outside sentinel unchanged.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the repository npm build and JDC_T011_NODE absolute Node executable"]
fn local_real_sdk_cancelled_staged_mutation_never_publishes() {
    use std::{
        os::{
            fd::{FromRawFd, OwnedFd},
            unix::net::UnixListener,
        },
        process::Command,
    };
    let f = Fixture::new();
    let domain = f.open();
    let sentinel = f.0.join("outside-sentinel");
    fs::write(&sentinel, b"OUTSIDE").unwrap();
    let socket = f.0.join("proof.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let completion_listener = UnixListener::bind(f.0.join("proof.sock.completion")).unwrap();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    assert!(node.is_absolute());
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs")
        .canonicalize()
        .unwrap();
    let mut child = LocalIssuedChild(
        Command::new(node)
            .arg(script)
            .arg(&socket)
            .arg(&home)
            .arg("--cancel-before-commit")
            .spawn()
            .unwrap(),
    );
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id() as libc::pid_t, 0u32) };
    assert!(raw >= 0 && raw <= i64::from(i32::MAX));
    let pinned = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let peer = crate::peer_policy::KernelPeer {
        pid: child.0.id() as i32,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
    };
    assert_eq!(f.state().sequence, 0);
    exercise_sdk_cancellation(
        &domain,
        &f.0.join("objects"),
        &f.0.join("policy.sqlite3"),
        &listener,
        &completion_listener,
        &pinned,
        peer,
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE");
    assert!(child.0.wait().unwrap().success());
    println!("T011_LINUX_NATIVE_JOURNAL_CANCELLED_STAGED_SDK_MUTATION_PASS_NONRELEASE");
}

#[cfg(target_os = "linux")]
fn exercise_sdk_cancellation(
    domain: &JournaledDomain,
    root: &Path,
    db: &Path,
    listener: &std::os::unix::net::UnixListener,
    completion_listener: &std::os::unix::net::UnixListener,
    pinned: &std::os::fd::OwnedFd,
    peer: crate::peer_policy::KernelPeer,
) {
    use crate::linux_message_origin::{enable_writer_credentials, receive_attested_frame};
    use std::{
        io::{Read, Write},
        os::fd::AsRawFd,
        time::Duration,
    };
    let snapshot = || Journal::open_existing(db, ID).unwrap().snapshot().unwrap();
    let before = snapshot();
    let sequence = before.sequence.checked_add(1).unwrap();
    assert!(!root.join("cancelled.txt").exists());
    assert!(sdk_alive(pinned));
    assert!(sdk_ready(
        completion_listener.as_raw_fd(),
        libc::POLLIN,
        10000
    ));
    let mut completion = completion_listener.accept().unwrap().0;
    assert_eq!(observe_kernel_peer(&completion).unwrap(), peer);
    completion
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert!(sdk_ready(listener.as_raw_fd(), libc::POLLIN, 10000));
    let mut conn = listener.accept().unwrap().0;
    assert_eq!(observe_kernel_peer(&conn).unwrap(), peer);
    enable_writer_credentials(&conn).unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    conn.write_all(b"C").unwrap();
    let received = receive_attested_frame(&conn, peer, 4096, Duration::from_secs(5)).unwrap();
    assert_eq!(
        received,
        sdk_mutation_payload(4, b"/managed/cancelled.txt", b"MUST-NOT-PUBLISH")
    );
    let op = Operation::Create {
        name: "cancelled.txt",
        bytes: b"MUST-NOT-PUBLISH",
    };
    let digest = request_digest(ID, before.epoch, sequence, &op).unwrap();
    let result = execute_sdk_journaled_operation(domain, db, sequence, op, || {
        assert_eq!(snapshot().phase, Phase::Pending);
        assert_eq!(
            fs::read(root.join(".jdc-stage")).unwrap(),
            b"MUST-NOT-PUBLISH"
        );
        assert!(!root.join("cancelled.txt").exists());
        conn.write_all(b"S").unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(
            conn.read(&mut [0u8; 1]).unwrap(),
            0,
            "actual cancellation must close the request socket"
        );
        assert!(
            sdk_alive(pinned),
            "original process must remain live after cancellation"
        );
        linux_sdk_commit_allowed(&conn, pinned)
    });
    assert_eq!(result, Err(MutationError::Denied));
    let after = snapshot();
    assert_eq!(after.phase, Phase::Rejected);
    assert_eq!(after.sequence, sequence);
    assert_eq!(after.request_digest, digest);
    assert_eq!(after.epoch, before.epoch);
    assert!(!root.join("cancelled.txt").exists());
    assert!(!root.join(".jdc-stage").exists());
    completion.write_all(b"V").unwrap();
    drop(completion);
    drop(conn);
    assert!(sdk_ready(pinned.as_raw_fd(), libc::POLLIN, 10000));
    assert!(
        !sdk_ready(listener.as_raw_fd(), libc::POLLIN, 0),
        "no retry after cancellation"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a hosted admitted mount and a root-issued SDK process"]
fn hosted_root_issued_sdk_to_journaled_native_mutations() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").unwrap());
    let socket = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_SOCKET").unwrap());
    let issuer = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_ISSUER_SOCKET").unwrap());
    crate::verify_service_identity().unwrap();
    let domain = JournaledDomain::open_verified_linux(&root, ID)
        .and_then(JournaledDomain::into_ready)
        .unwrap();
    let db = root.join(".jdc-state/policy.sqlite3");
    let before = Journal::open_existing(&db, ID).unwrap().snapshot().unwrap();
    assert_eq!(before.sequence, 5);
    assert!(before.policy_bound);
    assert_eq!(before.epoch, domain.epoch);
    assert!(domain.matches_generation(&before));
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o777)).unwrap();
    let issuer_listener = UnixListener::bind(&issuer).unwrap();
    fs::set_permissions(&issuer, fs::Permissions::from_mode(0o600)).unwrap();
    let approved = fixture_issuer::fixture_client().unwrap();
    assert_ne!(approved.uid, unsafe { libc::geteuid() });
    assert_ne!(approved.gid, unsafe { libc::getegid() });
    // Dedicated test-owned event: the runner blocks on this FIFO, without
    // polling service readiness. It is not an authority credential.
    use std::io::Write;
    let ready = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_READY_FIFO").unwrap());
    let mut signal = fs::OpenOptions::new().write(true).open(ready).unwrap();
    signal.write_all(b"JDC_MUTATION_LISTENERS_READY\n").unwrap();
    drop(signal);
    let (pid, pinned) = fixture_issuer::receive_attestation(&issuer_listener).unwrap();
    exercise_sdk_mutation_plan(
        &domain,
        &root,
        &db,
        &listener,
        &pinned,
        crate::peer_policy::KernelPeer {
            pid: pid as i32,
            uid: approved.uid,
            gid: approved.gid,
        },
        true,
    );
    println!("\nT011_LINUX_ROOT_ISSUED_REAL_JDC_JOURNALED_MUTATIONS_PASS_NONRELEASE");
}

// A fresh, independently issued SDK process must exercise cancellation
// on the same admitted journal after the successful mutation sequence.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the hosted admitted mount and a second root-issued SDK process"]
fn hosted_root_issued_sdk_cancelled_staged_mutation_never_publishes() {
    use std::{
        io::Write,
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").unwrap());
    let socket = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_SOCKET").unwrap());
    let issuer = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_ISSUER_SOCKET").unwrap());
    crate::verify_service_identity().unwrap();
    let domain = JournaledDomain::open_verified_linux(&root, ID)
        .and_then(JournaledDomain::into_ready)
        .unwrap();
    let db = root.join(".jdc-state/policy.sqlite3");
    let before = Journal::open_existing(&db, ID).unwrap().snapshot().unwrap();
    assert_eq!(before.sequence, 10);
    assert_eq!(before.phase, Phase::Committed);
    assert_eq!(fs::read(root.join("final.txt")).unwrap(), b"REWRITE-LOST");
    let mut completion_path = socket.as_os_str().to_os_string();
    completion_path.push(".completion");
    let completion_path = PathBuf::from(completion_path);
    let listener = UnixListener::bind(&socket).unwrap();
    let completion = UnixListener::bind(&completion_path).unwrap();
    let issuer_listener = UnixListener::bind(&issuer).unwrap();
    for path in [&socket, &completion_path] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
    }
    fs::set_permissions(&issuer, fs::Permissions::from_mode(0o600)).unwrap();
    let approved = fixture_issuer::fixture_client().unwrap();
    assert_ne!(approved.uid, unsafe { libc::geteuid() });
    assert_ne!(approved.gid, unsafe { libc::getegid() });
    let ready = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_READY_FIFO").unwrap());
    let mut signal = fs::OpenOptions::new().write(true).open(ready).unwrap();
    signal
        .write_all(b"JDC_MUTATION_CANCEL_LISTENERS_READY\n")
        .unwrap();
    drop(signal);
    let (pid, pinned) = fixture_issuer::receive_attestation(&issuer_listener).unwrap();
    exercise_sdk_cancellation(
        &domain,
        &root,
        &db,
        &listener,
        &completion,
        &pinned,
        crate::peer_policy::KernelPeer {
            pid: pid as i32,
            uid: approved.uid,
            gid: approved.gid,
        },
    );
    let after = Journal::open_existing(&db, ID).unwrap().snapshot().unwrap();
    assert_eq!(after.sequence, 11);
    assert_eq!(after.phase, Phase::Rejected);
    assert_eq!(fs::read(root.join("final.txt")).unwrap(), b"REWRITE-LOST");
    println!("T011_LINUX_ADMITTED_JOURNAL_CANCELLED_STAGED_SDK_MUTATION_PASS_NONRELEASE");
}

#[cfg(target_os = "linux")]
use crate::{linux_peer::observe_kernel_peer, peer_policy::DedicatedAccount};
#[cfg(target_os = "linux")]
#[path = "linux_fixture_issuer.rs"]
mod fixture_issuer;

#[cfg(target_os = "linux")]
fn sdk_ready(fd: i32, events: i16, timeout: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    unsafe { libc::poll(&mut p, 1, timeout) == 1 && p.revents & events != 0 }
}
#[cfg(target_os = "linux")]
fn sdk_alive(fd: &std::os::fd::OwnedFd) -> bool {
    use std::os::fd::AsRawFd;
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut p, 1, 0) == 0 }
}
#[cfg(target_os = "linux")]
fn linux_sdk_commit_allowed(
    connection: &std::os::unix::net::UnixStream,
    pinned: &std::os::fd::OwnedFd,
) -> bool {
    use std::os::fd::AsRawFd;
    // The issued process can remain alive after aborting its request.
    // At the publication fence, EOF, half-close, error, extra data or
    // unverified socket state must deny the staged mutation. This is one
    // commit-time observation, not a polling loop or a promise to undo a
    // namespace operation that has already entered the kernel.
    let mut status = libc::pollfd {
        fd: connection.as_raw_fd(),
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    sdk_alive(pinned) && unsafe { libc::poll(&mut status, 1, 0) } == 0
}

#[cfg(target_os = "linux")]
fn hosted_peer_gate(
    listener: &std::os::unix::net::UnixListener,
    pinned: &std::os::fd::OwnedFd,
    expected: crate::peer_policy::KernelPeer,
) -> std::os::unix::net::UnixStream {
    use std::{
        io::{BufRead, BufReader, Write},
        os::fd::AsRawFd,
        time::{Duration, Instant},
    };
    let start = Instant::now();
    // Open the completion reader while the runner still holds its end,
    // before emitting readiness. Otherwise a fast writer could close
    // the FIFO before we open it and lose the completion event.
    let done = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_PROBES_DONE_FIFO").unwrap());
    let file = fs::File::open(done).unwrap();
    let accept = || {
        let remaining = Duration::from_secs(12)
            .checked_sub(start.elapsed())
            .unwrap();
        assert!(sdk_ready(
            listener.as_raw_fd(),
            libc::POLLIN,
            remaining.as_millis() as i32
        ));
        let conn = listener.accept().unwrap().0;
        assert!(sdk_alive(pinned));
        conn
    };
    // The authentic socket must be retained BEFORE either negative probe.
    let authentic = accept();
    assert_eq!(observe_kernel_peer(&authentic).unwrap(), expected);
    let ready = PathBuf::from(std::env::var_os("JDC_T011_MUTATION_READY_FIFO").unwrap());
    let mut signal = fs::OpenOptions::new().write(true).open(ready).unwrap();
    signal.write_all(b"JDC_MUTATION_AUTHENTIC_HELD\n").unwrap();
    drop(signal);
    let mut same = false;
    let mut foreign = false;
    for _ in 0..2 {
        let mut conn = accept();
        let observed = observe_kernel_peer(&conn).unwrap();
        assert_ne!(observed, expected);
        if observed.uid == expected.uid && observed.gid == expected.gid {
            assert!(!same);
            same = true;
        } else {
            assert_ne!(observed.uid, expected.uid);
            assert!(!foreign);
            foreign = true;
        }
        conn.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        conn.write_all(b"D").unwrap();
        drop(conn);
    }
    assert!(same && foreign);
    // Runner confirms both independent clients consumed D and EOF.
    let remaining = Duration::from_secs(12)
        .checked_sub(start.elapsed())
        .unwrap();
    assert!(sdk_ready(
        file.as_raw_fd(),
        libc::POLLIN,
        remaining.as_millis() as i32
    ));
    let mut line = String::new();
    BufReader::new(file).read_line(&mut line).unwrap();
    assert_eq!(line, "JDC_MUTATION_PROBES_DONE\n");
    assert!(sdk_alive(pinned));
    println!("\nT011_LINUX_MUTATION_LIVE_ISSUED_CLIENT_DISTINCT_PEERS_DENIED_NONRELEASE");
    authentic
}
#[cfg(target_os = "linux")]
fn exercise_sdk_mutation_plan(
    domain: &ReadyDomain,
    root: &Path,
    db: &Path,
    listener: &std::os::unix::net::UnixListener,
    pinned: &std::os::fd::OwnedFd,
    expected_peer: crate::peer_policy::KernelPeer,
    hosted: bool,
) {
    use crate::linux_message_origin::{enable_writer_credentials, receive_attested_frame};
    use std::{io::Write, os::fd::AsRawFd, time::Duration};
    let mut first = if hosted {
        Some(hosted_peer_gate(listener, pinned, expected_peer))
    } else {
        None
    };
    let mut accept = || {
        first.take().unwrap_or_else(|| {
            assert!(
                sdk_ready(listener.as_raw_fd(), libc::POLLIN, 10000),
                "issued SDK request missing"
            );
            listener.accept().unwrap().0
        })
    };
    let receive = |mut conn: std::os::unix::net::UnixStream| {
        let peer = observe_kernel_peer(&conn).unwrap();
        assert_eq!(peer, expected_peer);
        assert!(sdk_alive(pinned));
        enable_writer_credentials(&conn).unwrap();
        conn.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        conn.write_all(b"C").unwrap();
        let observed = receive_attested_frame(&conn, peer, 4096, Duration::from_secs(5)).unwrap();
        assert!(sdk_alive(pinned));
        (conn, observed)
    };
    exercise_sdk_mutation_plan_with_commit_gate(
        domain,
        root,
        db,
        |index| {
            if hosted && (2..=5).contains(&index) {
                let before = Journal::open_existing(db, ID).unwrap().snapshot().unwrap();
                for _ in 0..if index == 5 { 2 } else { 1 } {
                    domain
                        .serve_unix_request(accept(), expected_peer, |conn| {
                            linux_sdk_commit_allowed(conn, pinned)
                        })
                        .unwrap();
                    assert_eq!(
                        Journal::open_existing(db, ID).unwrap().snapshot().unwrap(),
                        before
                    );
                }
            }
            receive(accept())
        },
        |conn, byte| conn.write_all(&[byte]).unwrap(),
        || sdk_alive(pinned),
        |conn| linux_sdk_commit_allowed(conn, pinned),
    );
}

fn execute_sdk_journaled_operation(
    domain: &JournaledDomain,
    db: &Path,
    sequence: u64,
    op: Operation<'_>,
    can_commit: impl FnOnce() -> bool,
) -> Result<(), MutationError> {
    let digest = request_digest(ID, 1, sequence, &op).unwrap();
    let cancelled = AtomicBool::new(false);
    domain.execute(
        1,
        sequence,
        op,
        &cancelled,
        || {
            if !can_commit() {
                cancelled.store(true, Ordering::Release);
            }
            let state = Journal::open_existing(db, ID).unwrap().snapshot().unwrap();
            assert_eq!(state.phase, Phase::Pending);
            assert_eq!(state.request_digest, digest);
        },
        || {},
    )
}

fn exercise_sdk_mutation_plan_with_commit_gate<C>(
    domain: &JournaledDomain,
    root: &Path,
    db: &Path,
    mut receive: impl FnMut(usize) -> (C, Vec<u8>),
    mut reply: impl FnMut(&mut C, u8),
    live: impl Fn() -> bool,
    commit_gate: impl Fn(&C) -> bool,
) {
    // Reuse the exact fixed grant plan; no caller-selected native paths.
    let plan = fixed_sdk_mutation_plan();
    let initial = Journal::open_existing(db, ID).unwrap().snapshot().unwrap();
    let snapshot = || Journal::open_existing(db, ID).unwrap().snapshot().unwrap();
    for (index, (expected, op)) in plan.into_iter().enumerate() {
        let (mut conn, observed) = receive(index);
        assert!(live());
        assert_eq!(observed, expected, "fixed issued grant/request mismatch");
        if let Some(op) = op {
            let sequence = initial.sequence.checked_add(index as u64).unwrap();
            let digest = request_digest(ID, 1, sequence, &op).unwrap();
            if domain.binding.is_some() {
                let checked = std::cell::Cell::new(false);
                domain
                    .execute_domain_mutation(&observed, || {
                        if checked.replace(true) {
                            let pending = snapshot();
                            assert_eq!(pending.phase, Phase::Pending);
                            assert_eq!(pending.request_digest, digest);
                        }
                        commit_gate(&conn)
                    })
                    .unwrap();
                assert!(checked.get());
            } else {
                execute_sdk_journaled_operation(domain, db, sequence, op, || commit_gate(&conn))
                    .unwrap();
            }
            let state = snapshot();
            assert_eq!(state.phase, Phase::Committed);
            assert_eq!(state.sequence, sequence);
            assert_eq!(state.request_digest, digest);
            match index {
                1 => assert_eq!(fs::read(root.join("report.txt")).unwrap(), b"BEGIN"),
                2 => assert_eq!(fs::read(root.join("report.txt")).unwrap(), b"BEGIN-APPEND"),
                3 => assert_eq!(fs::read(root.join("report.txt")).unwrap(), b"REWRITE"),
                4 => assert_eq!(fs::read(root.join("final.txt")).unwrap(), b"REWRITE"),
                5 => assert_eq!(fs::read(root.join("final.txt")).unwrap(), b"REWRITE-LOST"),
                _ => unreachable!(),
            }
            if index != 5 {
                reply(&mut conn, b'A');
            }
            // Last request deliberately loses the acknowledgment after the
            // actual native commit and terminal SQLite transaction.
        } else {
            assert_eq!(snapshot(), initial);
            assert!(!root.join("ungranted.txt").exists());
            reply(&mut conn, b'D');
        }
        drop(conn);
    }
    assert!(!root.join("report.txt").exists());
    assert_eq!(fs::read(root.join("final.txt")).unwrap(), b"REWRITE-LOST");
    assert_eq!(snapshot().sequence, initial.sequence + 5);
}

#[cfg(windows)]
#[test]
#[ignore = "requires repository npm build and absolute JDC_T011_NODE; same-token local fixture only"]
fn local_windows_real_sdk_issuer_connected_mutation_channel() {
    use crate::windows_mutation_pipe::IssuerConnectedMutationPipe;
    use std::{ffi::OsStr, os::windows::io::AsHandle, time::Duration};
    let f = Fixture::new();
    let domain = f.open();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs");
    assert!(node.is_absolute() && node.is_file() && script.is_file());
    let name = format!(
        r"\\.\pipe\JDC-T011-MUTATION-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let log_path = home.join("node-output.log");
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&log_path)
        .unwrap();
    let cmd = format!(
        r#""{}" "{}" --inherited-channel "{}""#,
        node.display(),
        script.display(),
        home.display()
    );
    let system = std::env::var("SystemRoot").unwrap();
    let home_text = home.to_str().unwrap();
    let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
    let (pipe, mut child) = IssuerConnectedMutationPipe::issue_local(
        &name,
        &node,
        OsStr::new(&cmd),
        &[
            ("SystemRoot", system.as_str()),
            ("TEMP", home_text),
            ("TMP", home_text),
            ("USERPROFILE", home_text),
        ],
        log.as_handle(),
        &job,
    )
    .unwrap();
    // The actual creation-time process object is retained with reduced
    // rights. An unrelated live process (even with the same SID) is not it.
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let unrelated =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id()) };
    assert!(!unrelated.is_null());
    let unrelated = unsafe { OwnedHandle::from_raw_handle(unrelated) };
    assert!(pipe.matches_issued_process(child.process_handle()));
    assert!(!pipe.matches_issued_process(unrelated.as_handle()));
    assert!(pipe.is_live());
    child.resume().unwrap();
    let diagnostic =
        || fs::read_to_string(&log_path).unwrap_or_else(|_| "<diagnostics unavailable>".into());
    pipe.await_ready().unwrap_or_else(|error| {
        panic!(
            "inherited client readiness failed: {error:?}; {}",
            diagnostic()
        )
    });
    exercise_sdk_mutation_plan_with_commit_gate(
        &domain,
        &f.0.join("objects"),
        &f.0.join("policy.sqlite3"),
        |_| {
            pipe.challenge().unwrap();
            let bytes = pipe
                .receive(4096, Duration::from_secs(5))
                .unwrap_or_else(|error| {
                    panic!("inherited frame failed: {error:?}; {}", diagnostic())
                });
            (&pipe, bytes)
        },
        |pipe, byte| pipe.reply(byte).unwrap(),
        || pipe.is_live(),
        |pipe| pipe.commit_allowed(),
    );
    drop(pipe); // actual peer closure after committed final operation
    child.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert_eq!(
        child.exit_code(),
        Ok(0),
        "{}",
        fs::read_to_string(&log_path).unwrap()
    );
    assert!(fs::read_to_string(&log_path)
        .unwrap()
        .contains("T011_WINDOWS_LOCAL_ISSUER_CONNECTED_SDK_MUTATION_CLIENT_PASS_NONRELEASE"));
    assert_eq!(f.bytes("final.txt"), b"REWRITE-LOST");
    assert_eq!(f.state().sequence, 5);
    drop(child);
    job.verify_finished().unwrap();
    println!("T011_WINDOWS_SDK_JOB_EMPTY_PASS_NONRELEASE");
    println!("T011_WINDOWS_LOCAL_ISSUER_CONNECTED_SDK_MUTATIONS_PASS_NONRELEASE");
}

// Real SDK cancellation on the inherited Windows channel, before native
// publication. Local fixture only: no SCM or admitted-volume verdict.
#[cfg(windows)]
#[test]
#[ignore = "requires repository npm build and absolute JDC_T011_NODE; local cancellation fixture"]
fn local_windows_issued_sdk_cancelled_staged_mutation_never_publishes() {
    use crate::{
        windows_mutation_pipe::{IssuerConnectedMutationPipe, MutationPipe},
        windows_pipe_peer::observe_process_sid,
    };
    use std::{ffi::OsStr, os::windows::io::AsHandle, time::Duration};
    let f = Fixture::new();
    let domain = f.open();
    let root = f.0.join("objects");
    let db = f.0.join("policy.sqlite3");
    let sentinel = f.0.join("outside-sentinel");
    fs::write(&sentinel, b"OUTSIDE").unwrap();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs");
    assert!(node.is_absolute() && node.is_file() && script.is_file());
    let name = format!(
        r"\\.\pipe\JDC-T011-MUTATION-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let completion_name = format!("{name}-completion");
    let completion = MutationPipe::create(&completion_name, true).unwrap();
    let log_path = home.join("node-output.log");
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&log_path)
        .unwrap();
    let cmd = format!(
        r#""{}" "{}" --inherited-channel "{}" --cancel-before-commit "{}""#,
        node.display(),
        script.display(),
        home.display(),
        completion_name
    );
    let system = std::env::var("SystemRoot").unwrap();
    let home_text = home.to_str().unwrap();
    let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
    let (pipe, mut child) = IssuerConnectedMutationPipe::issue_local(
        &name,
        &node,
        OsStr::new(&cmd),
        &[
            ("SystemRoot", &system),
            ("TEMP", home_text),
            ("TMP", home_text),
            ("USERPROFILE", home_text),
        ],
        log.as_handle(),
        &job,
    )
    .unwrap();
    assert!(pipe.matches_issued_process(child.process_handle()));
    child.resume().unwrap();
    let diagnostics = || fs::read_to_string(&log_path).unwrap_or_default();
    completion
        .connect(Duration::from_secs(10))
        .unwrap_or_else(|error| {
            panic!(
                "cancellation completion connection failed: {error:?}; {}",
                diagnostics()
            )
        });
    pipe.await_ready().unwrap();
    pipe.challenge().unwrap();
    assert_eq!(
        pipe.receive(4096, Duration::from_secs(5)).unwrap(),
        sdk_mutation_payload(4, b"/managed/cancelled.txt", b"MUST-NOT-PUBLISH")
    );
    let before = f.state();
    assert_eq!(before.sequence, 0);
    let sequence = before.sequence + 1;
    let op = Operation::Create {
        name: "cancelled.txt",
        bytes: b"MUST-NOT-PUBLISH",
    };
    let digest = request_digest(ID, before.epoch, sequence, &op).unwrap();
    let mut cancellation = None;
    let result = execute_sdk_journaled_operation(&domain, &db, sequence, op, || {
        assert_eq!(f.state().phase, Phase::Pending);
        // The Windows stage is held with exclusive sharing; inspect the
        // directory entry, not a second handle to that staged object.
        assert!(fs::read_dir(&root)
            .unwrap()
            .any(|entry| entry.unwrap().file_name() == ".jdc-stage"));
        assert!(!root.join("cancelled.txt").exists());
        cancellation = Some(pipe.observe_staged_cancellation());
        // Fail closed on an unverified outcome. The same commit gate is
        // exercised by the successful inherited-channel mutation plan.
        cancellation == Some(Ok(())) && pipe.commit_allowed()
    });
    assert_eq!(result, Err(MutationError::Denied));
    assert_eq!(
        cancellation,
        Some(Ok(())),
        "actual SDK cancellation required"
    );
    let after = f.state();
    assert_eq!(after.phase, Phase::Rejected);
    assert_eq!(after.sequence, sequence);
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.request_digest, digest);
    assert!(!root.join("cancelled.txt").exists());
    assert!(!root.join(".jdc-stage").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE");
    drop(domain);
    let reopened = f.open();
    assert_eq!(f.state(), after);
    assert_eq!(
        run(
            &reopened,
            sequence,
            Operation::Create {
                name: "cancelled.txt",
                bytes: b"MUST-NOT-PUBLISH",
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(f.state(), after);
    assert!(!root.join("cancelled.txt").exists());
    assert!(pipe.is_live());
    completion
        .confirm_cancelled(child.process_handle(), &observe_process_sid().unwrap())
        .unwrap();
    drop(completion);
    drop(pipe);
    child.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert_eq!(child.exit_code(), Ok(0), "{}", diagnostics());
    assert!(diagnostics().contains("T011_WINDOWS_REAL_SDK_CANCELLED_BEFORE_COMMIT_PASS_NONRELEASE"));
    drop(child);
    job.verify_finished().unwrap();
    println!("T011_WINDOWS_SDK_JOB_EMPTY_PASS_NONRELEASE");
    println!("T011_WINDOWS_NATIVE_JOURNAL_CANCELLED_STAGED_SDK_MUTATION_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires repository npm build and absolute JDC_T011_NODE; local separate-process fixture"]
fn local_windows_issuer_hands_channel_to_separate_native_service() {
    use crate::windows_mutation_pipe::IssuerConnectedMutationPipe;
    use std::{ffi::OsStr, os::windows::io::AsHandle, time::Duration};
    let f = Fixture::new();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs");
    let service_image = std::env::current_exe().unwrap();
    assert!(node.is_absolute() && node.is_file() && script.is_file() && service_image.is_file());
    let name = format!(
        r"\\.\pipe\JDC-T011-MUTATION-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let node_log_path = home.join("node-output.log");
    let service_log_path = f.0.join("service-output.log");
    let node_log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&node_log_path)
        .unwrap();
    let service_log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&service_log_path)
        .unwrap();
    let node_cmd = format!(
        r#""{}" "{}" --inherited-channel "{}""#,
        node.display(),
        script.display(),
        home.display()
    );
    let system = std::env::var("SystemRoot").unwrap();
    let home_text = home.to_str().unwrap();
    let environment = [
        ("SystemRoot", system.as_str()),
        ("TEMP", home_text),
        ("TMP", home_text),
        ("USERPROFILE", home_text),
    ];
    let job = crate::windows_sdk_job::SdkJob::new_local().unwrap();
    let (pipe, mut client) = IssuerConnectedMutationPipe::issue_local(
        &name,
        &node,
        OsStr::new(&node_cmd),
        &environment,
        node_log.as_handle(),
        &job,
    )
    .unwrap();
    assert!(pipe.matches_issued_process(client.process_handle()));
    let service_cmd = format!(
        r#""{}" --ignored --exact journaled_mutations::tests::local_inherited_service_mutation_fixture --nocapture"#,
        service_image.display()
    );
    let mut service_environment = environment.to_vec();
    service_environment.push(("JDC_T011_LOCAL_SERVICE_ROOT", f.0.to_str().unwrap()));
    // The native service, not the issuer, owns the SQLite journal and the
    // service end of the SDK stream. No parent copy can mask lost-ack EOF.
    let mut service = pipe
        .launch_local_service(
            &service_image,
            OsStr::new(&service_cmd),
            &service_environment,
            service_log.as_handle(),
        )
        .unwrap();
    assert_ne!(service.pid(), client.pid());
    assert_ne!(service.pid(), std::process::id());
    service.resume().unwrap();
    client.resume().unwrap();
    service
        .wait_for_exit(Duration::from_secs(45))
        .unwrap_or_else(|error| {
            panic!(
                "separate service failed: {error:?}; {}",
                fs::read_to_string(&service_log_path).unwrap_or_default()
            )
        });
    assert_eq!(
        service.exit_code(),
        Ok(0),
        "{}",
        fs::read_to_string(&service_log_path).unwrap_or_default()
    );
    client.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert_eq!(
        client.exit_code(),
        Ok(0),
        "{}",
        fs::read_to_string(&node_log_path).unwrap_or_default()
    );
    assert!(fs::read_to_string(&service_log_path)
        .unwrap()
        .contains("T011_WINDOWS_INHERITED_NATIVE_SERVICE_PASS_NONRELEASE"));
    assert!(fs::read_to_string(&node_log_path)
        .unwrap()
        .contains("T011_WINDOWS_LOCAL_ISSUER_CONNECTED_SDK_MUTATION_CLIENT_PASS_NONRELEASE"));
    assert_eq!(f.bytes("final.txt"), b"REWRITE-LOST");
    assert_eq!(f.state().sequence, 5);
    drop(client);
    job.verify_finished().unwrap();
    println!("T011_WINDOWS_SDK_JOB_EMPTY_PASS_NONRELEASE");
    println!("T011_WINDOWS_SEPARATE_NATIVE_SERVICE_SDK_MUTATIONS_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "subprocess only; requires issuer-inherited native handles"]
fn local_inherited_service_mutation_fixture() {
    use crate::windows_mutation_pipe::IssuerConnectedMutationPipe;
    use std::time::Duration;
    let root =
        PathBuf::from(std::env::var_os("JDC_T011_LOCAL_SERVICE_ROOT").expect("local fixture root"));
    assert!(root.is_absolute());
    let pipe = IssuerConnectedMutationPipe::from_local_service().unwrap();
    let objects = root.join("objects");
    let db = root.join("policy.sqlite3");
    let domain = JournaledDomain::open_fixture(&objects, &db, ID).unwrap();
    pipe.await_ready().unwrap();
    exercise_sdk_mutation_plan_with_commit_gate(
        &domain,
        &objects,
        &db,
        |_| {
            pipe.challenge().unwrap();
            let bytes = pipe.receive(4096, Duration::from_secs(5)).unwrap();
            (&pipe, bytes)
        },
        |pipe, byte| pipe.reply(byte).unwrap(),
        || pipe.is_live(),
        |pipe| pipe.commit_allowed(),
    );
    drop(domain);
    drop(pipe);
    println!("T011_WINDOWS_INHERITED_NATIVE_SERVICE_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires repository npm build and absolute JDC_T011_NODE; same-token local fixture only"]
fn local_windows_real_sdk_fresh_protected_mutation_channel() {
    use crate::{
        windows_issued_client::IssuedClient, windows_mutation_pipe::MutationPipe,
        windows_pipe_peer::observe_process_sid,
    };
    use std::{
        ffi::OsStr,
        os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
        time::Duration,
    };
    use windows_sys::Win32::{
        Foundation::WAIT_TIMEOUT,
        Storage::FileSystem::SYNCHRONIZE,
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs");
    assert!(node.is_absolute() && node.is_file() && script.is_file());
    let sid = observe_process_sid().unwrap();
    let system = std::env::var("SystemRoot").unwrap();
    for (wrong_connector, bound_read, session) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (false, true, true),
    ] {
        let f = Fixture::new();
        let domain = if bound_read {
            use crate::managed_policy::{NativeRootIdentity, RootSpec};
            use jdc_authority_store::policy_bytes::PolicyBytesStore;
            let root = f.0.join("objects");
            let held = open_policy_fixture_root(&root).unwrap();
            let root_ref = "0123456789abcdef0123456789abcdef";
            let policy = ManagedPolicy::new(vec![RootSpec::new(
                root_ref.into(),
                root.to_str().unwrap().into(),
                NativeRootIdentity::observe(&held).unwrap(),
                vec![
                    Grant::ReadRegular,
                    Grant::Create,
                    Grant::Append,
                    Grant::Rewrite,
                    Grant::Rename,
                ],
            )
            .unwrap()])
            .unwrap();
            let serialized =
                PolicyBytesStore::compile_serialized(1, &policy.encode().unwrap()).unwrap();
            let snapshot = PolicyBytesStore::read_verified_serialized(&serialized).unwrap();
            JournaledDomain::open_policy_fixture(
                &root,
                &f.0.join("policy.sqlite3"),
                ID,
                BoundMutationPolicy::from_snapshot(&snapshot, root_ref).unwrap(),
            )
            .unwrap()
        } else {
            f.open()
        };
        let initial = f.state();
        let home = f.0.join("client-state");
        fs::create_dir(&home).unwrap();
        let name = format!(
            r"\\.\pipe\JDC-T011-MUTATION-{}-{}-fresh",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // One fresh, restricted instance throughout the complete SDK plan.
        let pipe = MutationPipe::create_limited_local(&name).unwrap();
        let cmd = format!(
            r#""{}" "{}" "{}" "{}" {}"#,
            node.display(),
            script.display(),
            name,
            home.display(),
            if session {
                "--fresh-domain-session"
            } else if bound_read {
                "--fresh-domain-read"
            } else {
                "--fresh-channel"
            }
        );
        let home_text = home.to_str().unwrap();
        let mut child = IssuedClient::launch_suspended(
            &node,
            OsStr::new(&cmd),
            &[
                ("SystemRoot", &system),
                ("TEMP", home_text),
                ("TMP", home_text),
                ("USERPROFILE", home_text),
            ],
        )
        .unwrap();
        child.resume().unwrap();
        pipe.connect(Duration::from_secs(10)).unwrap();
        pipe.await_ready(child.process_handle(), &sid).unwrap();
        if wrong_connector {
            let raw = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    0,
                    std::process::id(),
                )
            };
            assert!(!raw.is_null());
            let wrong = unsafe { OwnedHandle::from_raw_handle(raw) };
            pipe.challenge(child.process_handle()).unwrap();
            assert!(pipe
                .receive(wrong.as_handle(), &sid, 4096, Duration::from_secs(5))
                .is_err());
            drop(pipe);
            child.wait_for_exit(Duration::from_secs(10)).unwrap();
            assert_ne!(child.exit_code(), Ok(0));
            assert_eq!(f.state(), initial);
            assert!(!f.0.join("objects/report.txt").exists());
            assert!(!f.0.join("objects/final.txt").exists());
            assert!(!f.0.join("objects/ungranted.txt").exists());
            continue;
        }
        let domain = domain.into_ready().unwrap();
        if session {
            // Bounded test-owned request budget; no expected name, content
            // or operation ordering in the native session dispatcher.
            for _ in 0..9 {
                domain
                    .serve_pipe_request(&pipe, child.process_handle(), &sid, || unsafe {
                        WaitForSingleObject(child.process_handle().as_raw_handle(), 0)
                            == WAIT_TIMEOUT
                    })
                    .unwrap();
            }
            drop(pipe);
            child.wait_for_exit(Duration::from_secs(10)).unwrap();
            assert_eq!(child.exit_code(), Ok(0));
            assert_eq!(f.bytes("session-final.txt"), b"REVISED");
            assert!(!f.0.join("objects/session-2026.txt").exists());
            assert_eq!(f.state().sequence, 5);
            assert_eq!(f.state().phase, Phase::Committed);
            continue;
        }
        super::serve_fresh_sdk_mutations(
            &domain,
            &f.0.join("objects"),
            &pipe,
            child.process_handle(),
            &sid,
            || unsafe {
                WaitForSingleObject(child.process_handle().as_raw_handle(), 0) == WAIT_TIMEOUT
            },
        )
        .unwrap();
        // Deliberate EOF after the fifth journaled commit. No reconnect/retry.
        drop(pipe);
        child.wait_for_exit(Duration::from_secs(10)).unwrap();
        assert_eq!(child.exit_code(), Ok(0));
        assert_eq!(f.bytes("final.txt"), b"REWRITE-LOST");
        assert_eq!(f.state().sequence, 5);
    }
    println!("T011_WINDOWS_LOCAL_FRESH_SDK_JOURNALED_MUTATIONS_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires repository npm build and absolute JDC_T011_NODE; local fresh cancellation fixture"]
fn local_windows_fresh_sdk_cancelled_staged_mutation_never_publishes() {
    use crate::{
        windows_issued_client::IssuedClient, windows_mutation_pipe::MutationPipe,
        windows_pipe_peer::observe_process_sid,
    };
    use std::{ffi::OsStr, time::Duration};
    let f = Fixture::new();
    let domain = f.open();
    let root = f.0.join("objects");
    let db = f.0.join("policy.sqlite3");
    let sentinel = f.0.join("outside-sentinel");
    fs::write(&sentinel, b"OUTSIDE").unwrap();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs");
    assert!(node.is_absolute() && node.is_file() && script.is_file());
    let name = format!(
        r"\\.\pipe\JDC-T011-MUTATION-{}-{}-fresh",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let completion_name = format!("{name}-completion");
    let pipe = MutationPipe::create_limited_local(&name).unwrap();
    let completion = MutationPipe::create_limited_local(&completion_name).unwrap();
    let cmd = format!(
        r#""{}" "{}" "{}" "{}" --cancel-before-commit "{}""#,
        node.display(),
        script.display(),
        name,
        home.display(),
        completion_name
    );
    let system = std::env::var("SystemRoot").unwrap();
    let home_text = home.to_str().unwrap();
    let mut child = IssuedClient::launch_suspended(
        &node,
        OsStr::new(&cmd),
        &[
            ("SystemRoot", &system),
            ("TEMP", home_text),
            ("TMP", home_text),
            ("USERPROFILE", home_text),
        ],
    )
    .unwrap();
    let sid = observe_process_sid().unwrap();
    child.resume().unwrap();
    completion.connect(Duration::from_secs(10)).unwrap();
    pipe.connect(Duration::from_secs(10)).unwrap();
    pipe.await_ready(child.process_handle(), &sid).unwrap();
    let before = f.state();
    assert_eq!(before.sequence, 0);
    let sequence = before.sequence + 1;
    let op = Operation::Create {
        name: "cancelled.txt",
        bytes: b"MUST-NOT-PUBLISH",
    };
    let digest = request_digest(ID, before.epoch, sequence, &op).unwrap();
    let pending_observed = std::cell::Cell::new(false);
    super::serve_fresh_sdk_cancellation(
        &domain,
        &root,
        &pipe,
        child.process_handle(),
        &sid,
        || {
            if root.join(".jdc-stage").exists() {
                assert_eq!(
                    Journal::open_existing(&db, ID)
                        .unwrap()
                        .snapshot()
                        .unwrap()
                        .phase,
                    Phase::Pending
                );
                pending_observed.set(true);
            }
            true
        },
    )
    .unwrap();
    assert!(
        pending_observed.get(),
        "real SDK cancellation must follow the persisted pending intent"
    );
    let after = f.state();
    assert_eq!(after.phase, Phase::Rejected);
    assert_eq!(after.sequence, sequence);
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.request_digest, digest);
    assert!(!root.join("cancelled.txt").exists());
    assert!(!root.join(".jdc-stage").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE");
    drop(domain);
    let reopened = f.open();
    assert_eq!(f.state(), after);
    assert_eq!(
        run(
            &reopened,
            sequence,
            Operation::Create {
                name: "cancelled.txt",
                bytes: b"MUST-NOT-PUBLISH"
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(f.state(), after);
    assert!(!root.join("cancelled.txt").exists());
    completion
        .confirm_cancelled(child.process_handle(), &sid)
        .unwrap();
    drop(completion);
    drop(pipe);
    child.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert_eq!(child.exit_code(), Ok(0));
    println!("T011_WINDOWS_LOCAL_FRESH_SDK_CANCELLED_JOURNAL_PASS_NONRELEASE");
}

#[cfg(windows)]
#[test]
#[ignore = "requires repository npm build and absolute JDC_T011_NODE; same-token local fixture only"]
fn local_windows_real_jdc_sdk_to_journaled_native_mutations() {
    use crate::{
        windows_issued_client::IssuedClient, windows_mutation_pipe::MutationPipe,
        windows_pipe_peer::observe_process_sid,
    };
    use std::{ffi::OsStr, os::windows::io::AsRawHandle, time::Duration};
    use windows_sys::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject};
    let f = Fixture::new();
    let domain = f.open();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let node = PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute Node executable"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-issued-sdk-native-mutations.mjs");
    assert!(node.is_absolute() && node.is_file() && script.is_file());
    let name = format!(
        r"\\.\pipe\JDC-T011-MUTATION-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    // Create the first instance before starting the protected child.
    let mut first = Some(MutationPipe::create(&name, true).unwrap());
    let cmd = format!(
        r#""{}" "{}" "{}" "{}""#,
        node.display(),
        script.display(),
        name,
        home.display()
    );
    let system = std::env::var("SystemRoot").unwrap();
    let home_text = home.to_str().unwrap();
    let mut child = IssuedClient::launch_suspended(
        &node,
        OsStr::new(&cmd),
        &[
            ("SystemRoot", &system),
            ("TEMP", home_text),
            ("TMP", home_text),
            ("USERPROFILE", home_text),
        ],
    )
    .unwrap();
    let sid = observe_process_sid().unwrap();
    child.resume().unwrap();
    let live = || unsafe {
        WaitForSingleObject(child.process_handle().as_raw_handle(), 0) == WAIT_TIMEOUT
    };
    exercise_sdk_mutation_plan_with_commit_gate(
        &domain,
        &f.0.join("objects"),
        &f.0.join("policy.sqlite3"),
        |index| {
            let pipe = first.take().unwrap();
            // Keep an available instance before the current one is closed,
            // so the next legitimate SDK connection cannot race creation.
            // No instance is created after the deliberately lost final ack.

            pipe.connect(Duration::from_secs(10)).unwrap();
            if index < 5 {
                first = Some(MutationPipe::create(&name, false).unwrap());
            }
            pipe.challenge(child.process_handle()).unwrap();
            let bytes = pipe
                .receive(child.process_handle(), &sid, 4096, Duration::from_secs(5))
                .unwrap();
            (pipe, bytes)
        },
        |pipe, byte| pipe.reply(child.process_handle(), &sid, byte).unwrap(),
        live,
        |pipe| pipe.commit_allowed(child.process_handle(), &sid),
    );
    child.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert_eq!(child.exit_code(), Ok(0));
    assert_eq!(f.bytes("final.txt"), b"REWRITE-LOST");
    assert_eq!(f.state().sequence, 5);
    println!("T011_WINDOWS_LOCAL_SDK_NATIVE_JOURNAL_EXACT_BYTES_PASS_NONRELEASE");
}

#[test]
fn policy_bound_native_mutations_enforce_root_operation_and_durable_epoch() {
    use crate::managed_policy::{ManagedPolicy, NativeRootIdentity, Operation as Grant, RootSpec};
    use jdc_authority_store::policy_bytes::PolicyBytesStore;
    const REF: &str = "0123456789abcdef0123456789abcdef";
    let f = Fixture::new();
    let root = f.0.join("objects");
    let db = f.0.join("policy.sqlite3");
    let held = open_policy_fixture_root(&root).unwrap();
    let policy = ManagedPolicy::new(vec![RootSpec::new(
        REF.to_owned(),
        root.to_str().unwrap().to_owned(),
        NativeRootIdentity::observe(&held).unwrap(),
        vec![Grant::Create, Grant::Append],
    )
    .unwrap()])
    .unwrap();
    let verified = |epoch: u64, manifest: &ManagedPolicy| {
        let p = tempfile::tempdir().unwrap();
        let image = p.path().join("policy.sqlite3");
        let c = rusqlite::Connection::open(&image).unwrap();
        c.execute_batch("PRAGMA application_id=0x4A444332; PRAGMA user_version=2;
            CREATE TABLE protected_policy (slot INTEGER PRIMARY KEY CHECK(slot=1), epoch BLOB NOT NULL CHECK(length(epoch)=8), digest BLOB NOT NULL CHECK(length(digest)=32), policy_bytes BLOB NOT NULL CHECK(typeof(policy_bytes)='blob' AND length(policy_bytes)<=65536));
            INSERT INTO protected_policy VALUES(1,zeroblob(8),zeroblob(32),x'');").unwrap();
        drop(c);
        let mut store = PolicyBytesStore::open_existing(&image).unwrap();
        store
            .commit_after(0, epoch, &manifest.encode().unwrap())
            .unwrap();
        store.read_verified().unwrap()
    };
    let generation = verified(7, &policy);
    let open = |snapshot: &jdc_authority_store::policy_bytes::VerifiedPolicy| {
        JournaledDomain::open_policy_fixture(
            &root,
            &db,
            ID,
            BoundMutationPolicy::from_snapshot(snapshot, REF).unwrap(),
        )
        .and_then(JournaledDomain::into_ready)
    };
    let foreign = Fixture::new();
    assert!(JournaledDomain::open_policy_fixture(
        &foreign.0.join("objects"),
        &foreign.0.join("policy.sqlite3"),
        ID,
        BoundMutationPolicy::from_snapshot(&generation, REF).unwrap()
    )
    .is_err());
    assert!(!foreign.state().policy_bound);
    let domain = open(&generation).unwrap();
    let call = |epoch, sequence, op| {
        domain.execute(epoch, sequence, op, &AtomicBool::new(false), || {}, || {})
    };
    assert_eq!(
        call(
            6,
            1,
            Operation::Create {
                name: "allowed",
                bytes: b"OLD"
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(
        call(
            7,
            1,
            Operation::Rewrite {
                name: "allowed",
                bytes: b"DENIED"
            }
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(f.state().sequence, 0);
    call(
        7,
        1,
        Operation::Create {
            name: "allowed",
            bytes: b"ONE",
        },
    )
    .unwrap();
    call(
        7,
        2,
        Operation::Append {
            name: "allowed",
            bytes: b"-TWO",
        },
    )
    .unwrap();
    assert_eq!(f.bytes("allowed"), b"ONE-TWO");
    drop(domain);
    assert!(JournaledDomain::open_fixture(&root, &db, ID).is_err());
    let state = f.state();
    assert!(state.policy_bound);
    assert_eq!(
        (state.epoch, state.digest, state.sequence),
        (7, *generation.digest(), 2)
    );
    assert!(open(&verified(6, &policy)).is_err());
    let revoked = verified(8, &ManagedPolicy::revoked());
    assert!(BoundMutationPolicy::from_snapshot(&revoked, REF).is_err());
    let domain = open(&generation).unwrap();
    assert_eq!(
        domain.execute(
            7,
            2,
            Operation::Append {
                name: "allowed",
                bytes: b"-REPLAY"
            },
            &AtomicBool::new(false),
            || {},
            || {}
        ),
        Err(MutationError::Denied)
    );
    assert_eq!(f.bytes("allowed"), b"ONE-TWO");
    let cancelled = AtomicBool::new(false);
    let never = |_: &[u8]| -> Result<(), MutationError> { panic!("denied read disclosed bytes") };
    assert_eq!(
        domain.disclose_read(7, "allowed", &cancelled, never),
        Err(MutationError::Denied)
    );
    drop(domain);
    let read_policy = ManagedPolicy::new(vec![RootSpec::new(
        REF.to_owned(),
        root.to_str().unwrap().to_owned(),
        NativeRootIdentity::observe(&held).unwrap(),
        vec![Grant::ReadRegular, Grant::Create],
    )
    .unwrap()])
    .unwrap();
    let read_generation = verified(9, &read_policy);
    let domain = open(&read_generation).unwrap();
    let before = f.state();
    domain
        .disclose_read(9, "allowed", &cancelled, |bytes| {
            assert_eq!(bytes, b"ONE-TWO");
            Ok(())
        })
        .unwrap();
    assert_eq!(f.state(), before);
    for name in ["../outside", ".jdc-stage", "missing", "allowed:stream"] {
        assert_eq!(
            domain.disclose_read(9, name, &cancelled, never),
            Err(MutationError::Denied)
        );
    }
    assert_eq!(
        domain.disclose_read(7, "allowed", &cancelled, never),
        Err(MutationError::Denied)
    );
    let outside = f.0.join("outside");
    fs::write(&outside, b"OUTSIDE").unwrap();
    fs::hard_link(&outside, root.join("alias")).unwrap();
    assert_eq!(
        domain.disclose_read(9, "alias", &cancelled, never),
        Err(MutationError::Denied)
    );
    assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE");
    cancelled.store(true, Ordering::Release);
    assert_eq!(
        domain.disclose_read(9, "allowed", &cancelled, never),
        Err(MutationError::Denied)
    );
    assert_eq!(f.state(), before);
    cancelled.store(false, Ordering::Release);
    domain.state.lock().unwrap().uncertain = true;
    assert_eq!(
        domain.disclose_read(9, "allowed", &cancelled, never),
        Err(MutationError::RecoveryRequired)
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the hosted admitted mount and independently published revoked policy"]
fn hosted_revoked_policy_denies_mutation_admission() {
    let root = PathBuf::from(std::env::var_os("JDC_T011_ADMITTED_MOUNT").unwrap());
    let lease = crate::linux_epoch_anchor::acquire_admin_policy().unwrap();
    assert_eq!(lease.snapshot().epoch(), 8);
    assert_eq!(
        lease.snapshot().bytes(),
        ManagedPolicy::revoked().encode().unwrap()
    );
    drop(lease);
    let journal = Journal::open_existing(&root.join(".jdc-state/policy.sqlite3"), ID).unwrap();
    let before = journal.snapshot().unwrap();
    assert!(before.policy_bound);
    assert_eq!(before.epoch, 1);
    assert_eq!(before.phase, Phase::Committed);
    assert!(matches!(
        JournaledDomain::open_verified_linux(&root, ID),
        Err(MutationError::Denied)
    ));
    assert_eq!(journal.snapshot().unwrap(), before);
    assert_eq!(
        fs::read(root.join("recovery-proof.bin")).unwrap(),
        b"RECOVERED-NEXT"
    );
    assert!(!root.join(".jdc-stage").exists());
    println!("T011_LINUX_REVOKED_MUTATION_ADMISSION_DENIED_NONRELEASE");
}

#[test]
fn domain_read_wire_accepts_only_the_versioned_exact_managed_text_name() {
    let mut request = vec![5, 1];
    let path = b"/managed/report.txt";
    request.extend_from_slice(&(path.len() as u32).to_be_bytes());
    request.extend_from_slice(path);
    assert_eq!(decode_domain_read_request(&request), Some("report.txt"));
    for size in 0..request.len() {
        assert_eq!(decode_domain_read_request(&request[..size]), None);
    }
    let mut trailing = request.clone();
    trailing.push(0);
    assert_eq!(decode_domain_read_request(&trailing), None);
    let mut wrong_version = request.clone();
    wrong_version[1] = 2;
    assert_eq!(decode_domain_read_request(&wrong_version), None);
    for path in [
        "/outside.txt",
        "/managed/../report.txt",
        "/managed/CON.txt",
        "/managed/.jdc-state",
        "/managed/a.bin",
        "/managed/a.txt:stream",
        "/managed/_hidden.txt",
        "/managed/-hidden.txt",
        "/managed/report.txt\n",
        "/managed/report.TXT",
    ] {
        let mut bad = vec![5, 1];
        bad.extend_from_slice(&(path.len() as u32).to_be_bytes());
        bad.extend_from_slice(path.as_bytes());
        assert_eq!(decode_domain_read_request(&bad), None, "{path}");
    }
}

#[test]
fn domain_mutation_wire_dispatches_real_requests_with_server_owned_sequence() {
    use crate::managed_policy::{NativeRootIdentity, RootSpec};
    use jdc_authority_store::policy_bytes::PolicyBytesStore;
    use std::cell::Cell;
    let f = Fixture::new();
    let root = f.0.join("objects");
    let db = f.0.join("policy.sqlite3");
    let held = open_policy_fixture_root(&root).unwrap();
    let root_ref = "0123456789abcdef0123456789abcdef";
    let policy = ManagedPolicy::new(vec![RootSpec::new(
        root_ref.into(),
        root.to_str().unwrap().into(),
        NativeRootIdentity::observe(&held).unwrap(),
        vec![
            Grant::ReadRegular,
            Grant::Create,
            Grant::Append,
            Grant::Rewrite,
            Grant::Rename,
        ],
    )
    .unwrap()])
    .unwrap();
    let image = PolicyBytesStore::compile_serialized(1, &policy.encode().unwrap()).unwrap();
    let snapshot = PolicyBytesStore::read_verified_serialized(&image).unwrap();
    let domain = JournaledDomain::open_policy_fixture(
        &root,
        &db,
        ID,
        BoundMutationPolicy::from_snapshot(&snapshot, root_ref).unwrap(),
    )
    .and_then(JournaledDomain::into_ready)
    .unwrap();
    let initial = f.state();
    let create = sdk_mutation_payload(4, b"/managed/customer-2026.txt", b"ONE");
    for i in 0..create.len() {
        assert_eq!(
            domain.execute_domain_mutation(&create[..i], || true),
            Err(MutationError::Denied)
        );
    }
    let mut trailing = create.clone();
    trailing.push(0);
    for bad in [
        trailing,
        sdk_mutation_payload(4, b"/outside.txt", b"NO"),
        sdk_mutation_payload(4, b"/managed/_hidden.txt", b"NO"),
        sdk_mutation_payload(4, b"/managed/CON.txt", b"NO"),
        sdk_mutation_payload(4, b"/managed/a.txt", &[0xff]),
        sdk_mutation_payload(3, b"/managed/a.txt", b"/outside.txt"),
        sdk_mutation_payload(99, b"/managed/a.txt", b"NO"),
    ] {
        assert_eq!(
            domain.execute_domain_mutation(&bad, || true),
            Err(MutationError::Denied)
        );
    }
    assert_eq!(
        domain.execute_domain_mutation(&create, || false),
        Err(MutationError::Denied)
    );
    assert_eq!(f.state(), initial);
    for (i, frame, name, bytes) in [
        (1, create, "customer-2026.txt", b"ONE".as_slice()),
        (
            2,
            sdk_mutation_payload(2, b"/managed/customer-2026.txt", b"-TWO"),
            "customer-2026.txt",
            b"ONE-TWO".as_slice(),
        ),
        (
            3,
            sdk_mutation_payload(1, b"/managed/customer-2026.txt", b"REVISED"),
            "customer-2026.txt",
            b"REVISED".as_slice(),
        ),
        (
            4,
            sdk_mutation_payload(
                3,
                b"/managed/customer-2026.txt",
                b"/managed/customer-final.txt",
            ),
            "customer-final.txt",
            b"REVISED".as_slice(),
        ),
    ] {
        domain.execute_domain_mutation(&frame, || true).unwrap();
        let state = f.state();
        assert_eq!(state.sequence, i);
        assert_eq!(state.phase, Phase::Committed);
        domain
            .disclose_read(1, name, &AtomicBool::new(false), |actual| {
                assert_eq!(actual, bytes);
                Ok(())
            })
            .unwrap();
        assert_eq!(f.state(), state);
    }
    assert!(!root.join("customer-2026.txt").exists());
    let gate_calls = Cell::new(0);
    let cancelled = sdk_mutation_payload(4, b"/managed/cancelled.txt", b"NEVER");
    assert_eq!(
        domain.execute_domain_mutation(&cancelled, || {
            let call = gate_calls.get();
            gate_calls.set(call + 1);
            call == 0
        }),
        Err(MutationError::Denied)
    );
    assert!(gate_calls.get() >= 2);
    assert!(!root.join("cancelled.txt").exists());
    assert_eq!(f.state().sequence, 5);
    assert_eq!(f.state().phase, Phase::Rejected);
    let left = sdk_mutation_payload(4, b"/managed/parallel-a.txt", b"A");
    let right = sdk_mutation_payload(4, b"/managed/parallel-b.txt", b"B");
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        // Both submit against the same owner, with no client sequence.
        // The journal lock allocates unique consecutive sequence numbers.
        let a = scope.spawn(|| {
            barrier.wait();
            domain.execute_domain_mutation(&left, || true)
        });
        let b = scope.spawn(|| {
            barrier.wait();
            domain.execute_domain_mutation(&right, || true)
        });
        a.join().unwrap().unwrap();
        b.join().unwrap().unwrap();
    });
    assert_eq!(f.bytes("parallel-a.txt"), b"A");
    assert_eq!(f.bytes("parallel-b.txt"), b"B");
    assert_eq!(f.state().sequence, 7);
    let reply_count = Cell::new(0);
    let create = sdk_mutation_payload(4, b"/managed/session.txt", b"SESSION");
    domain
        .serve_request(
            &create,
            || true,
            |reply| {
                reply_count.set(reply_count.get() + 1);
                assert_eq!(reply, DomainReply::Committed);
                assert_eq!(f.state().sequence, 8);
                assert_eq!(f.state().phase, Phase::Committed);
                Ok(())
            },
        )
        .unwrap();
    let read = |path: &[u8]| {
        let mut frame = vec![5, 1];
        frame.extend_from_slice(&(path.len() as u32).to_be_bytes());
        frame.extend_from_slice(path);
        frame
    };
    let committed = f.state();
    domain
        .serve_request(
            &read(b"/managed/session.txt"),
            || true,
            |reply| {
                reply_count.set(reply_count.get() + 1);
                assert_eq!(reply, DomainReply::Read(b"SESSION"));
                Ok(())
            },
        )
        .unwrap();
    for bad in [
        read(b"/managed/missing.txt"),
        vec![99],
        read(b"/outside.txt"),
    ] {
        domain
            .serve_request(
                &bad,
                || true,
                |reply| {
                    reply_count.set(reply_count.get() + 1);
                    assert_eq!(reply, DomainReply::Denied);
                    Ok(())
                },
            )
            .unwrap();
    }
    assert_eq!(f.state(), committed);
    assert_eq!(reply_count.get(), 5);
    assert!(domain
        .serve_request(&create, || false, |_| panic!("lost peer received reply"))
        .is_err());
    assert_eq!(f.state(), committed);
    let failed = Cell::new(0);
    assert!(domain
        .serve_request(
            &read(b"/managed/session.txt"),
            || true,
            |_| {
                failed.set(failed.get() + 1);
                Err(crate::IdentityDenied)
            }
        )
        .is_err());
    assert_eq!(
        failed.get(),
        1,
        "partial disclosure must never be followed by another reply"
    );
    domain.state.lock().unwrap().uncertain = true;
    assert!(domain
        .serve_request(
            &read(b"/managed/session.txt"),
            || true,
            |_| panic!("uncertain owner disclosed bytes")
        )
        .is_err());
    assert!(domain
        .serve_request(
            &create,
            || true,
            |_| panic!("uncertain owner acknowledged mutation")
        )
        .is_err());
    assert_eq!(
        domain.execute_domain_mutation(&cancelled, || true),
        Err(MutationError::RecoveryRequired)
    );
    assert_eq!(f.state().sequence, 8);
    assert!(!root.join("cancelled.txt").exists());
    let unbound = Fixture::new();
    assert_eq!(
        unbound.open().execute_domain_mutation(&cancelled, || true),
        Err(MutationError::Denied)
    );
    assert_eq!(unbound.state().sequence, 0);
}

#[cfg(windows)]
#[test]
#[ignore = "requires built runtime, pinned official tunnel and OpenSSL executables"]
fn local_windows_official_tunnel_domain_session() {
    use crate::{
        managed_policy::{NativeRootIdentity, RootSpec},
        windows_issued_client::IssuedClient,
        windows_mutation_pipe::MutationPipe,
        windows_pipe_peer::observe_process_sid,
    };
    use jdc_authority_store::policy_bytes::PolicyBytesStore;
    use std::{ffi::OsStr, os::windows::io::AsRawHandle, time::Duration};
    use windows_sys::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject};
    let f = Fixture::new();
    let root = f.0.join("objects");
    let held = open_policy_fixture_root(&root).unwrap();
    let root_ref = "0123456789abcdef0123456789abcdef";
    let policy = ManagedPolicy::new(vec![RootSpec::new(
        root_ref.into(),
        root.to_str().unwrap().into(),
        NativeRootIdentity::observe(&held).unwrap(),
        vec![
            Grant::ReadRegular,
            Grant::Create,
            Grant::Append,
            Grant::Rewrite,
            Grant::Rename,
        ],
    )
    .unwrap()])
    .unwrap();
    let serialized = PolicyBytesStore::compile_serialized(1, &policy.encode().unwrap()).unwrap();
    let snapshot = PolicyBytesStore::read_verified_serialized(&serialized).unwrap();
    let domain = JournaledDomain::open_policy_fixture(
        &root,
        &f.0.join("policy.sqlite3"),
        ID,
        BoundMutationPolicy::from_snapshot(&snapshot, root_ref).unwrap(),
    )
    .unwrap()
    .into_ready()
    .unwrap();
    let sentinel = f.0.join("outside-sentinel");
    fs::write(&sentinel, b"OUTSIDE-UNCHANGED").unwrap();
    let home = f.0.join("client-state");
    fs::create_dir(&home).unwrap();
    let executable = |name: &str| {
        let path = PathBuf::from(std::env::var_os(name).unwrap());
        assert!(path.is_absolute() && path.is_file());
        path
    };
    let node = executable("JDC_T011_NODE_BINARY");
    let tunnel = executable("JDC_T011_OFFICIAL_TUNNEL_BIN");
    let openssl = executable("JDC_T011_OPENSSL_BIN");
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/security/support/t011-windows-local-tunnel-client.mjs");
    assert!(script.is_file());
    let sid = observe_process_sid().unwrap();
    let system = std::env::var("SystemRoot").unwrap();
    let name = format!(
        r"\\.\pipe\JDC-T011-MUTATION-{}-{}-fresh",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let pipe = MutationPipe::create_limited_local(&name).unwrap();
    let command = format!(
        r#""{}" "{}" "{}" --domain-session"#,
        node.display(),
        script.display(),
        name
    );
    let state = home.to_str().unwrap();
    let mut child = IssuedClient::launch_suspended(
        &node,
        OsStr::new(&command),
        &[
            ("SystemRoot", &system),
            ("HOME", state),
            ("USERPROFILE", state),
            ("TEMP", state),
            ("TMP", state),
            ("DESKTOP_COMMANDER_CONFIG_DIR", state),
            ("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1"),
            ("DC_FLAG_URL", "http://127.0.0.1:9/"),
            ("JDC_T011_OFFICIAL_TUNNEL_BIN", tunnel.to_str().unwrap()),
            ("JDC_T011_OPENSSL_BIN", openssl.to_str().unwrap()),
        ],
    )
    .unwrap();
    child.resume().unwrap();
    // One protected instance for the whole SDK session. Only the test
    // owns the request budget; the dispatcher sees arbitrary frames.
    pipe.connect(Duration::from_secs(30)).unwrap_or_else(|_| {
        panic!(
            "domain session connect: child={:?}; verdict={:?}",
            child.exit_code(),
            fs::read_to_string(home.join("domain-verdict"))
        )
    });
    pipe.await_ready(child.process_handle(), &sid).unwrap();
    for index in 0..9 {
        domain
            .serve_pipe_request(&pipe, child.process_handle(), &sid, || unsafe {
                WaitForSingleObject(child.process_handle().as_raw_handle(), 0) == WAIT_TIMEOUT
            })
            .unwrap_or_else(|_| {
                panic!(
                    "domain session request {index}: child={:?}; verdict={:?}; journal={:?}",
                    child.exit_code(),
                    fs::read_to_string(home.join("domain-verdict")),
                    f.state()
                )
            });
    }
    drop(pipe);
    child.wait_for_exit(Duration::from_secs(10)).unwrap();
    assert_eq!(child.exit_code(), Ok(20));
    assert_eq!(f.bytes("tunnel-final.txt"), b"REVISED");
    assert!(!root.join("tunnel-session.txt").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE-UNCHANGED");
    assert_eq!(f.state().sequence, 5);
    assert_eq!(f.state().phase, Phase::Committed);
    println!("T011_WINDOWS_OFFICIAL_TUNNEL_DOMAIN_SESSION_PASS_NONRELEASE");
}
