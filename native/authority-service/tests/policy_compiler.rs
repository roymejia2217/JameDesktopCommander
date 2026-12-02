use jdc_authority_store::policy_bytes::PolicyBytesStore;
use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

fn invoke(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_jdc-authority-service"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn command_compiles_and_inspects_canonical_policy_without_admin_authority() {
    let canonical = b"{\"version\":2,\"mode\":\"revoked\",\"roots\":[]}";
    let compiled = invoke(&["policy-compile", "7"], canonical);
    assert!(compiled.status.success(), "{:?}", compiled.stderr);
    let verified = PolicyBytesStore::read_verified_serialized(&compiled.stdout).unwrap();
    assert_eq!(verified.epoch(), 7);
    assert_eq!(verified.bytes(), canonical);
    let witness = invoke(&["policy-witness"], &compiled.stdout);
    assert!(witness.status.success());
    assert_eq!(witness.stdout[..8], 7u64.to_be_bytes());
    assert_eq!(&witness.stdout[8..], verified.digest());
}

#[test]
fn malformed_policy_epoch_and_extra_arguments_emit_no_artifact() {
    let valid = b"{\"version\":2,\"mode\":\"revoked\",\"roots\":[]}";
    for (args, bytes) in [
        (vec!["policy-compile", "0"], valid.as_slice()),
        (vec!["policy-compile", "01"], valid.as_slice()),
        (vec!["policy-compile", "7", "extra"], valid.as_slice()),
        (
            vec!["policy-compile", "7"],
            b"{\"version\":2,\"mode\":\"unrestricted\",\"roots\":[]}".as_slice(),
        ),
        (vec!["policy-witness"], b"not SQLite".as_slice()),
    ] {
        let result = invoke(&args, bytes);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(result.stderr, b"E_POLICY_COMPILE_DENIED\n");
    }
}
