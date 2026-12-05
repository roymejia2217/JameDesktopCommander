#![cfg(windows)]

use std::process::Command;

const OPERATOR: &str = env!("CARGO_BIN_EXE_rdc-interaction-operator");
const CHANNEL: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn operator_executable_rejects_redirected_approval_before_connecting() {
    let output = Command::new(OPERATOR)
        .args(["approve", "1", "42", "123", "456", "60", CHANNEL])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("No request submitted"));
    assert!(output.stdout.is_empty());
}

#[test]
fn operator_executable_exposes_help_and_rejects_invalid_selection() {
    let help = Command::new(OPERATOR).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout)
        .contains("Success confirms observed worker and host readiness"));
    let invalid = Command::new(OPERATOR)
        .args(["approve", "0", "42", "123", "456", "60", CHANNEL])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("Invalid selection"));
}
