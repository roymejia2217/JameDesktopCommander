use jdc_authority_service::managed_policy::{
    ManagedPolicy, NativeRootIdentity, Operation, RootSpec,
};
use std::fs::File;

#[test]
fn exact_policy_binds_the_retained_native_root_and_only_approved_operations() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let open = |path: &std::path::Path| {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x02000000 | 0x00200000);
        }
        options.open(path).unwrap()
    };
    let held = open(root.path());
    let foreign = open(other.path());
    let id = NativeRootIdentity::observe(&held).unwrap();
    let root_path = root.path().to_str().unwrap().to_owned();
    let manifest = ManagedPolicy::new(vec![RootSpec::new(
        "0123456789abcdef0123456789abcdef".to_owned(),
        root_path,
        id,
        vec![Operation::ReadRegular],
    )
    .unwrap()])
    .unwrap();
    let raw = manifest.encode().unwrap();
    let parsed = ManagedPolicy::decode(&raw).unwrap();
    assert!(parsed
        .permits(
            "0123456789abcdef0123456789abcdef",
            &held,
            Operation::ReadRegular
        )
        .unwrap());
    assert!(!parsed
        .permits(
            "0123456789abcdef0123456789abcdef",
            &foreign,
            Operation::ReadRegular
        )
        .unwrap());
    assert!(!parsed
        .permits(
            "0123456789abcdef0123456789abcdef",
            &held,
            Operation::Rewrite
        )
        .unwrap());
    assert!(!parsed
        .permits(
            "ffffffffffffffffffffffffffffffff",
            &held,
            Operation::ReadRegular
        )
        .unwrap());
    let mut noncanonical = raw.clone();
    noncanonical.push(b' ');
    assert!(ManagedPolicy::decode(&noncanonical).is_err());
}

#[test]
fn rejects_non_directory_native_objects() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let held = File::open(file.path()).unwrap();
    assert!(NativeRootIdentity::observe(&held).is_err());
}
