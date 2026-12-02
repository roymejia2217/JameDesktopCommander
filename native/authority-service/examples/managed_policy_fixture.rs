//! Hosted acceptance publisher for an independently protected policy snapshot.
//! Never installed or included in production packages.
use jdc_authority_service::managed_policy::{
    ManagedPolicy, NativeRootIdentity, Operation, RootSpec,
};
use jdc_authority_store::policy_bytes::PolicyBytesStore;
use rusqlite::{Connection, OpenFlags};
use std::{env, fs::OpenOptions, io::Write, path::Path, process::ExitCode};

const ROOT_REF: &str = "0123456789abcdef0123456789abcdef";

fn generate(epoch: u64, directory: &Path, root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if !directory.is_absolute()
        || !root.is_absolute()
        || !directory.is_dir()
        || directory.read_dir()?.next().is_some()
    {
        return Err("fixture requires fresh absolute directory".into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let held = options.open(root)?;
    let identity = NativeRootIdentity::observe(&held).map_err(|_| "root identity unavailable")?;
    let spec = RootSpec::new(
        ROOT_REF.to_owned(),
        root.to_str().ok_or("invalid root")?.to_owned(),
        identity,
        vec![Operation::ReadRegular],
    )
    .map_err(|_| "invalid root policy")?;
    let bytes = ManagedPolicy::new(vec![spec])
        .and_then(|p| p.encode())
        .map_err(|_| "invalid policy")?;
    let db = directory.join("policy.sqlite3");
    OpenOptions::new().create_new(true).write(true).open(&db)?;
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.execute_batch(
        "PRAGMA application_id=0x4A444332;
         PRAGMA user_version=2;
         CREATE TABLE protected_policy (slot INTEGER PRIMARY KEY CHECK(slot=1), epoch BLOB NOT NULL CHECK(length(epoch)=8), digest BLOB NOT NULL CHECK(length(digest)=32), policy_bytes BLOB NOT NULL CHECK(typeof(policy_bytes)='blob' AND length(policy_bytes)<=65536));
         INSERT INTO protected_policy VALUES(1,zeroblob(8),zeroblob(32),x'');",
    )?;
    drop(conn);
    let mut store = PolicyBytesStore::open_existing(&db).map_err(|_| "invalid fresh database")?;
    store
        .commit_after(0, epoch, &bytes)
        .map_err(|_| "policy publication failed")?;
    let approved = store
        .read_verified()
        .map_err(|_| "policy verification failed")?;
    let mut witness = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(directory.join("policy-anchor"))?;
    witness.write_all(&approved.epoch().to_be_bytes())?;
    witness.write_all(approved.digest())?;
    witness.sync_all()?;
    drop(store);
    OpenOptions::new().write(true).open(&db)?.sync_all()?;
    Ok(())
}

fn main() -> ExitCode {
    if env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
        || env::var("GITHUB_REPOSITORY").as_deref() != Ok("roymejia2217/RDesktopCommander")
    {
        eprintln!("E_MANAGED_POLICY_FIXTURE_RUNNER");
        return ExitCode::FAILURE;
    }
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 {
        return ExitCode::FAILURE;
    }
    let epoch = match args[0].to_str() {
        Some("6") => 6,
        Some("7") => 7,
        _ => return ExitCode::FAILURE,
    };
    match generate(epoch, Path::new(&args[1]), Path::new(&args[2])) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("E_MANAGED_POLICY_FIXTURE");
            ExitCode::FAILURE
        }
    }
}
