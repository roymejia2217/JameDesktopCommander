use std::process::ExitCode;
// Offline data compilation is deliberately separate from administrative
// enrollment/publication. No input path is opened and no policy is installed.
fn compile_command() -> Option<Result<(), jdc_authority_service::IdentityDenied>> {
    use jdc_authority_service::{managed_policy::ManagedPolicy, IdentityDenied};
    use jdc_authority_store::policy_bytes::PolicyBytesStore;
    use std::io::{Read, Write};
    let mut args = std::env::args_os().skip(1);
    let action = args.next()?;
    let result = match action.to_str() {
        Some("policy-compile") => (|| {
            let epoch_arg = args.next().ok_or(IdentityDenied)?;
            let epoch_text = epoch_arg.to_str().ok_or(IdentityDenied)?;
            let epoch: u64 = epoch_text.parse().map_err(|_| IdentityDenied)?;
            if epoch == 0 || epoch.to_string() != epoch_text || args.next().is_some() {
                return Err(IdentityDenied);
            }
            let mut raw = Vec::new();
            std::io::stdin()
                .lock()
                .take(65537)
                .read_to_end(&mut raw)
                .map_err(|_| IdentityDenied)?;
            let policy = ManagedPolicy::decode(&raw)?;
            let image = PolicyBytesStore::compile_serialized(epoch, &policy.encode()?)
                .map_err(|_| IdentityDenied)?;
            let mut output = std::io::stdout().lock();
            output
                .write_all(&image)
                .and_then(|()| output.flush())
                .map_err(|_| IdentityDenied)
        })(),
        Some("policy-witness") => (|| {
            if args.next().is_some() {
                return Err(IdentityDenied);
            }
            let mut raw = Vec::new();
            std::io::stdin()
                .lock()
                .take(4 * 1024 * 1024 + 1)
                .read_to_end(&mut raw)
                .map_err(|_| IdentityDenied)?;
            let snapshot =
                PolicyBytesStore::read_verified_serialized(&raw).map_err(|_| IdentityDenied)?;
            ManagedPolicy::decode(snapshot.bytes())?;
            let mut witness = [0u8; 40];
            witness[..8].copy_from_slice(&snapshot.epoch().to_be_bytes());
            witness[8..].copy_from_slice(snapshot.digest());
            let mut output = std::io::stdout().lock();
            output
                .write_all(&witness)
                .and_then(|()| output.flush())
                .map_err(|_| IdentityDenied)
        })(),
        _ => return None,
    };
    Some(result)
}

fn main() -> ExitCode {
    if let Some(result) = compile_command() {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("E_POLICY_COMPILE_DENIED");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    {
        use jdc_authority_service::linux_policy_publisher as publisher;
        let mut args = std::env::args_os().skip(1);
        if let Some(action) = args.next() {
            // Exact administrative commands, never delegated by the MCP
            // runtime. Every publisher checks actual kernel root identity.
            let command: Option<fn() -> Result<(), jdc_authority_service::IdentityDenied>> =
                match action.to_str() {
                    Some("policy-enroll") => Some(publisher::enroll_fixed_policy),
                    Some("policy-publish") => Some(publisher::publish_fixed_import),
                    Some("policy-recover-before-rename") => {
                        Some(publisher::recover_before_policy_rename)
                    }
                    Some("policy-recover-after-policy") => {
                        Some(publisher::recover_after_policy_rename)
                    }
                    Some("policy-recover-after-witness") => {
                        Some(publisher::recover_after_witness_rename)
                    }
                    _ => None,
                };
            if let Some(command) = command {
                let outcome = if args.next().is_none() {
                    command()
                } else {
                    Err(jdc_authority_service::IdentityDenied)
                };
                return match outcome {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(_) => {
                        eprintln!("E_POLICY_ADMIN_DENIED");
                        ExitCode::FAILURE
                    }
                };
            }
            // Unknown flags are not administrative commands. Preserve the
            // service identity gate (including its original denial code).
        }
    }
    if jdc_authority_service::verify_service_identity().is_err() {
        eprintln!("E_IDENTITY_REQUIRED");
        return ExitCode::FAILURE;
    }
    // Even a valid OS token cannot grant permission without an independently
    // protected durable state, authenticated IPC and pinned directory roots.
    // Explicitly deny ALL startup until those components are proven.
    eprintln!("E_POLICY_UNAVAILABLE");
    ExitCode::FAILURE
}
