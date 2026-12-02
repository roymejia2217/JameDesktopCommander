use std::process::ExitCode;
fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use jdc_authority_service::linux_policy_publisher as publisher;
        let mut args = std::env::args_os().skip(1);
        if let Some(action) = args.next() {
            // Exact administrative commands, never delegated by the MCP
            // runtime. Every publisher checks actual kernel root identity.
            let outcome = match (action.to_str(), args.next()) {
                (Some("policy-enroll"), None) => publisher::enroll_fixed_policy(),
                (Some("policy-publish"), None) => publisher::publish_fixed_import(),
                (Some("policy-recover-before-rename"), None) => {
                    publisher::recover_before_policy_rename()
                }
                (Some("policy-recover-after-policy"), None) => {
                    publisher::recover_after_policy_rename()
                }
                (Some("policy-recover-after-witness"), None) => {
                    publisher::recover_after_witness_rename()
                }
                _ => Err(jdc_authority_service::IdentityDenied),
            };
            return match outcome {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("E_POLICY_ADMIN_DENIED");
                    ExitCode::FAILURE
                }
            };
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
