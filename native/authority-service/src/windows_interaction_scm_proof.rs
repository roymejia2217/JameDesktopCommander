//! Non-release SCM acceptance target, never packaged.
#[cfg(windows)]
mod proof {
    use std::{ffi::OsString, process::ExitCode};
    use windows_service::{define_windows_service, service_dispatcher};
    define_windows_service!(ffi_service_main, service_main);
    fn service_main(args: Vec<OsString>) {
        use jdc_authority_service::windows_interaction_lifecycle::fixture;
        if args.get(1).is_some_and(|arg| arg == "operator-identity") {
            let _ = fixture::run_operator_identity_fixture(args);
        } else if args.get(1).is_some_and(|arg| arg == "host-relay") {
            let _ = fixture::run_host_relay_fixture(args);
        } else {
            let _ = fixture::run_fixture(args);
        }
    }
    pub fn run() -> ExitCode {
        let args: Vec<_> = std::env::args_os().collect();
        if args
            .get(1)
            .is_some_and(|arg| arg == "--operator-identity-client")
        {
            return match jdc_authority_service::windows_interaction_lifecycle::fixture::run_operator_identity_client(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        if args.len() == 2 && args[1] == "--composed-operator-client" {
            return match jdc_authority_service::windows_interaction_lifecycle::fixture::run_composed_operator_client() {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        if args.len() != 1 {
            return ExitCode::FAILURE;
        }
        match service_dispatcher::start("RDesktopCommanderInteractionLauncher", ffi_service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        }
    }
}
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    proof::run()
}
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
