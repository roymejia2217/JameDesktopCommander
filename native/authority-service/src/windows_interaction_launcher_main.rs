//! Fixed SCM dispatcher; no console or arbitrary argument activation.
#[cfg(windows)]
mod native {
    use std::{ffi::OsString, process::ExitCode};
    use windows_service::{define_windows_service, service_dispatcher};
    define_windows_service!(ffi_service_main, service_main);
    fn service_main(args: Vec<OsString>) {
        if args.len() != 1 {
            return;
        }
        let _ = jdc_authority_service::windows_interaction_lifecycle::run_protected_host_session();
    }
    pub fn run() -> ExitCode {
        if std::env::args_os().count() != 1 {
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
    native::run()
}
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
