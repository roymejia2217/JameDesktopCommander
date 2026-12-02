//! CI-only SCM issuer-origin and distinct-principal process-custody proof.
//! The fixed rendezvous file carries fixture metadata, never broker grants.
//! This is NOT a production SCM image, shipping IPC authority or an MCP read.
#[cfg(windows)]
#[path = "windows_scm_fixture_observation.rs"]
mod observation;
#[cfg(windows)]
mod proof {
    use super::observation::JobProofMode;
    use jdc_authority_service::{
        windows_issued_client::IssuedClient, windows_token::ScmFixtureRole, IdentityDenied,
    };
    use std::{
        ffi::{OsStr, OsString},
        process::ExitCode,
        time::Duration,
    };
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    const NAME: &str = "RDesktopCommanderAuthority";
    #[derive(Clone, Copy)]
    enum Mode {
        Legacy,
        Issuer(JobProofMode),
        Observer(JobProofMode),
        OfficialHost,
        PolicyAdmission,
        #[cfg(feature = "scm-storage-proof")]
        StoragePolicyRevoked,
    }
    impl Mode {
        fn from_args() -> Option<Self> {
            let mut args = std::env::args_os().skip(1);
            match (args.next().as_deref(), args.next()) {
                (None, None) => Some(Self::Legacy),
                (Some(arg), None) if arg == "--official-host-proof" => Some(Self::OfficialHost),
                (Some(arg), None) if arg == "--authority-policy-admission-proof" => {
                    Some(Self::PolicyAdmission)
                }
                #[cfg(feature = "scm-storage-proof")]
                (Some(arg), None) if arg == "--authority-storage-policy-revoked-proof" => {
                    Some(Self::StoragePolicyRevoked)
                }
                (Some(arg), None) if arg == "--issuer-observer-proof" => {
                    Some(Self::Issuer(JobProofMode::Observe))
                }
                (Some(arg), None) if arg == "--authority-observer-proof" => {
                    Some(Self::Observer(JobProofMode::Observe))
                }
                (Some(arg), None) if arg == "--issuer-resume-proof" => {
                    Some(Self::Issuer(JobProofMode::Resume))
                }
                (Some(arg), None) if arg == "--authority-resume-proof" => {
                    Some(Self::Observer(JobProofMode::Resume))
                }
                (Some(arg), None) if arg == "--issuer-sdk-read-proof" => {
                    Some(Self::Issuer(JobProofMode::SdkRead))
                }
                (Some(arg), None) if arg == "--authority-sdk-read-proof" => {
                    Some(Self::Observer(JobProofMode::SdkRead))
                }
                (Some(arg), None) if arg == "--issuer-managed-read-proof" => {
                    Some(Self::Issuer(JobProofMode::ManagedRead))
                }
                (Some(arg), None) if arg == "--authority-managed-read-proof" => {
                    Some(Self::Observer(JobProofMode::ManagedRead))
                }
                #[cfg(feature = "scm-storage-proof")]
                (Some(arg), None) if arg == "--issuer-sdk-mutation-proof" => {
                    Some(Self::Issuer(JobProofMode::SdkMutation))
                }
                #[cfg(feature = "scm-storage-proof")]
                (Some(arg), None) if arg == "--authority-sdk-mutation-proof" => {
                    Some(Self::Observer(JobProofMode::SdkMutation))
                }
                #[cfg(feature = "scm-storage-proof")]
                (Some(arg), None) if arg == "--issuer-sdk-cancel-proof" => {
                    Some(Self::Issuer(JobProofMode::SdkCancel))
                }
                #[cfg(feature = "scm-storage-proof")]
                (Some(arg), None) if arg == "--authority-sdk-cancel-proof" => {
                    Some(Self::Observer(JobProofMode::SdkCancel))
                }
                _ => None,
            }
        }
        fn name(self) -> &'static str {
            match self {
                Self::Issuer(_) => ScmFixtureRole::Issuer.service_name(),
                Self::Legacy | Self::Observer(_) | Self::PolicyAdmission => NAME,
                #[cfg(feature = "scm-storage-proof")]
                Self::StoragePolicyRevoked => NAME,
                Self::OfficialHost => ScmFixtureRole::OfficialHost.service_name(),
            }
        }
    }
    define_windows_service!(ffi_service_main, service_main);

    pub fn run() -> ExitCode {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.len() == 1
            && (args[0] == "--publish-managed-revocation"
                || args[0] == "--recover-managed-revocation")
        {
            return match super::observation::publish_managed_revocation(
                args[0] == "--recover-managed-revocation",
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("E_SCM_POLICY_PUBLICATION_DENIED");
                    ExitCode::FAILURE
                }
            };
        }
        let Some(mode) = Mode::from_args() else {
            return ExitCode::FAILURE;
        };
        match service_dispatcher::start(mode.name(), ffi_service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        }
    }

    fn service_main(_args: Vec<OsString>) {
        let Some(mode) = Mode::from_args() else {
            return;
        };
        let result = match mode {
            Mode::Legacy => report_proof(),
            Mode::Issuer(mode) => report_issuer(mode),
            Mode::Observer(mode) => report_observer(mode),
            Mode::OfficialHost => report_official_host(),
            Mode::PolicyAdmission => report_policy_admission(),
            #[cfg(feature = "scm-storage-proof")]
            Mode::StoragePolicyRevoked => report_storage_policy_revoked(),
        };
        if result.is_err() {
            eprintln!("E_SCM_ISSUER_STATUS_UNAVAILABLE");
        }
    }

    fn issued_origin_test() -> Result<(), IdentityDenied> {
        jdc_authority_service::verify_service_identity()?;
        let service_exe = std::env::current_exe().map_err(|_| IdentityDenied)?;
        let directory = service_exe.parent().ok_or(IdentityDenied)?;
        let child_image = directory.join("jdc-authority-scm-issued-client.exe");
        let mut command = OsString::from("\"");
        command.push(child_image.as_os_str());
        command.push(OsStr::new("\""));
        let system_root = std::env::var("SystemRoot").map_err(|_| IdentityDenied)?;
        let mut child = IssuedClient::launch_suspended(
            &child_image,
            &command,
            &[("SystemRoot", system_root.as_str())],
        )?;
        child.resume()?;
        child.wait_for_exit(Duration::from_secs(10))?;
        if child.exit_code()? != 0 {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn report_official_host() -> windows_service::Result<()> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let handler = service_control_handler::register(
            ScmFixtureRole::OfficialHost.service_name(),
            move |command| match command {
                ServiceControl::Stop => {
                    let _ = sender.try_send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;
        let result = (|| -> Result<(), IdentityDenied> {
            let host =
                jdc_authority_service::windows_scm_official_host::OfficialHostFixture::start()?;
            handler
                .set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::Running,
                    controls_accepted: ServiceControlAccept::STOP,
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 0,
                    wait_hint: Duration::ZERO,
                    process_id: None,
                })
                .map_err(|_| IdentityDenied)?;
            receiver
                .recv_timeout(Duration::from_secs(90))
                .map_err(|_| IdentityDenied)?;
            host.stop()
        })();
        terminal(&handler, if result.is_ok() { 68 } else { 69 })
    }

    #[cfg(feature = "scm-storage-proof")]
    fn report_storage_policy_revoked() -> windows_service::Result<()> {
        let handler = service_control_handler::register(NAME, |command| match command {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let reason = if super::observation::check_storage_policy_revoked().is_ok() {
            74
        } else {
            75
        };
        terminal(&handler, reason)
    }

    fn report_policy_admission() -> windows_service::Result<()> {
        let handler = service_control_handler::register(NAME, |command| match command {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let reason = if super::observation::check_managed_policy().is_ok() {
            72
        } else {
            73
        };
        terminal(&handler, reason)
    }

    fn report_observer(mode: JobProofMode) -> windows_service::Result<()> {
        let handler = service_control_handler::register(NAME, |command| match command {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let phase = std::cell::Cell::new(super::observation::ProofPhase::ObserverInitial);
        let reason = if super::observation::observe(&phase, mode).is_ok() {
            mode.observer_success()
        } else {
            phase.get().code()
        };
        terminal(&handler, reason)
    }

    fn report_issuer(mode: JobProofMode) -> windows_service::Result<()> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let handler = service_control_handler::register(
            ScmFixtureRole::Issuer.service_name(),
            move |command| match command {
                ServiceControl::Stop => {
                    let _ = sender.try_send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;
        let phase = std::cell::Cell::new(super::observation::ProofPhase::IssuerInitial);
        let reason = if super::observation::issue(&handler, receiver, &phase, mode).is_ok() {
            mode.issuer_success()
        } else {
            phase.get().code()
        };
        terminal(&handler, reason)
    }

    fn terminal(
        handler: &service_control_handler::ServiceStatusHandle,
        reason: u32,
    ) -> windows_service::Result<()> {
        handler.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::ServiceSpecific(reason),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    }

    fn report_proof() -> windows_service::Result<()> {
        let handler = service_control_handler::register(NAME, |command| match command {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        // Never RUNNING, no listener and no file root. Status 6 is only
        // reached after the real SCM process successfully issues a child.
        let reason = if issued_origin_test().is_ok() { 6 } else { 7 };
        terminal(&handler, reason)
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
