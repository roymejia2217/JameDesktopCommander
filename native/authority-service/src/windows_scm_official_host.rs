//! Disposable third-principal official tunnel host. No MCP broker grants.
//! The SCM controller stages a pinned image and read-only synthetic credentials.
use crate::{
    windows_issued_client::IssuedClient,
    windows_sdk_job::SdkJob,
    windows_token::{
        verify_scm_fixture_identity, verify_scm_fixture_process_identity, ScmFixtureRole,
    },
    IdentityDenied,
};
use std::os::windows::io::AsRawHandle;
use std::{
    ffi::OsStr,
    fs::{self, File},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_ACCESS_DENIED, Foundation::WAIT_TIMEOUT,
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, System::Threading::WaitForSingleObject,
};

struct HostPlan {
    control_port: u16,
    mcp_port: u16,
}

impl HostPlan {
    fn parse(text: &str) -> Result<Self, IdentityDenied> {
        fn port(value: &str) -> Result<u16, IdentityDenied> {
            let number = value.parse::<u16>().map_err(|_| IdentityDenied)?;
            if number < 1024 || number.to_string() != value {
                return Err(IdentityDenied);
            }
            Ok(number)
        }
        let (control, mcp) = text.split_once('\n').ok_or(IdentityDenied)?;
        let control_port = port(control)?;
        let mcp_port = port(mcp)?;
        if control_port == mcp_port {
            return Err(IdentityDenied);
        }
        Ok(Self {
            control_port,
            mcp_port,
        })
    }
}

fn checked_path(path: &Path, directory: bool) -> Result<(), IdentityDenied> {
    let meta = fs::symlink_metadata(path).map_err(|_| IdentityDenied)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.len() == 0
        }
    {
        return Err(IdentityDenied);
    }
    Ok(())
}

fn path_text(path: &Path) -> Result<&str, IdentityDenied> {
    let value = path.to_str().ok_or(IdentityDenied)?;
    if !path.is_absolute() || value.contains([',', '"']) || value.chars().any(char::is_control) {
        return Err(IdentityDenied);
    }
    Ok(value)
}

fn denied_read(path: &Path) -> Result<(), IdentityDenied> {
    match File::open(path) {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => Ok(()),
        _ => Err(IdentityDenied),
    }
}

/// Called only from the independent official-host SCM fixture. No caller-supplied
/// executable, credential contents, control plane address or command line.
pub struct OfficialHostFixture {
    job: SdkJob,
    child: IssuedClient,
}

impl OfficialHostFixture {
    pub fn start() -> Result<Self, IdentityDenied> {
        verify_scm_fixture_identity(ScmFixtureRole::OfficialHost).map_err(|_| IdentityDenied)?;
        let current = std::env::current_exe().map_err(|_| IdentityDenied)?;
        if current.file_name().and_then(OsStr::to_str) != Some("jdc-authority-scm-issued-proof.exe")
        {
            return Err(IdentityDenied);
        }
        let root = current.parent().ok_or(IdentityDenied)?;
        let id = root
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|name| name.strip_prefix("JDC-T011-OFFICIAL-HOST-"))
            .ok_or(IdentityDenied)?;
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdentityDenied);
        }
        checked_path(root, true)?;
        let sdk_stage = root
            .parent()
            .ok_or(IdentityDenied)?
            .join(format!("JDC-T011-SCM-{id}"));
        denied_read(&sdk_stage.join("sdk-pki/server.key"))?;
        denied_read(&sdk_stage.join("authority-read/sentinel.bin"))?;
        let file = |name: &str| -> Result<PathBuf, IdentityDenied> {
            let path = root.join(name);
            checked_path(&path, false)?;
            path_text(&path)?;
            Ok(path)
        };
        let plan_file = file("host-plan.txt")?;
        if fs::metadata(&plan_file).map_err(|_| IdentityDenied)?.len() > 32 {
            return Err(IdentityDenied);
        }
        let plan = HostPlan::parse(&fs::read_to_string(plan_file).map_err(|_| IdentityDenied)?)?;
        let image = file("tunnel-client.exe")?;
        let ca = file("ca.pem")?;
        let cert = file("host.pem")?;
        let key = file("host.key")?;
        let api = file("api.key")?;
        let state = root.join("state");
        checked_path(&state, true)?;
        let state_text = path_text(&state)?;
        let health = state.join("health.url");
        let arguments = [
            path_text(&image)?.to_owned(),
            "run".into(),
            format!("--control-plane.base-url=http://127.0.0.1:{}", plan.control_port),
            "--control-plane.tunnel-id=tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            format!("--control-plane.api-key=file:{}", path_text(&api)?),
            format!("--mcp.server-url=channel=main,url=https://127.0.0.1:{}/mcp,client-cert={},client-key={}",
                plan.mcp_port, path_text(&cert)?, path_text(&key)?),
            format!("--ca-bundle={}", path_text(&ca)?),
            "--health.listen-addr=127.0.0.1:0".into(),
            format!("--health.url-file={}", path_text(&health)?),
            "--open-web-ui=false".into(),
            "--allow-remote-ui=false".into(),
            "--cloudflared.managed=false".into(),
        ];
        let command = arguments
            .iter()
            .map(|arg| format!("\"{arg}\""))
            .collect::<Vec<_>>()
            .join(" ");
        let system = std::env::var("SystemRoot").map_err(|_| IdentityDenied)?;
        let job = SdkJob::new_local()?;
        let mut child = IssuedClient::launch_scm_official_host(
            &image,
            OsStr::new(&command),
            &[
                ("SystemRoot", &system),
                ("USERPROFILE", state_text),
                ("HOME", state_text),
                ("APPDATA", state_text),
                ("LOCALAPPDATA", state_text),
                ("TEMP", state_text),
                ("TMP", state_text),
                ("XDG_CONFIG_HOME", state_text),
            ],
            &job,
        )?;
        verify_scm_fixture_process_identity(ScmFixtureRole::OfficialHost, child.process_handle())
            .map_err(|_| IdentityDenied)?;
        job.verify_member(child.process_handle())?;
        child.resume()?;
        Ok(Self { job, child })
    }

    pub fn stop(self) -> Result<(), IdentityDenied> {
        if unsafe { WaitForSingleObject(self.child.process_handle().as_raw_handle(), 0) }
            != WAIT_TIMEOUT
        {
            return Err(IdentityDenied);
        }
        self.job.terminate()?;
        self.child.wait_for_exit(Duration::from_secs(5))?;
        // Release the terminated process and primary thread before reading
        // job accounting; this does not replace the actual exit witness.
        drop(self.child);
        self.job.verify_finished()
    }
}

#[cfg(test)]
mod tests {
    use super::HostPlan;

    #[test]
    fn fixed_host_plan_accepts_only_two_distinct_loopback_ports() {
        let plan = HostPlan::parse("24001\n24002").unwrap();
        assert_eq!(plan.control_port, 24001);
        assert_eq!(plan.mcp_port, 24002);
        for bad in [
            "",
            "0\n24002",
            "24001\n24001",
            "65536\n24002",
            "24001\n24002\nextra",
            "https://example.org\n24002",
            "24001 --cloudflared.managed=true\n24002",
            "024001\n24002",
            "24001\n 24002",
            "80\n24002",
        ] {
            assert!(HostPlan::parse(bad).is_err(), "{bad}");
        }
    }
}
