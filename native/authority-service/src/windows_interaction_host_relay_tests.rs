use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    thread,
};
use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};

#[test]
fn strict_host_protocol_admits_only_semantic_worker_frames() {
    for request in [
        br#"{"method":"inspect","maxDepth":4,"maxElements":50}"#.as_slice(),
        br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"invoke"}"#,
        br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e2","kind":"setValue","value":"fixture"}"#,
    ] {
        assert!(validate_request(request).is_ok());
    }
    for request in [
        br#"{"method":"shell","command":"echo fixture"}"#.as_slice(),
        br#"{"method":"inspect","maxDepth":4,"maxElements":50,"includeScreenshot":true}"#,
        br#"{"method":"inspect","maxDepth":0,"maxElements":50}"#,
        br#"{"method":"inspect","maxDepth":4,"maxDepth":5,"maxElements":50}"#,
        br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"invoke","value":null}"#,
        br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"setValue"}"#,
        br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"click"}"#,
    ] {
        assert!(validate_request(request).is_err());
    }
}

#[test]
fn actual_relay_refuses_unattested_origin_and_never_replays() {
    for authorized in [false, true] {
        let name = format!(
            r"\\.\pipe\RDC-410-host-relay-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let revocation = SessionRevocation::new(1).unwrap();
        let mut pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        pipe.bind_revocation(revocation.clone());
        let request = br#"{"method":"inspect","maxDepth":4,"maxElements":50}"#;
        let child = thread::spawn(move || {
            let mut client = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(name)
                .unwrap();
            client
                .write_all(&(request.len() as u32).to_be_bytes())
                .unwrap();
            client.write_all(request).unwrap();
            if authorized {
                let mut header = [0; 4];
                client.read_exact(&mut header).unwrap();
                let mut reply = vec![0; u32::from_be_bytes(header) as usize];
                client.read_exact(&mut reply).unwrap();
                assert_eq!(reply, br#"{"status":"denied"}"#);
            }
            assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
        });
        io::connect_cancellable(
            pipe.handle(),
            io::deadline(Duration::from_secs(3)).unwrap(),
            Some(revocation.event()),
        )
        .unwrap();
        let mut count = 0;
        let result = relay_once(
            &pipe,
            Instant::now() + Duration::from_secs(3),
            None,
            || {
                if authorized {
                    Ok(())
                } else {
                    Err(IdentityDenied)
                }
            },
            || Ok(()),
            |bytes| {
                count += 1;
                assert_eq!(bytes, request);
                Ok(br#"{"status":"denied"}"#.to_vec())
            },
        );
        assert_eq!(result.is_ok(), authorized);
        assert_eq!(count, usize::from(authorized));
        drop(pipe);
        child.join().unwrap();
    }
}

// Real Node child with creation-time handle/job custody, real MCP SDK and
// mTLS. This is local composition evidence, not distinct-SCM authorization.
#[test]
#[ignore = "requires locked Node runtime build and explicit OpenSSL"]
fn local_inherited_duplex_host_reaches_native_relay_and_retires() {
    use crate::{windows_issued_client::IssuedClient, windows_sdk_job::SdkJob};
    use std::os::windows::io::AsHandle;
    let node =
        std::path::PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("explicit Node path"));
    let openssl = std::env::var("JDC_T011_OPENSSL_BIN").expect("explicit OpenSSL path");
    assert!(node.is_absolute());
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script =
        std::fs::canonicalize(root.join("test/fixtures/inherited-interaction-host.mjs")).unwrap();
    let script = script
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let pki = dir.path().to_str().unwrap();
    assert!(std::process::Command::new(&node)
        .args([&script, "--prepare"])
        .env("JDC_T011_RELAY_PKI", pki)
        .env("JDC_T011_OPENSSL_BIN", &openssl)
        .status()
        .unwrap()
        .success());
    let name = format!(
        r"\\.\pipe\RDC-410-native-node-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let revocation = SessionRevocation::new(1).unwrap();
    let mut pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
    pipe.bind_revocation(revocation.clone());
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SYNCHRONIZE,
    };
    let endpoint = OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(name)
        .unwrap();
    let diagnostics = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(dir.path().join("host.log"))
        .unwrap();
    let command = format!("\"{}\" \"{}\"", node.display(), script);
    let system = std::env::var("SystemRoot").unwrap();
    let job = SdkJob::new_local().unwrap();
    let mut child = IssuedClient::launch_suspended_with_local_channel(
        &node,
        OsStr::new(&command),
        &[
            ("SystemRoot", &system),
            ("JDC_T011_RELAY_PKI", pki),
            ("USERPROFILE", pki),
            ("HOME", pki),
            ("APPDATA", pki),
            ("LOCALAPPDATA", pki),
            ("TEMP", pki),
            ("TMP", pki),
            ("DESKTOP_COMMANDER_CONFIG_DIR", pki),
            ("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1"),
            ("DC_FLAG_URL", "http://127.0.0.1:9/"),
        ],
        endpoint.as_handle(),
        diagnostics.as_handle(),
        &job,
    )
    .unwrap();
    drop(endpoint);
    child.resume().unwrap();
    io::connect_cancellable(
        pipe.handle(),
        io::deadline(Duration::from_secs(10)).unwrap(),
        Some(revocation.event()),
    )
    .unwrap();
    let current = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            std::process::id(),
        )
    };
    assert!(!current.is_null());
    let parent = unsafe { OwnedHandle::from_raw_handle(current) };
    let sid = crate::windows_pipe_peer::observe_process_sid().unwrap();
    let attest = || {
        crate::windows_pipe_peer::verify_live_issued_peer_after_read(
            pipe.handle(),
            parent.as_handle(),
        )?;
        if crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())? != sid {
            return Err(IdentityDenied);
        }
        Ok(())
    };
    let result = (|| {
        let mut ready = [0; 1];
        pipe.read(
            &mut ready,
            io::deadline(Duration::from_secs(10))?,
            &mut || attest(),
        )?;
        if ready != *b"R" {
            return Err(IdentityDenied);
        }
        for (expected, reply) in [
            ("inspect", br#"{"status":"denied"}"#.as_slice()),
            ("act", br#"{"status":"outcomeUnknown"}"#.as_slice()),
        ] {
            relay_once(
                &pipe,
                io::deadline(Duration::from_secs(20))?,
                None,
                &attest,
                || Ok(()),
                |request| {
                    let value: serde_json::Value =
                        serde_json::from_slice(request).map_err(|_| IdentityDenied)?;
                    if value["method"] != expected {
                        return Err(IdentityDenied);
                    }
                    Ok(reply.to_vec())
                },
            )?;
        }
        Ok::<(), IdentityDenied>(())
    })();
    if result.is_err() {
        drop(pipe);
        let _ = job.terminate();
        let _ = child.wait_for_exit(Duration::from_secs(5));
        panic!(
            "native relay failed: {}",
            std::fs::read_to_string(dir.path().join("host.log")).unwrap_or_default()
        );
    }
    let exited = child.wait_for_exit(Duration::from_secs(10));
    assert!(
        exited.is_ok(),
        "host did not retire: {}",
        std::fs::read_to_string(dir.path().join("host.log")).unwrap_or_default()
    );
    assert_eq!(
        child.exit_code(),
        Ok(0),
        "{}",
        std::fs::read_to_string(dir.path().join("host.log")).unwrap_or_default()
    );
    drop(child);
    job.verify_finished().unwrap();
    drop(pipe);
    drop(diagnostics);
    println!("T011_WINDOWS_INHERITED_INTERACTION_HOST_RELAY_PASS_NONRELEASE");
}

#[test]
fn startup_budget_extends_only_on_verified_progress_with_absolute_ceiling() {
    use super::super::windows_interaction_startup::{StartupBudget, StartupTiming};
    let now = Instant::now();
    let ceiling = now + Duration::from_secs(100);
    let timing = StartupTiming::default();
    let mut budget = StartupBudget::new(now, ceiling, timing).unwrap();
    let first = budget.deadline(now).unwrap();
    let late = now + Duration::from_secs(20);
    budget.progress(late, 128, false).unwrap();
    assert!(budget.deadline(late).unwrap() > first);
    assert!(budget.progress(late, 128, false).is_err());
    assert!(budget.progress(late, 127, false).is_err());
    assert!(budget.ready(late).is_err());
    let next = late + Duration::from_secs(40);
    budget.progress(next, 256, false).unwrap();
    assert_eq!(budget.deadline(next).unwrap(), ceiling);
    budget.progress(next, 256, true).unwrap();
    assert!(budget.progress(next, 257, false).is_err());
    assert!(budget.ready(ceiling).is_err());
    budget.ready(next).unwrap();
    assert!(budget.ready(next).is_err());
}

#[test]
fn startup_budget_never_revives_a_stalled_session() {
    use super::super::windows_interaction_startup::{StartupBudget, StartupTiming};
    let now = Instant::now();
    let mut budget = StartupBudget::new(
        now,
        now + Duration::from_secs(120),
        StartupTiming::default(),
    )
    .unwrap();
    let expired = budget.deadline(now).unwrap();
    assert!(budget.progress(expired, 128, false).is_err());
    assert!(budget.deadline(expired).is_err());
}

#[test]
fn startup_wire_requires_verified_payload_and_respects_cancellation() {
    for (frames, allowed, cancel) in [
        (vec![b'P', 0, 0, 0, 1, b'V', 0, 0, 0, 1, b'R'], true, false),
        (vec![b'R'], false, false),
        (vec![b'P', 0, 0, 0, 1, b'P', 0, 0, 0, 1], false, false),
        (vec![b'V', 0, 0, 0, 1, b'R'], false, true),
    ] {
        let name = format!(
            r"\\.\pipe\RDC-410-startup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let revocation = SessionRevocation::new(1).unwrap();
        let mut pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        pipe.bind_revocation(revocation.clone());
        let (queued, queued_receipt) = std::sync::mpsc::channel();
        let child = thread::spawn(move || {
            let mut client = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(name)
                .unwrap();
            client.write_all(&frames).unwrap();
            queued.send(()).unwrap();
            assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
        });
        io::connect_cancellable(
            pipe.handle(),
            io::deadline(Duration::from_secs(3)).unwrap(),
            Some(revocation.event()),
        )
        .unwrap();
        let now = Instant::now();
        let mut budget =
            StartupBudget::new(now, now + Duration::from_secs(3), StartupTiming::default())
                .unwrap();
        // Establish that the complete frame is actually queued before testing
        // revocation. Otherwise the sender can race the intended pipe closure.
        queued_receipt.recv_timeout(Duration::from_secs(3)).unwrap();
        if cancel {
            revocation.revoke();
        }
        let result = await_startup_ready(
            &pipe,
            &mut budget,
            || Ok(()),
            || {
                if revocation.is_revoked() {
                    Err(IdentityDenied)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result.is_ok(), allowed);
        drop(pipe);
        child.join().unwrap();
    }
}

#[test]
fn cancellation_after_verified_progress_retires_startup_without_ready_marker() {
    let name = format!(
        r"\\.\pipe\RDC-410-startup-cancel-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let revocation = SessionRevocation::new(1).unwrap();
    let mut pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
    pipe.bind_revocation(revocation.clone());
    let (verified, verification) = std::sync::mpsc::channel();
    let cancel = revocation.clone();
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(&[b'P', 0, 0, 0, 1]).unwrap();
        verification.recv_timeout(Duration::from_secs(3)).unwrap();
        cancel.revoke();
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    io::connect_cancellable(
        pipe.handle(),
        io::deadline(Duration::from_secs(3)).unwrap(),
        Some(revocation.event()),
    )
    .unwrap();
    let now = Instant::now();
    let mut budget =
        StartupBudget::new(now, now + Duration::from_secs(30), StartupTiming::default()).unwrap();
    let mut read_count = 0;
    let result = await_startup_ready(
        &pipe,
        &mut budget,
        || {
            read_count += 1;
            if read_count == 2 {
                verified.send(()).unwrap();
            }
            Ok(())
        },
        || {
            if revocation.is_revoked() {
                Err(IdentityDenied)
            } else {
                Ok(())
            }
        },
    );
    assert!(result.is_err());
    assert!(revocation.is_revoked());
    assert!(now.elapsed() < Duration::from_secs(5));
    drop(pipe);
    child.join().unwrap();
}

#[test]
fn idle_control_stop_is_clean_but_prior_failure_is_not() {
    for control in [true, false] {
        let name = format!(r"\\.\pipe\RDC-410-idle-{}-{control}", std::process::id());
        let revocation = SessionRevocation::new(1).unwrap();
        let mut pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        pipe.bind_revocation(revocation.clone());
        let client = thread::spawn(move || {
            let mut client = OpenOptions::new()
                .read(true)
                .write(true)
                .open(name)
                .unwrap();
            assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
        });
        let end = io::deadline(Duration::from_secs(3)).unwrap();
        io::connect_cancellable(pipe.handle(), end, Some(revocation.event())).unwrap();
        if control {
            revocation.revoke_by_control();
        } else {
            revocation.revoke();
            revocation.revoke_by_control();
        }
        let result = relay_once(
            &pipe,
            end,
            Some(&revocation),
            || Ok(()),
            || Ok(()),
            |_| panic!("revocation must never enter a worker"),
        );
        assert_eq!(
            result,
            if control {
                Ok(false)
            } else {
                Err(IdentityDenied)
            }
        );
        drop(pipe);
        client.join().unwrap();
    }
}
