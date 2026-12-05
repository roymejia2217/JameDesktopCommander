use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    thread,
};
use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};

#[test]
fn grant_wire_is_exact_and_rejects_invalid_bounds() {
    let mut expected = *b"RDI1\0\0\0\x2a\0\0\0\0\0\0\0\x7b\0\0\0\0\0\0\x01\x00\0\0\0\x3c";
    assert_eq!(grant_bytes(42, 123, 256, 60).unwrap(), expected);
    for (pid, hwnd, created, seconds) in [
        (0, 123, 256, 60),
        (42, 0, 256, 60),
        (42, 123, 0, 60),
        (42, 123, 256, 0),
        (42, 123, 256, 3601),
        (u32::MAX, 123, 256, 60),
    ] {
        assert!(grant_bytes(pid, hwnd, created, seconds).is_err());
    }
    expected[0] = b'X';
    assert_ne!(grant_bytes(42, 123, 256, 60).unwrap(), expected);
}

#[test]
fn channel_ids_are_canonical_and_not_grants() {
    assert!(channel_name(&"a".repeat(32)).is_ok());
    for invalid in ["0".repeat(32), "A".repeat(32), "a".repeat(31), "../".into()] {
        assert!(channel_name(&invalid).is_err());
    }
}

#[test]
fn real_pipe_bootstrap_authenticates_before_grant_and_requires_exact_ack() {
    for (ready, ack, authorized, succeeds) in [
        (b'R', b'A', true, true),
        (b'X', b'A', true, false),
        (b'R', b'D', true, false),
        (b'R', b'A', false, false),
    ] {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!(r"\\.\pipe\RDC-410-bootstrap-{}-{stamp}", std::process::id());
        let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
        let bytes = grant_bytes(42, 123, 256, 60).unwrap();
        let child = thread::spawn(move || {
            let mut client = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(name)
                .unwrap();
            client.write_all(&[ready]).unwrap();
            let mut received = [0; 28];
            if ready == b'R' && authorized {
                client.read_exact(&mut received).unwrap();
                assert_eq!(received, bytes);
                client.write_all(&[ack]).unwrap();
            } else {
                assert!(matches!(client.read(&mut received), Ok(0) | Err(_)));
            }
        });
        let result = pipe.exchange(
            &bytes,
            || {
                if authorized {
                    Ok(())
                } else {
                    Err(IdentityDenied)
                }
            },
            || Ok(()),
        );
        assert_eq!(result.is_ok(), succeeds);
        drop(pipe);
        child.join().unwrap();
    }
}

#[test]
fn admitted_pipe_roundtrip_is_bounded_and_terminal_after_unattested_reply() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(r"\\.\pipe\RDC-410-roundtrip-{}-{stamp}", std::process::id());
    let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    let grant = grant_bytes(42, 123, 256, 60).unwrap();
    let request = br#"{"method":"inspect","maxDepth":3,"maxElements":20}"#;
    let response = br#"{"status":"denied"}"#;
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(b"R").unwrap();
        let mut received = [0; 28];
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, grant);
        client.write_all(b"A").unwrap();
        for _ in 0..2 {
            let mut header = [0; 4];
            client.read_exact(&mut header).unwrap();
            let mut input = vec![0; u32::from_be_bytes(header) as usize];
            client.read_exact(&mut input).unwrap();
            assert_eq!(input, request);
            client
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            client.write_all(response).unwrap();
        }
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    pipe.exchange(&grant, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        pipe.roundtrip(request, || Ok(()), || Ok(())).unwrap(),
        response
    );
    assert!(pipe
        .roundtrip(request, || Err(IdentityDenied), || Ok(()))
        .is_err());
    assert!(pipe.roundtrip(request, || Ok(()), || Ok(())).is_err());
    drop(pipe);
    child.join().unwrap();
}

#[test]
fn unknown_outcome_retires_the_channel_without_replay() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(r"\\.\pipe\RDC-410-unknown-{}-{stamp}", std::process::id());
    let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    let grant = grant_bytes(42, 123, 256, 60).unwrap();
    let request = br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"invoke"}"#;
    let response = br#"{"status":"outcomeUnknown"}"#;
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(b"R").unwrap();
        let mut received = [0; 28];
        client.read_exact(&mut received).unwrap();
        client.write_all(b"A").unwrap();
        let mut header = [0; 4];
        client.read_exact(&mut header).unwrap();
        let mut input = vec![0; u32::from_be_bytes(header) as usize];
        client.read_exact(&mut input).unwrap();
        assert_eq!(input, request);
        client
            .write_all(&(response.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(response).unwrap();
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    pipe.exchange(&grant, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        pipe.roundtrip(request, || Ok(()), || Ok(())).unwrap(),
        response
    );
    assert!(pipe.roundtrip(request, || Ok(()), || Ok(())).is_err());
    drop(pipe);
    child.join().unwrap();
}

#[test]
fn pending_reply_cancels_when_service_revokes_session() {
    use std::sync::mpsc;
    // A private kernel event from the same revocation implementation that
    // SCM will hold; this fixture does not acquire a desktop grant.
    let revocation = crate::windows_interaction_session::SessionRevocation::new(1).unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(r"\\.\pipe\RDC-410-cancel-{}-{stamp}", std::process::id());
    let mut pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    pipe.bind_revocation(revocation.clone());
    let grant = grant_bytes(42, 123, 256, 60).unwrap();
    let (entered, observed) = mpsc::sync_channel(0);
    let (release, released) = mpsc::sync_channel(0);
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(b"R").unwrap();
        let mut received = [0; 28];
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, grant);
        client.write_all(b"A").unwrap();
        let mut header = [0; 4];
        client.read_exact(&mut header).unwrap();
        let mut input = vec![0; u32::from_be_bytes(header) as usize];
        client.read_exact(&mut input).unwrap();
        entered.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    pipe.exchange(&grant, || Ok(()), || Ok(())).unwrap();
    let signal = thread::spawn(move || {
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        revocation.session_changed(2);
        assert!(!revocation.is_revoked());
        revocation.session_changed(1);
        assert!(revocation.is_revoked());
    });
    let start = Instant::now();
    assert!(pipe.roundtrip(b"{}", || Ok(()), || Ok(())).is_err());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "revocation must interrupt the pending reply, not wait for the 15s deadline"
    );
    assert!(pipe.roundtrip(b"{}", || Ok(()), || Ok(())).is_err());
    drop(pipe);
    release.send(()).unwrap();
    signal.join().unwrap();
    child.join().unwrap();
}
