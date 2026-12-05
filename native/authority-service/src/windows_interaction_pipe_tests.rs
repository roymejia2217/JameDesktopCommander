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
