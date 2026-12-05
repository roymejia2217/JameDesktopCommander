#[cfg(windows)]
mod native {
    use jdc_authority_service::{
        windows_interaction_lifecycle::{request_operator_window, OperatorWindowSelection},
        IdentityDenied,
    };
    use std::{
        io::{self, BufRead, IsTerminal, Write},
        process::ExitCode,
    };

    fn canonical_number<T: std::str::FromStr + ToString>(s: &str) -> Result<T, IdentityDenied> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IdentityDenied);
        }
        let value: T = s.parse().map_err(|_| IdentityDenied)?;
        if value.to_string() != s {
            return Err(IdentityDenied);
        }
        Ok(value)
    }

    fn parse_selection(args: &[String]) -> Result<OperatorWindowSelection, IdentityDenied> {
        let [command, session, pid, hwnd, created, seconds, channel] = args else {
            return Err(IdentityDenied);
        };
        if command != "approve"
            || channel.len() != 32
            || !channel
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdentityDenied);
        }
        let mut id = [0; 16];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&channel[i * 2..i * 2 + 2], 16).map_err(|_| IdentityDenied)?;
        }
        let selection = OperatorWindowSelection {
            session_id: canonical_number(session)?,
            process_id: canonical_number(pid)?,
            window: canonical_number(hwnd)?,
            process_creation_time: canonical_number(created)?,
            duration_seconds: canonical_number(seconds)?,
            channel: id,
        };
        selection.validate()?;
        Ok(selection)
    }

    fn confirm_and_submit(
        selection: &OperatorWindowSelection,
        input: impl BufRead,
        submit: impl FnOnce(&OperatorWindowSelection) -> Result<(), IdentityDenied>,
    ) -> Result<(), IdentityDenied> {
        selection.validate()?;
        let mut line = Vec::new();
        input
            .take(16)
            .read_until(b'\n', &mut line)
            .map_err(|_| IdentityDenied)?;
        if line != b"APPROVE\n" && line != b"APPROVE\r\n" {
            return Err(IdentityDenied);
        }
        submit(selection)
    }

    const USAGE: &str = "rdc-interaction-operator approve <session> <pid> <hwnd-decimal> <creation-filetime> <seconds> <32-lowercase-hex-channel>";

    pub fn run() -> ExitCode {
        let args = std::env::args_os()
            .skip(1)
            .map(|arg| arg.into_string().map_err(|_| IdentityDenied))
            .collect::<Result<Vec<_>, _>>();
        let Ok(args) = args else {
            return ExitCode::from(2);
        };
        if args == ["--help"] {
            println!("{USAGE}");
            println!("Local operator only; requires an independently verified window selection.");
            println!("Success confirms observed worker and host readiness, not future liveness. Never replay an unconfirmed request.");
            return ExitCode::SUCCESS;
        }
        let Ok(selection) = parse_selection(&args) else {
            eprintln!("Invalid selection. {USAGE}");
            return ExitCode::from(2);
        };
        let input = io::stdin();
        let output = io::stdout();
        if !input.is_terminal() || !output.is_terminal() {
            eprintln!("An interactive console is required. No request submitted.");
            return ExitCode::from(3);
        }
        let channel = &args[6];
        println!("Approve exactly this window? Session {}, PID {}, HWND {}, creation FILETIME {}, duration {} seconds, channel {}.",
            selection.session_id, selection.process_id, selection.window,
            selection.process_creation_time, selection.duration_seconds, channel);
        print!("Type APPROVE and press Enter; any other line cancels: ");
        if output.lock().flush().is_err() {
            return ExitCode::from(3);
        }
        let mut attempted = false;
        let result = confirm_and_submit(&selection, input.lock(), |selection| {
            attempted = true;
            request_operator_window(selection)
        });
        if result.is_ok() {
            println!("READY: worker and host readiness confirmed; use the separately authenticated scoped endpoint.");
            ExitCode::SUCCESS
        } else if attempted {
            eprintln!("UNCONFIRMED: submission failed or its outcome is unknown. Do not retry automatically.");
            ExitCode::from(4)
        } else {
            eprintln!("CANCELLED: no request submitted.");
            ExitCode::from(3)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn valid() -> Vec<String> {
            [
                "approve",
                "1",
                "42",
                "123",
                "456",
                "60",
                "0123456789abcdef0123456789abcdef",
            ]
            .into_iter()
            .map(String::from)
            .collect()
        }

        #[test]
        fn canonical_selection_is_accepted_and_invalid_fields_are_denied() {
            let args = valid();
            let selection = parse_selection(&args).unwrap();
            assert_eq!(selection.session_id, 1);
            assert_eq!(selection.process_id, 42);
            assert_eq!(selection.window, 123);
            assert_eq!(selection.process_creation_time, 456);
            assert_eq!(selection.duration_seconds, 60);
            assert_eq!(selection.channel[0], 1);
            for (index, bad) in [
                (1, "0"),
                (1, "4294967295"),
                (2, "042"),
                (2, "2147483648"),
                (3, "0"),
                (4, "-1"),
                (5, "3601"),
                (6, "00000000000000000000000000000000"),
                (6, "0123456789ABCDEF0123456789ABCDEF"),
            ] {
                let mut invalid = valid();
                invalid[index] = bad.into();
                assert!(parse_selection(&invalid).is_err());
            }
            assert!(parse_selection(&args[..6]).is_err());
        }

        #[test]
        fn only_exact_confirmation_can_submit_once() {
            use std::io::Cursor;
            let selection = parse_selection(&valid()).unwrap();
            for input in ["", "approve\n", "APPROVE extra\n", "APPROVE", "APPROVE\t\n"] {
                let mut count = 0;
                assert!(confirm_and_submit(&selection, Cursor::new(input), |_| {
                    count += 1;
                    Ok(())
                })
                .is_err());
                assert_eq!(count, 0);
            }
            let mut count = 0;
            assert!(
                confirm_and_submit(&selection, Cursor::new("APPROVE\r\n"), |_| {
                    count += 1;
                    Err(jdc_authority_service::IdentityDenied)
                })
                .is_err()
            );
            assert_eq!(count, 1);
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
