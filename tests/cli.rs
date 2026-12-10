//! Exit statuses and output streams of the `pds` and `pdsd` binaries, run with
//! `HOME` and `XDG_CONFIG_HOME` both unset and both empty.

use std::process::{Command, Output};

use tempfile::TempDir;

fn check(bin: &str, args: &[&str], status: i32, stdout: bool) -> Output {
    let mut last = None;
    for empty in [false, true] {
        let cwd = TempDir::new().unwrap();
        let mut command = Command::new(bin);
        command
            .args(args)
            .current_dir(cwd.path())
            .env_remove("PDS_COMPLETE");
        for name in ["HOME", "XDG_CONFIG_HOME"] {
            if empty {
                command.env(name, "");
            } else {
                command.env_remove(name);
            }
        }
        let output = command.output().unwrap();
        let context = format!("{args:?} empty={empty}: {output:?}");
        assert_eq!(output.status.code(), Some(status), "{context}");
        assert_eq!(!output.stdout.is_empty(), stdout, "{context}");
        assert_eq!(output.stderr.is_empty(), stdout, "{context}");
        last = Some(output);
    }
    last.unwrap()
}

#[test]
fn pds_statuses() {
    let pds = env!("CARGO_BIN_EXE_pds");
    let bare = check(pds, &[], 2, false);
    assert!(String::from_utf8_lossy(&bare.stderr).contains("Usage: pds"));
    check(pds, &["-c", "f"], 2, false);
    for args in [
        &["--help"][..],
        &["-h"],
        &["help"],
        &["help", "exec"],
        &["ls", "--help"],
        &["completion"],
        &["completion", "zsh"],
    ] {
        check(pds, args, 0, true);
    }
    for args in [
        &["nope"][..],
        &["ls", "a", "b"],
        &["exec"],
        &["endpoint", "--ssh", "--http"],
        &["completion", "elvish"],
        &["--config=", "ls"],
    ] {
        check(pds, args, 2, false);
    }
    let missing = check(pds, &["-c", "missing.yaml", "endpoint"], 1, false);
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.starts_with("pds: ") && stderr.contains("missing.yaml"),
        "{stderr}"
    );
}

#[test]
fn pdsd_statuses() {
    let pdsd = env!("CARGO_BIN_EXE_pdsd");
    for args in [&["--help"][..], &["completion"], &["completion", "bash"]] {
        check(pdsd, args, 0, true);
    }
    for args in [
        &["--nope"][..],
        &["completion", "zsh", "--no-descriptions"],
        &["--config="],
    ] {
        check(pdsd, args, 2, false);
    }
    // Without a subcommand, pdsd starts the server, which fails on the config.
    let missing = check(
        pdsd,
        &["--config", "missing.yaml", "--ssh-dir", "."],
        1,
        false,
    );
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.starts_with("pdsd: ") && stderr.contains("missing.yaml"),
        "{stderr}"
    );
}
