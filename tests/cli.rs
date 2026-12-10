//! Exit statuses and output streams of the `pds` and `pdsd` binaries.

use std::process::{Command, Output};

use tempfile::TempDir;

fn run(bin: &str, home: &TempDir, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env_remove("PDS_COMPLETE")
        .output()
        .unwrap()
}

fn check(bin: &str, args: &[&str], status: i32, stdout: bool) -> Output {
    let home = TempDir::new().unwrap();
    let output = run(bin, &home, args);
    assert_eq!(output.status.code(), Some(status), "{args:?}: {output:?}");
    assert_eq!(!output.stdout.is_empty(), stdout, "{args:?}: {output:?}");
    assert_eq!(output.stderr.is_empty(), stdout, "{args:?}: {output:?}");
    output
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
    assert!(missing.stderr.starts_with(b"pds: "), "{missing:?}");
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
    let missing = check(pdsd, &["--config", "missing.yaml"], 1, false);
    assert!(missing.stderr.starts_with(b"pdsd: "), "{missing:?}");
}
