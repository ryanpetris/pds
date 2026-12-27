## Changes

- `pds exec` now exits with `128 + signal` when the script it runs is terminated by a signal, instead of `255` for every signal. For example, terminating the script with `SIGINT` gives `130` and `SIGTERM` gives `143`.
- Normal script exit codes pass through unchanged.
- Calling scripts that check for the old `255` exit status should check the applicable signal status instead.
- CLI usage errors for `pds` and `pdsd` now exit `2` (previously `1` for malformed arguments). Explicit help exits `0`, and ordinary command or runtime failures exit `1`. Running `pds` with no arguments prints help to stderr and exits `2`, while running `pdsd` with no arguments starts the daemon.
- When `HOME` is unset or empty and client `identities` is omitted, `pds` now skips default `~/.ssh/id_*` discovery and can still authenticate anonymously if the server allows it. Previously, `pds` read a relative `.ssh` directory. Explicit `identities` entries equal to `~` or starting with `~/` require a nonempty `HOME`. Other explicit paths, including entries like `~other`, are taken literally.
- When `HOME` is unset or empty, `pdsd` now requires `--ssh-dir` to serve (previously it read a relative `.ssh` directory). `pdsd` help and completions still work.
- Config loading for `pds` and `pdsd` reads the vendor (`/usr/lib/pds/<role>`) and system (`/etc/pds/<role>`) tiers plus an optional per-user tier. When `XDG_CONFIG_HOME` is nonempty, the per-user tier is `$XDG_CONFIG_HOME/pds/<role>`. When `XDG_CONFIG_HOME` is unset or empty and `HOME` is nonempty, it is `$HOME/.config/pds/<role>`. When both are unset or empty, the per-user tier is now omitted. Previously, `pds` and `pdsd` read a relative `.config/pds/<role>` directory. An explicit `--config FILE` is still merged last at the highest precedence, and a missing explicit file is an error.
- `scripts/build-release.sh` remaps Cargo source paths using `CARGO_HOME` when nonempty, falling back to `$HOME/.cargo` when `HOME` is nonempty. It now requires at least one of `CARGO_HOME` or `HOME` to be nonempty.
- Server bucket `validator` configuration is now decoded strictly as `none`, `json`, `jsonl`, or `yaml`. Read-only (`ro`) buckets may omit `validator`, writable (`rw`) buckets require an explicit value, and unknown or misspelled names fail config decoding even on `ro` buckets. Writable bucket `.meta` validator names are unchanged.
- PDS uses ordinary OpenSSH public keys and a fixed SSH signature preference order across ML-DSA, ECDSA, Ed25519, and SHA-2 RSA, listed in `README.md`. RSA public keys use the `ssh-rsa` file label, RSA signatures require SHA-2, and PDS disables DSA and RSA/SHA-1 signatures.
- `pds` offers only host key algorithms represented by `trustedKeys`. `pdsd` offers all usable host key types. Among keys of the same type, it presents the largest RSA key or the first key by filename for equal sizes and other types.

## Rust API Migration

- `pds::config::Bucket::validator` is now `Option<Validator>`. Use `None` when omitted and `Some(Validator::None)` to disable validation on a writable bucket.
- Removed `pds::validate::Validator::Unknown` (along with its `Default` and `From<&str>` impls and `Validator::known`), `pds::validate::known`, and `pds::validate::validate`. Parse or construct a `Validator` and call `Validator::validate` directly.
- `pds::keys::default_ssh_dir` now returns `Option<PathBuf>` (`None` when `HOME` is unset or empty).
- Removed `pds::keys::AuthIdentity` and `pds::keys::parse_public_key`.
- Removed `pds::store::Pusher::abort`. Drop the `Pusher` without calling `finish` to discard an upload.
