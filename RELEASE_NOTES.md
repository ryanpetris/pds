## Changes

- `pds exec` now exits with `128 + signal` when the script it runs is terminated by a signal, instead of `255` for every signal. For example, terminating the script with `SIGINT` gives `130` and `SIGTERM` gives `143`.
- Normal script exit codes pass through unchanged.
- Calling scripts that check for the old `255` exit status should check the applicable signal status instead.
- CLI usage errors for `pds` and `pdsd` now exit `2` (previously `1` for malformed arguments). Explicit help exits `0`, and ordinary command or runtime failures exit `1`. Running `pds` with no arguments prints help to stderr and exits `2`, while running `pdsd` with no arguments starts the daemon.
- When `HOME` is unset or empty and client `identities` is omitted, `pds` now skips default `~/.ssh/id_*` discovery and can still authenticate anonymously if the server allows it. Previously, `pds` read a relative `.ssh` directory. Explicit `identities` entries equal to `~` or starting with `~/` require a nonempty `HOME`. Other explicit paths, including entries like `~other`, are taken literally.
- When `HOME` is unset or empty, `pdsd` now requires `--ssh-dir` to serve (previously it read a relative `.ssh` directory). `pdsd` help and completions still work.
- Server bucket `validator` configuration is now decoded strictly as `none`, `json`, `jsonl`, or `yaml`. Read-only (`ro`) buckets may omit `validator`, writable (`rw`) buckets require an explicit value, and unknown or misspelled names fail config decoding even on `ro` buckets. Writable bucket `.meta` validator names are unchanged.

## Rust API Migration

- `pds::config::Bucket::validator` is now `Option<Validator>`. Use `None` when omitted and `Some(Validator::None)` to disable validation on a writable bucket.
- Removed `pds::validate::Validator::Unknown` (along with its `Default` and `From<&str>` impls and `Validator::known`), `pds::validate::known`, and `pds::validate::validate`. Parse or construct a `Validator` and call `Validator::validate` directly.
- `pds::keys::default_ssh_dir` now returns `Option<PathBuf>` (`None` when `HOME` is unset or empty).
- Removed `pds::keys::AuthIdentity` and `pds::keys::parse_public_key`.
- Removed `pds::store::Pusher::abort`. Drop the `Pusher` without calling `finish` to discard an upload.
