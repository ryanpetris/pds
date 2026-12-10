## Changes

- `pds exec` now exits with `128 + signal` when the script it runs is terminated by a signal, instead of `255` for every signal. For example, terminating the script with `SIGINT` gives `130` and `SIGTERM` gives `143`.
- Normal script exit codes pass through unchanged.
- Calling scripts that check for the old `255` exit status should check the applicable signal status instead.
