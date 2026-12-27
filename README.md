# PDS: Petris Distribution System

PDS distributes files (notably runnable scripts) and collects validated uploads from
many hosts over SSH/SFTP. Authenticity comes from the **SSH transport**. Clients pin
the server's host keys; the server authenticates clients by public key. There is no
PGP/GPG signing.

Two binaries:

- **`pdsd`** is the server daemon. Runs as a normal user. Serves read-only
  and read-write **buckets** and accepts validated **pushes**. Host keys are the
  user's `~/.ssh/id_*`.
- **`pds`** is the client. Pulls files, lists buckets, pushes data, and runs scripts.

## Concepts

### Buckets

A bucket is a named storage area mapped to a filesystem path (a leading `~` expands
to the home of the user `pdsd` runs as, without lexical `..` cleanup). `mode: ro`
(default) is read-only, and `mode: rw` also accepts pushes. Writable buckets have
two independent flags:

- **`versioned`** publishes each push once as `yyyyMMddHHmmss.<ext>` and repoints
  `latest.<ext>` at it. If that name already exists in the destination directory (same
  second, directory, and extension), the push fails and preserves previous data and
  `latest.<ext>`. **Nothing is ever pruned.** Non-versioned buckets overwrite a single
  `latest.<ext>`.
- **`byHost`** files data under the connecting host's subdirectory,
  `<path>/<host>/...`, keeping each host's destination directory (and versioned
  timestamps) separate.

Read-only (`ro`) buckets may omit `validator`. Writable (`rw`) buckets require an
`extension` and an explicit `validator` (`none`, `json`, `jsonl`, or `yaml`), which
runs server-side before data is published. Invalid pushes fail without publishing. If
`validator` is set on any bucket, including an `ro` bucket, an unknown or misspelled name
fails config decoding.

New storage files use `0666` and directories use `0777`, filtered through the
daemon's umask.

### Paths

There is one virtual filesystem and **the first path segment is the bucket**.
There is no `--bucket` flag:

```
pds pull metrics/.self/latest.yaml
pds ls   scripts
pds push metrics data.yaml
```

Bucket names, host names, and remote file names must be UTF-8.

Reserved virtual names:

| Name              | Where        | Meaning                                                        |
|-------------------|--------------|---------------------------------------------------------------|
| `.push`           | bucket root  | write-only push target (hidden from `ls`)                     |
| `.meta`           | bucket root  | read-only YAML describing the bucket                          |
| `.self`           | bucket root  | on `byHost` buckets, alias for the caller's own host dir      |
| `.pds/exec`       | top level    | alias for the configured `execBucket` (drives `pds exec`)     |

`.meta` looks like:

```yaml
mode: rw
versioned: true
byHost: true
extension: yaml     # rw buckets only
validator: yaml     # rw buckets only
```

### Host identity

Each authorized client public key maps to a **host name** in the server config. On a
`byHost` bucket the server files a push under that host automatically. A host cannot
push anywhere else. Reads are open: any authorized client may read any path.

### SSH keys

PDS uses ordinary OpenSSH public keys. RSA public keys use the `ssh-rsa` file label, and
RSA signatures require SHA-2. PDS disables DSA and RSA/SHA-1 signatures.

Supported SSH signature algorithms follow this preference order, highest first.

1. `ssh-mldsa87-p384`
2. `ssh-mldsa44-ed25519`
3. `ecdsa-sha2-nistp521`
4. `ecdsa-sha2-nistp384`
5. `ssh-ed25519`
6. `ecdsa-sha2-nistp256`
7. `rsa-sha2-512`
8. `rsa-sha2-256`

Discovered `id_*` private keys use this preference order. Larger RSA keys come first,
and filename breaks ties.

`pdsd` makes all usable host key types available. When multiple host keys share a type,
`pdsd` presents the first key in discovery order. During host key negotiation, `pds`
offers only algorithms represented by `trustedKeys` and checks the exact presented key.
An untrusted presented key stops the connection.

Explicit client `identities` keep configuration order. `pds` tries client identities on
the same SSH connection. Anonymous fallback uses a fresh connection under the same
endpoint deadline.

### Anonymous (read-only) access

Setting `allowAnonymous: true` on the server enables keyless read-only access via SSH
`none` authentication. Anonymous clients can read any bucket, cannot push, and have no
host identity or `.self` directory. `pdsd` ignores the SSH username. Authenticated
clients keep using their key and host identity. With `allowAnonymous` set,
`authorizedKeys` becomes optional, so a server can serve anonymous reads only.

`pds` sends `$USER` (defaulting to `pds`) for both keyed and keyless SSH connections.
It tries keys first and attempts keyless `none` authentication on the same endpoint only
when no usable discovered identities exist or the server explicitly rejects all offered
keys. An unusable explicitly configured key is a configuration error. Network or
protocol failures advance to the next endpoint without downgrading, and an untrusted
host key stops immediately. When `allowAnonymous` is enabled, third-party SSH clients
that probe `none` first (e.g. OpenSSH) can receive a read-only session before offering
their key.

### HTTP read access

Setting `httpListen` on the server starts a second listener (its own port; SSH is
untouched) that serves the same buckets **read-only over plain HTTP**, with `GET`/`HEAD`
only, no pushes, and no `.self`. Virtual and bucket directories return a JSON listing,
`<bucket>/.meta` returns the bucket's metadata, and regular files are served by the
default static file handler. This is the anonymous tier over a different transport, so
`httpListen` **requires `allowAnonymous: true`** (otherwise `pdsd` exits at startup).

```
curl http://pds.example.com:8080/scripts/hello.sh     # a file
curl http://pds.example.com:8080/scripts              # JSON directory listing
```

**Security:** HTTP has no host-key pinning and no client authentication, so enabling it
makes every bucket's contents publicly readable by anyone who can reach the port.
This is a deliberate, opt-in downgrade of the read-side guarantees. Writes and host
identity remain SSH-only. For authenticated/encrypted HTTP, front it with a reverse proxy (TLS is out of
scope). `pds endpoint --http` prints each configured `http://host:httpPort` URL in
endpoint order, or only the matching endpoint's URL when `PDS_ENDPOINT` is set
(matching equivalent IP spellings, requiring the same IPv6 zone).

## Configuration

Config is loaded systemd-style from vendor, system, and optional per-user tiers, lowest
to highest precedence:

```
/usr/lib/pds/<role>          (vendor/package defaults)
/etc/pds/<role>              (system administrator)
$XDG_CONFIG_HOME/pds/<role>  (optional per-user, default $HOME/.config)
```

where `<role>` is `client` (for `pds`) or `server` (for `pdsd`). When `XDG_CONFIG_HOME`
is nonempty, the per-user tier is `$XDG_CONFIG_HOME/pds/<role>`. When `XDG_CONFIG_HOME`
is unset or empty and `HOME` is nonempty, it is `$HOME/.config/pds/<role>`. When both
are unset or empty, the per-user tier is omitted. Within each tier, `config.yaml` is
applied first, then every `config.d/*.yaml` in lexical order (so drop-ins override the
tier's base). No tier file is required to exist, and the merged result must simply
contain everything required. Maps merge by key, lists are unioned, and scalars are
overridden by the higher tier. The client's ordered `endpoints` list is the exception: a
higher layer replaces it so that layer can choose a new primary. An optional
`--config FILE` is merged last, at the highest precedence. A missing explicit `--config`
file is an error.

Config files use standard YAML with camelCase keys and typed field values, merged under
the layer rules above. Each key entry in `trustedKeys` and `authorizedKeys` is one
ordinary OpenSSH public key, with an optional comment.

### `pds` client: `pds/client/config.yaml`

```yaml
endpoints:                       # attempted from first to last
  - host: pds-a.example.com      # name, IPv4, or IPv6 literal (e.g. ::1)
    sshPort: 2222
    httpPort: 8080               # optional; only for `pds endpoint --http`
  - host: pds-b.example.com
    sshPort: 2202
    httpPort: 8081
dialTimeout: 10s                 # optional, setup-only budget for each endpoint
trustedKeys:                     # pinned server host keys; any match is accepted
  - ssh-ed25519 AAAA... node1    #   (list every node in a cluster + old keys for rotation)
  - ssh-ed25519 AAAA... node2
identities:                      # optional; defaults to ~/.ssh/id_*
  - ~/.ssh/id_ed25519
```

The client tries endpoints sequentially and uses the first one that completes TCP, SSH
authentication, and SFTP setup. DNS/TCP failures, timeouts, interrupted SSH setup, and a
missing or broken SFTP subsystem advance to the next endpoint. An untrusted host key or
an exhausted authentication rejection is terminal: those prove a server was reached and
must not be hidden as an availability problem. If every endpoint is unavailable, the
final error identifies each address and its failure. `PDS_ENDPOINT=host:port` remains a
singular hard override and disables configured failover for that invocation.

`trustedKeys` remains a union across configuration layers and every accumulated key is
trusted for every endpoint. Replacing `endpoints` in a higher layer does not revoke keys
from a lower layer; remove a retired or compromised key from the layer that introduced it.

`dialTimeout` (default `10s`) bounds only endpoint setup (DNS, TCP, SSH handshake and
auth, and SFTP startup). Once connected, each SFTP request uses the client library's
default `10s` per-reply timeout rather than a total transfer timeout, and operation errors
are returned to the caller. Failover applies only while establishing the session.
Operations, especially `push`, are never replayed on another node after a failure or
ambiguous disconnect. If an upload's SFTP `CLOSE` reply is lost or times out, the server
may already have published the file. The client reports an unknown outcome, so check the
destination before retrying.

When `identities` is omitted and `HOME` is nonempty, `pds` discovers keys from
`~/.ssh/id_*`. When `HOME` is unset or empty, it skips key discovery and can still
authenticate anonymously if the server allows it. Explicit `identities` entries equal to
`~` or starting with `~/` require a nonempty `HOME` and expand against it. Entries like
`~other` are taken literally.

### `pdsd` server: `pds/server/config.yaml`

```yaml
sshListen: ":2222"               # ":port" (all), an IP literal, a hostname, or "iface:<name>:port"
httpListen: ":8080"              # optional; read-only HTTP on its own port (requires allowAnonymous)
execBucket: scripts              # optional; exposed as .pds/exec; must be a mode:ro bucket
allowAnonymous: false            # optional; allow keyless read-only clients
authorizedKeys:               # client public key -> host name
  - host: web01
    keys:
      - ssh-ed25519 AAAA...      # multiple keys per host allowed
  - host: web02
    keys: [ssh-ed25519 BBBB...]
buckets:
  scripts:
    path: /srv/pds/scripts
    mode: ro
  metrics:
    path: /data/metrics
    mode: rw
    versioned: true
    byHost: true
    extension: yaml
    validator: yaml              # yaml | json | jsonl | none
```

`sshListen` and `httpListen` accept four forms: `":2222"` (all interfaces), an IP
literal (`"127.0.0.1:2222"`, `"[::1]:2222"`), a hostname (`"host.example:2222"`),
or `"iface:<name>:<port>"` to track a network interface. Ports must be numeric unsigned
integers (`0`-`65535`), where an explicit `0` lets the OS assign an ephemeral port. A
hostless `":port"` binds dual-stack across IPv4 and IPv6 (falling back to IPv4 if IPv6
is unavailable), while an explicit IP literal (including `"0.0.0.0:2222"` and
`"[::]:2222"`) uses its native address family directly. The first three forms are
bound once and pdsd exits if the bind fails. The `iface:` form binds the named
interface's current addresses and keeps them in sync as addresses come and go
(e.g. a VPN like `tailscale0` coming up); link-local addresses are skipped. If the
interface has no usable address because it is missing, down, or not yet assigned at
startup, pdsd waits up to 60 seconds for one to appear, then exits. The explicit `iface:`
marker is required because an interface name can also be a valid hostname.
Tracking interface addresses requires the systemd unit to allow `AF_NETLINK` (the
shipped `packaging/systemd/pds@.service` already does).

Server host keys are read from `~/.ssh/id_*` by default (override with `--ssh-dir`).
When `HOME` is unset or empty, serving requires `--ssh-dir`. `pdsd` help and completions
still work. Passphrase-protected keys are skipped with a warning.

## Usage

```
pds [--config FILE] pull <path> [-o FILE]    # default: stdout
pds [--config FILE] ls   [path]              # default: root
pds [--config FILE] push <bucket> [FILE|-]   # default: stdin
pds [--config FILE] meta <bucket>
pds [--config FILE] exec <name> [args...]
pds [--config FILE] endpoint [--ssh|--http]  # print ordered SSH endpoints or configured HTTP URLs
```

Options use conventional `--long` and `-x` forms. Repeating an option keeps its last
value (for both `pds` and `pdsd`), while passing an empty value to `--config` (`-c`)
or `--output` (`-o`) is an error. `pds` accepts `--config` or `-c` before or after the
subcommand, such as `pds ls -c c.yaml` or `pds exec -c c.yaml collect`. Everything
after the `exec` script name is passed to the script untouched, including `--config`,
`-h`, and `--`. Use `pds help exec` for help with that command.

For `pull`, `-o` or `--output` selects a local file. `pds push bucket -` reads stdin;
`pds pull path -o -` writes a file named `-`. Use `--` to end option parsing before
positional arguments, such as `pds push -- bucket -upload`.

Running `pds` with no arguments prints help to stderr and exits `2`. Running `pdsd` with
no arguments starts the daemon. For both binaries, explicit help exits `0`, CLI usage
errors exit `2`, and ordinary command or runtime failures exit `1`.

`pds exec <name> [args...]` pulls `<name>` from the exec bucket, writes it to a temp
file with the execute bit set, and runs it with `argv[0]` = `<name>` and the given
arguments. It exits with the script's exit code, or `128 + signal` if the script is
terminated by a signal. `PDS_ENDPOINT` is exported with the endpoint that supplied the
script so it can re-invoke `pds` against the same node. This intentionally pins nested
commands rather than re-running configured failover. The file is assumed executable,
with no extra checks.

Example script-driven workflow:

```sh
#!/bin/sh
# fetched and run via: pds exec collect web01
config="$(pds pull configs/.self/latest.yaml)"   # PDS_ENDPOINT is already set
generate_metrics > /tmp/m.yaml
pds push metrics /tmp/m.yaml
```

### Shell completion

`pds` generates shell registration scripts backed by its dynamic completion engine.
Keep `pds` on `PATH` after installing them. Bucket names, paths, and `exec` script
names are fetched over SSH when completing a remote argument. Command and option
completion uses the local CLI definition.

```sh
source <(pds completion bash)        # bash, current shell
pds completion bash > /etc/bash_completion.d/pds   # system-wide

pds completion zsh > "${fpath[1]}/_pds"            # zsh (then restart the shell)
```

`pds completion --help` lists fish and powershell too.

## Building

Building requires Rust 1.89 or newer, Cargo, and a C compiler and linker for native
dependencies.

```sh
cargo build --release --locked
```

The binaries are `target/release/pds` and `target/release/pdsd`. `make build` builds
both release binaries and copies them to `bin/`.

Run Rust tests with `cargo test`. `make check` runs the full required checks,
including binary compatibility tests. The full check requires Rust's `rustfmt` and
`clippy` components and `cargo-deny`. Compatibility tests also require Python 3 and
OpenSSH's `ssh-keygen`; Go is not required.

To run the compatibility tests directly:

```sh
cargo build --locked
PDS_BIN=./target/debug/pds PDSD_BIN=./target/debug/pdsd python3 tests/compat.py
```

Optionally set `PDS_REFERENCE_BIN` and `PDSD_REFERENCE_BIN` to existing external
reference executables. Every supplied client runs against every supplied server,
including mixed pairs. Use `-k` to select tests, such as
`python3 tests/compat.py -k http`, with the same binary environment variables.

To build static Linux releases for both architectures, install Rust's
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` targets, Clang, a host C
toolchain and binutils, Bash, GNU tar, gzip, and coreutils. Run
`scripts/build-release.sh` with no arguments. It uses Rust's bundled `rust-lld` and
writes `dist/pds-linux-x86_64.tar.gz` and `dist/pds-linux-arm64.tar.gz`, each
containing `pds` and `pdsd`. `SOURCE_DATE_EPOCH` sets the archive timestamp and
defaults to `0`. To remap Cargo source paths, the script uses `CARGO_HOME` when
nonempty, falling back to `$HOME/.cargo` when `HOME` is nonempty. It requires at least
one of `CARGO_HOME` or `HOME` to be nonempty.

## Security notes

- Clients pin server host keys; an untrusted host key aborts the connection.
- Client failover handles unavailable endpoints only. It never bypasses an untrusted
  host key or a server that rejects both configured and anonymous authentication.
- By default every connection requires an authorized client key; reads and pushes both
  require it. Enabling `allowAnonymous` opens reads to keyless clients. Anonymous
  connections cannot push and have no host identity.
- `httpListen` exposes reads over unauthenticated plain HTTP (no host-key pinning); it is
  read-only and requires `allowAnonymous`. Treat it as making bucket contents public.
- PDS follows operator-created symlinks for reads and upload directories, including
  targets outside a bucket.
- A pushed file's extension is dictated by the bucket, never the client.
- Pushes are written to a temp file, validated, and atomically placed (without
  overwriting an existing versioned file), so a partial, invalid, or colliding upload is
  never published and leaves previous data and `latest` intact. Validation and placement
  are serialized so concurrent pushes can't multiply validation memory or race during
  placement.
- Pushes are capped at 5 MiB. PDS is for small files. Validators read from the temp
  file: `json` requires one document and `jsonl` requires one record per nonblank line,
  both using the same standard `serde_json` number, UTF-8, and nesting validation;
  `yaml` decodes per document.
- `byHost` push isolation is inherent: the host comes from the auth key and only
  `.push` is writable.
