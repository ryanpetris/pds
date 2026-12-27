use super::*;
use russh::keys::Algorithm;
use russh::{Channel, ChannelId, server};
use russh_sftp::protocol::{Data, Handle as FileHandle, Name, Status, Version};
use russh_sftp::server::StatusReply;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::TcpListener;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

fn private_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

fn endpoint(address: &str) -> config::ClientEndpoint {
    let (host, port) = address.rsplit_once(':').unwrap();
    config::ClientEndpoint {
        host: norm_host(host).into(),
        ssh_port: port.parse().unwrap(),
        http_port: 0,
    }
}

fn cfg(servers: &[&TestServer]) -> config::Client {
    config::Client {
        endpoints: servers
            .iter()
            .map(|server| endpoint(&server.address))
            .collect(),
        identities: vec![
            servers[0]
                .key_dir
                .path()
                .join("identity")
                .to_str()
                .unwrap()
                .into(),
        ],
        trusted_keys: servers
            .iter()
            .map(|server| server.key.public_key().to_openssh().unwrap())
            .collect(),
        dial_timeout: Some(Duration::from_secs(2)),
    }
}

fn write_key(path: &std::path::Path, key: &PrivateKey) {
    fs::write(
        path,
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
}

#[test]
fn endpoint_resolution_validates_only_requested_addresses() {
    let config = config::Client {
        endpoints: vec![
            config::ClientEndpoint {
                host: "PDS.example".into(),
                ssh_port: 2222,
                http_port: 8080,
            },
            config::ClientEndpoint {
                host: "::1".into(),
                ssh_port: 2200,
                http_port: 0,
            },
            config::ClientEndpoint {
                host: " [2001:db8::1] ".into(),
                ssh_port: 2022,
                http_port: 8081,
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        resolve_endpoints_with_override(&config, "").unwrap(),
        ["PDS.example:2222", "[::1]:2200", "[2001:db8::1]:2022"]
    );
    assert_eq!(
        resolve_http_urls_with_override(&config, "").unwrap(),
        ["http://PDS.example:8080", "http://[2001:db8::1]:8081"]
    );
    assert_eq!(
        resolve_endpoints_with_override(&config, "other:22").unwrap(),
        ["other:22"]
    );
    assert_eq!(
        resolve_http_urls_with_override(&config, "pds.EXAMPLE:02222").unwrap(),
        ["http://PDS.example:8080"]
    );
    assert_eq!(
        resolve_http_urls_with_override(&config, "[2001:0db8:0:0:0:0:0:1]:2022").unwrap(),
        ["http://[2001:db8::1]:8081"]
    );
    assert!(resolve_http_urls_with_override(&config, "[::1]:2200").is_err());
    assert!(resolve_http_urls_with_override(&config, "other:22").is_err());
    for endpoints in [
        vec![],
        vec![config::ClientEndpoint::default()],
        vec![config::ClientEndpoint {
            host: "host".into(),
            ssh_port: 65536,
            http_port: -1,
        }],
    ] {
        let cfg = config::Client {
            endpoints,
            ..Default::default()
        };
        assert!(resolve_endpoints_with_override(&cfg, "").is_err());
        assert!(resolve_http_urls_with_override(&cfg, "").is_err());
    }
    let http_only = config::Client {
        endpoints: vec![config::ClientEndpoint {
            host: "::1".into(),
            http_port: 80,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        resolve_http_urls_with_override(&http_only, "").unwrap(),
        ["http://[::1]:80"]
    );
    assert!(resolve_http_urls_with_override(&http_only, "[::1]:0").is_err());
    for (input, expected) in [
        ("", "/"),
        ("a/../b//./x", "/b/x"),
        ("../../x", "/x"),
        ("/a/b/", "/a/b"),
    ] {
        assert_eq!(remote_path(&[input]), expected);
    }
    assert_eq!(
        remote_path(&["/bucket/../raw", config::NAME_PUSH]),
        "/raw/.push"
    );
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Good,
    RejectSubsystem,
    StallSubsystem,
    StallInit,
    DropAuth,
    RejectAuth,
    PartialAuth,
    NoAuthMethods,
    DropOpen,
    StallOpen,
    StallClose,
    RejectClose,
    RejectWrite,
    SlowFallback,
}

#[derive(Debug, PartialEq)]
enum AuthAttempt {
    Key(String, russh::keys::ssh_key::public::KeyData),
    None(String),
}

struct State {
    mode: Mode,
    accepts: AtomicUsize,
    closed: AtomicUsize,
    opens: Mutex<Vec<String>>,
    closes: AtomicUsize,
    writes: Mutex<Vec<(u64, Vec<u8>)>>,
    auth: Mutex<Vec<AuthAttempt>>,
    accepted_key: russh::keys::PublicKey,
    anonymous: bool,
}

struct TestServer {
    address: String,
    key: PrivateKey,
    state: Arc<State>,
    key_dir: tempfile::TempDir,
    _runtime: Runtime,
}

impl TestServer {
    fn new(mode: Mode, accepted_key: Option<russh::keys::PublicKey>) -> Self {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let key = private_key();
        let key_dir = tempfile::tempdir().unwrap();
        write_key(&key_dir.path().join("identity"), &key);
        let anonymous = accepted_key.is_none();
        let accepted_key = accepted_key.unwrap_or_else(|| key.public_key().clone());
        let state = Arc::new(State {
            mode,
            accepts: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            opens: Mutex::new(Vec::new()),
            closes: AtomicUsize::new(0),
            writes: Mutex::new(Vec::new()),
            auth: Mutex::new(Vec::new()),
            accepted_key,
            anonymous,
        });
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server_cfg = Arc::new(server::Config {
            keys: vec![key.clone()],
            // Keep handshake cost below the short endpoint deadline.
            preferred: russh::Preferred {
                kex: Cow::Borrowed(&[russh::kex::CURVE25519]),
                ..Default::default()
            },
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..Default::default()
        });
        let state_clone = state.clone();
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                state_clone.accepts.fetch_add(1, Ordering::SeqCst);
                let cfg = server_cfg.clone();
                let state = state_clone.clone();
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(
                        cfg,
                        stream,
                        Ssh {
                            channels: HashMap::new(),
                            state: state.clone(),
                        },
                    )
                    .await
                    {
                        let _ = session.await;
                    }
                    state.closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            address,
            key,
            state,
            key_dir,
            _runtime: runtime,
        }
    }
}

struct Ssh {
    channels: HashMap<ChannelId, Channel<server::Msg>>,
    state: Arc<State>,
}

impl server::Handler for Ssh {
    type Error = russh::Error;
    async fn auth_none(&mut self, user: &str) -> Result<server::Auth, Self::Error> {
        self.state
            .auth
            .lock()
            .unwrap()
            .push(AuthAttempt::None(user.into()));
        if self.state.mode == Mode::SlowFallback {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        Ok(
            if self.state.mode != Mode::RejectAuth && self.state.anonymous {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.state.auth.lock().unwrap().push(AuthAttempt::Key(
            user.into(),
            key.public_key.key_data().clone(),
        ));
        if self.state.mode == Mode::DropAuth {
            return Err(russh::Error::Disconnect);
        }
        if self.state.mode == Mode::PartialAuth {
            return Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: true,
            });
        }
        if self.state.mode == Mode::NoAuthMethods {
            return Ok(server::Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::empty()),
                partial_success: false,
            });
        }
        if self.state.mode == Mode::SlowFallback {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        Ok(
            if !matches!(self.state.mode, Mode::RejectAuth | Mode::SlowFallback)
                && self.state.accepted_key.key_data() == key.public_key.key_data()
            {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }
    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.state.mode == Mode::SlowFallback {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        match self.state.mode {
            Mode::RejectSubsystem => session.channel_failure(id)?,
            Mode::StallSubsystem => {}
            _ => {
                session.channel_success(id)?;
                let stream = self.channels.remove(&id).unwrap().into_stream();
                russh_sftp::server::run(
                    stream,
                    Sftp {
                        state: self.state.clone(),
                        batch: 0,
                        ssh: session.handle(),
                    },
                )
                .await;
            }
        }
        Ok(())
    }
}

struct Sftp {
    state: Arc<State>,
    batch: u32,
    ssh: server::Handle,
}

impl Sftp {
    async fn wait_for_open(&self) {
        if self.state.mode == Mode::StallOpen {
            tokio::time::sleep(Duration::from_secs(
                SftpConfig::default().request_timeout_secs + 3,
            ))
            .await;
        }
    }
}

const FILE_HANDLE: &[u8] = b"file\0\xff";
const DIR_HANDLE: &[u8] = b"dir\0\xfe";

fn status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

impl russh_sftp::server::Handler for Sftp {
    type Error = StatusReply;
    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported.into()
    }
    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, Self::Error> {
        if self.state.mode == Mode::StallInit {
            std::future::pending::<()>().await;
        }
        Ok(Version::new())
    }
    async fn open(
        &mut self,
        id: u32,
        filename: String,
        _: OpenFlags,
        _: FileAttributes,
    ) -> Result<FileHandle, Self::Error> {
        self.state.opens.lock().unwrap().push(filename);
        self.wait_for_open().await;
        if self.state.mode == Mode::DropOpen {
            self.ssh
                .disconnect(
                    Disconnect::ByApplication,
                    "operation disconnect".into(),
                    "".into(),
                )
                .await
                .unwrap();
            return Err(StatusCode::NoConnection.into());
        }
        Ok(FileHandle {
            id,
            handle: FILE_HANDLE.into(),
        })
    }
    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        _: u32,
    ) -> Result<Data, Self::Error> {
        assert_eq!(handle.as_bytes(), FILE_HANDLE);
        if offset == 0 {
            Ok(Data {
                id,
                data: b"data".to_vec(),
            })
        } else {
            Err(StatusCode::Eof.into())
        }
    }
    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        assert_eq!(handle.as_bytes(), FILE_HANDLE);
        if self.state.mode == Mode::RejectWrite {
            return Err(StatusCode::Failure.with_message("write failed"));
        }
        self.state.writes.lock().unwrap().push((offset, data));
        Ok(status(id))
    }
    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        assert!([FILE_HANDLE, DIR_HANDLE].contains(&handle.as_bytes()));
        self.state.closes.fetch_add(1, Ordering::SeqCst);
        if self.state.mode == Mode::StallClose {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        if self.state.mode == Mode::RejectClose {
            return Err(StatusCode::Failure.with_message("validation rejected"));
        }
        Ok(status(id))
    }
    async fn opendir(&mut self, id: u32, _: String) -> Result<FileHandle, Self::Error> {
        self.wait_for_open().await;
        self.batch = 0;
        Ok(FileHandle {
            id,
            handle: DIR_HANDLE.into(),
        })
    }
    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        assert_eq!(handle.as_bytes(), DIR_HANDLE);
        self.batch += 1;
        let filename = match self.batch {
            1 => "first",
            2 => "second",
            _ => return Err(StatusCode::Eof.into()),
        };
        Ok(Name {
            id,
            files: vec![russh_sftp::protocol::File {
                filename: filename.into(),
                longname: String::new(),
                attrs: FileAttributes::empty(),
            }],
        })
    }
}

fn wait_until(check: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !check() {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture did not complete"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn dial_resolves_hostname() {
    let server = TestServer::new(Mode::Good, None);
    let mut config = cfg(&[&server]);
    config.endpoints[0].host = "localhost".into();
    Client::dial(&config).unwrap().close().unwrap();
    assert_eq!(server.state.accepts.load(Ordering::SeqCst), 1);
    assert!(matches!(
        &server.state.auth.lock().unwrap()[..],
        [AuthAttempt::Key(..)]
    ));
}

#[test]
fn startup_failures_fail_over_and_timeout_closes_socket() {
    let healthy = TestServer::new(Mode::Good, None);
    for mode in [
        Mode::RejectSubsystem,
        Mode::StallSubsystem,
        Mode::StallInit,
        Mode::DropAuth,
        Mode::SlowFallback,
    ] {
        let first = TestServer::new(mode, None);
        let mut config = cfg(&[&first, &healthy]);
        // SlowFallback fits separate connection budgets, but not one shared deadline.
        config.dial_timeout = Some(Duration::from_secs(1));
        let started = std::time::Instant::now();
        let client = Client::dial(&config).unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        if matches!(
            mode,
            Mode::StallSubsystem | Mode::StallInit | Mode::SlowFallback
        ) {
            assert!(started.elapsed() >= Duration::from_secs(1));
        }
        assert_eq!(client.endpoint(), healthy.address);
        if mode == Mode::SlowFallback {
            assert_eq!(first.state.accepts.load(Ordering::SeqCst), 2);
        }
        if mode == Mode::DropAuth {
            assert_eq!(first.state.accepts.load(Ordering::SeqCst), 1);
            assert!(matches!(
                &first.state.auth.lock().unwrap()[..],
                [AuthAttempt::Key(..)]
            ));
        }
        client.close().unwrap();
        wait_until(|| {
            first.state.closed.load(Ordering::SeqCst) == first.state.accepts.load(Ordering::SeqCst)
        });
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let ended = Arc::new(AtomicBool::new(false));
    let ended_clone = ended.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut bytes = Vec::new();
        assert!(stream.read_to_end(&mut bytes).is_ok());
        ended_clone.store(true, Ordering::SeqCst);
    });
    let mut config = cfg(&[&healthy]);
    config.endpoints.insert(0, endpoint(&address));
    config.dial_timeout = Some(Duration::from_secs(1));
    let started = std::time::Instant::now();
    let client = Client::dial(&config).unwrap();
    assert_eq!(client.endpoint(), healthy.address);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(started.elapsed() >= Duration::from_secs(1));
    wait_until(|| ended.load(Ordering::SeqCst));
    server.join().unwrap();
}

#[test]
fn trust_and_authentication_failures_are_terminal() {
    let healthy = TestServer::new(Mode::Good, None);
    let first = TestServer::new(Mode::Good, None);
    let mut config = cfg(&[&first, &healthy]);
    config.trusted_keys.remove(0);
    let error = Client::dial(&config).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("untrusted server host key SHA256:"),
        "{error:#}"
    );
    assert_eq!(healthy.state.accepts.load(Ordering::SeqCst), 0);
    assert_eq!(first.state.accepts.load(Ordering::SeqCst), 1);
    assert!(first.state.auth.lock().unwrap().is_empty());
    let first = TestServer::new(Mode::RejectAuth, None);
    let error = Client::dial(&cfg(&[&first, &healthy])).err().unwrap();
    assert!(error.is::<AuthenticationRejected>(), "{error:#}");
    assert_eq!(healthy.state.accepts.load(Ordering::SeqCst), 0);
    let bad = private_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    write_key(&path, &bad);
    let mut config = cfg(&[&first, &healthy]);
    config.identities = vec![path.to_str().unwrap().into()];
    assert!(
        Client::dial(&config)
            .err()
            .unwrap()
            .is::<AuthenticationRejected>()
    );
    assert_eq!(healthy.state.accepts.load(Ordering::SeqCst), 0);
    assert_eq!(first.state.accepts.load(Ordering::SeqCst), 4);
}

#[test]
fn anonymous_fallback_requires_explicit_rejection_of_every_key() {
    let healthy = TestServer::new(Mode::Good, None);
    for mode in [Mode::PartialAuth, Mode::NoAuthMethods] {
        let first = TestServer::new(mode, None);
        let mut config = cfg(&[&first, &healthy]);
        config.identities.push(config.identities[0].clone());
        let error = Client::dial(&config).err().unwrap();
        let rejected = error.downcast_ref::<AuthenticationRejected>().unwrap();
        assert!(matches!(
            (mode, rejected),
            (Mode::PartialAuth, AuthenticationRejected::PartialSuccess)
                | (
                    Mode::NoAuthMethods,
                    AuthenticationRejected::NoRemainingMethods
                )
        ));
        assert_eq!(first.state.accepts.load(Ordering::SeqCst), 1);
        assert!(matches!(
            &first.state.auth.lock().unwrap()[..],
            [AuthAttempt::Key(..)]
        ));
        assert_eq!(healthy.state.accepts.load(Ordering::SeqCst), 0);
    }
    let first = TestServer::new(Mode::NoAuthMethods, None);
    Client::dial(&cfg(&[&first])).unwrap().close().unwrap();
    assert_eq!(first.state.accepts.load(Ordering::SeqCst), 2);
    assert!(matches!(
        &first.state.auth.lock().unwrap()[..],
        [AuthAttempt::Key(..), AuthAttempt::None(_)]
    ));
}

#[test]
fn identities_and_fresh_anonymous_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let bad = private_key();
    let good = private_key();
    for (name, key) in [("bad", &bad), ("good", &good)] {
        write_key(&dir.path().join(name), key);
    }
    let username = env::var("USER")
        .ok()
        .filter(|user| !user.is_empty())
        .unwrap_or_else(|| "pds".into());
    let key_attempt =
        |key: &PrivateKey| AuthAttempt::Key(username.clone(), key.public_key().key_data().clone());
    let server = TestServer::new(Mode::Good, Some(good.public_key().clone()));
    let mut config = cfg(&[&server]);
    config.identities = vec![
        dir.path().join("bad").to_str().unwrap().into(),
        dir.path().join("good").to_str().unwrap().into(),
    ];
    Client::dial(&config).unwrap().close().unwrap();
    assert_eq!(server.state.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        *server.state.auth.lock().unwrap(),
        [key_attempt(&bad), key_attempt(&good)]
    );
    let server = TestServer::new(Mode::Good, None);
    let mut config = cfg(&[&server]);
    config.identities = vec![dir.path().join("bad").to_str().unwrap().into()];
    Client::dial(&config).unwrap().close().unwrap();
    assert_eq!(server.state.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(
        *server.state.auth.lock().unwrap(),
        [key_attempt(&bad), AuthAttempt::None(username)]
    );
    config.identities = vec![dir.path().join("missing").to_str().unwrap().into()];
    assert!(format!("{:#}", Client::dial(&config).err().unwrap()).contains("identity"));
    fs::write(dir.path().join("invalid"), b"invalid").unwrap();
    assert!(load_identities(&[dir.path().join("invalid").to_str().unwrap().into()]).is_err());
    let encrypted = good.encrypt(&mut rand::rng(), "secret").unwrap();
    write_key(&dir.path().join("encrypted"), &encrypted);
    assert!(load_identities(&[dir.path().join("encrypted").to_str().unwrap().into()]).is_err());
    let mut pkcs8 = Vec::new();
    russh::keys::encode_pkcs8_pem(&good, &mut pkcs8).unwrap();
    fs::write(dir.path().join("pkcs8"), pkcs8).unwrap();
    assert_eq!(
        load_identities(&[dir.path().join("pkcs8").to_str().unwrap().into()]).unwrap()[0]
            .public_key(),
        good.public_key()
    );
}

#[test]
fn operations_stream_in_order_report_close_errors_and_never_replay() {
    let first = TestServer::new(Mode::Good, None);
    let backup = TestServer::new(Mode::Good, None);
    let client = Client::dial(&cfg(&[&first, &backup])).unwrap();
    let mut data = Vec::new();
    client.pull("a/../b", &mut data).unwrap();
    assert_eq!(data, b"data");
    assert_eq!(*first.state.opens.lock().unwrap(), ["/b"]);
    assert_eq!(
        client
            .read_dir("/")
            .unwrap()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    let input: Vec<_> = (0..100_000).map(|i| i as u8).collect();
    client.push("raw", &mut input.as_slice()).unwrap();
    let writes = first.state.writes.lock().unwrap();
    let mut offset = 0;
    let mut actual = Vec::new();
    for (at, data) in writes.iter() {
        assert_eq!(*at, offset);
        offset += data.len() as u64;
        actual.extend_from_slice(data);
    }
    assert_eq!(actual, input);
    assert_eq!(backup.state.accepts.load(Ordering::SeqCst), 0);
    drop(writes);
    client.close().unwrap();
    let first = TestServer::new(Mode::RejectClose, None);
    let client = Client::dial(&cfg(&[&first, &backup])).unwrap();
    let error = client.read_dir("/").unwrap_err();
    assert!(
        format!("{error:#}").contains("validation rejected"),
        "{error:#}"
    );
    let error = client.push("raw", &mut &b"data"[..]).unwrap_err();
    assert_eq!(error.to_string(), "Failure: validation rejected");
    assert_eq!(first.state.closes.load(Ordering::SeqCst), 2);
    assert_eq!(backup.state.accepts.load(Ordering::SeqCst), 0);
    let first = TestServer::new(Mode::DropOpen, None);
    let client = Client::dial(&cfg(&[&first, &backup])).unwrap();
    assert!(client.pull("file", &mut Vec::new()).is_err());
    assert_eq!(first.state.opens.lock().unwrap().len(), 1);
    assert_eq!(backup.state.accepts.load(Ordering::SeqCst), 0);
}

#[test]
fn established_session_times_out_a_stalled_request_without_failover() {
    let first = TestServer::new(Mode::StallOpen, None);
    let backup = TestServer::new(Mode::Good, None);
    let client = Client::dial(&cfg(&[&first, &backup])).unwrap();
    let error = client.pull("file", &mut Vec::new()).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<SftpError>(),
        Some(SftpError::Timeout)
    ));
    wait_until(|| first.state.closed.load(Ordering::SeqCst) == 1);
    assert!(client.read_dir("/").is_err());
    assert_eq!(backup.state.accepts.load(Ordering::SeqCst), 0);
}

#[test]
fn push_and_list_disconnect_when_the_handle_reply_times_out() {
    let backup = TestServer::new(Mode::Good, None);
    for push in [true, false] {
        let first = TestServer::new(Mode::StallOpen, None);
        let client = Client::dial(&cfg(&[&first, &backup])).unwrap();
        client.connection.sftp.set_timeout(1);
        let error = if push {
            client.push("raw", &mut &b"data"[..]).unwrap_err()
        } else {
            client.read_dir("/").unwrap_err()
        };
        assert!(matches!(
            error.downcast_ref::<SftpError>(),
            Some(SftpError::Timeout)
        ));
        wait_until(|| first.state.closed.load(Ordering::SeqCst) == 1);
        assert!(client.read_dir("/").is_err());
        assert_eq!(first.state.closes.load(Ordering::SeqCst), 0);
    }
    assert_eq!(backup.state.accepts.load(Ordering::SeqCst), 0);
}

#[test]
fn timed_out_upload_close_reports_unknown_commit_without_replay() {
    let first = TestServer::new(Mode::StallClose, None);
    let backup = TestServer::new(Mode::Good, None);
    let client = Client::dial(&cfg(&[&first, &backup])).unwrap();
    client.connection.sftp.set_timeout(1);
    let error = client.push("raw", &mut &b"data"[..]).unwrap_err();
    assert!(error.to_string().contains("may have committed"));
    assert!(matches!(
        error.downcast_ref::<SftpError>(),
        Some(SftpError::Timeout)
    ));
    wait_until(|| first.state.closed.load(Ordering::SeqCst) == 1);
    assert_eq!(first.state.closes.load(Ordering::SeqCst), 1);
    assert_eq!(*first.state.writes.lock().unwrap(), [(0, b"data".to_vec())]);
    assert_eq!(backup.state.accepts.load(Ordering::SeqCst), 0);
}

struct BrokenInput(bool);
impl Read for BrokenInput {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.0 {
            return Err(io::Error::other("input failed"));
        }
        self.0 = true;
        buffer[..4].copy_from_slice(b"part");
        Ok(4)
    }
}

#[test]
fn upload_io_errors_end_session_without_close() {
    let server = TestServer::new(Mode::Good, None);
    let client = Client::dial(&cfg(&[&server])).unwrap();
    assert!(
        client
            .push("raw", &mut BrokenInput(false))
            .unwrap_err()
            .to_string()
            .contains("input failed")
    );
    wait_until(|| server.state.closed.load(Ordering::SeqCst) == 1);
    assert_eq!(server.state.closes.load(Ordering::SeqCst), 0);
    assert_eq!(
        *server.state.writes.lock().unwrap(),
        [(0, b"part".to_vec())]
    );
    let server = TestServer::new(Mode::RejectWrite, None);
    let client = Client::dial(&cfg(&[&server])).unwrap();
    assert!(client.push("raw", &mut &b"part"[..]).is_err());
    wait_until(|| server.state.closed.load(Ordering::SeqCst) == 1);
    assert_eq!(server.state.closes.load(Ordering::SeqCst), 0);
}

struct NativeServer {
    root: tempfile::TempDir,
    stop: CancellationToken,
    thread: Option<thread::JoinHandle<()>>,
    config: config::Client,
}

impl Drop for NativeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl NativeServer {
    fn shutdown(&mut self) {
        self.stop.cancel();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }

    fn start() -> Self {
        Self::with_keys(private_key(), private_key())
    }

    fn with_keys(host: PrivateKey, identity: PrivateKey) -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        for name in ["scripts", "raw", "json", "hosts", "versioned"] {
            fs::create_dir_all(path.join(name)).unwrap();
        }
        write_key(&path.join("identity"), &identity);
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = serde_json::from_value(serde_json::json!({
            "sshListen": address, "allowAnonymous": true, "execBucket": "scripts",
            "authorizedKeys": [{"host": "node-a", "keys": [format!("{} comment", identity.public_key().to_openssh().unwrap())]}],
            "buckets": {
                "scripts": {"path": path.join("scripts")},
                "raw": {"path": path.join("raw"), "mode": "rw", "extension": "bin", "validator": "none"},
                "json": {"path": path.join("json"), "mode": "rw", "extension": "json", "validator": "json"},
                "hosts": {"path": path.join("hosts"), "mode": "rw", "extension": "bin", "validator": "none", "byHost": true},
                "versioned": {"path": path.join("versioned"), "mode": "rw", "extension": "bin", "validator": "none", "versioned": true}
            }
        }))
        .unwrap();
        let server = crate::server::Server::new(config, vec![host.clone()]).unwrap();
        let stop = CancellationToken::new();
        let server_stop = stop.clone();
        let thread = thread::spawn(move || {
            runtime.block_on(async {
                let task = tokio::spawn(server.serve(listener, server_stop.clone()));
                server_stop.cancelled().await;
                tokio::time::timeout(Duration::from_secs(3), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            });
        });
        let config = config::Client {
            endpoints: vec![endpoint(&address)],
            trusted_keys: vec![format!(
                "{} comment",
                host.public_key().to_openssh().unwrap()
            )],
            identities: vec![path.join("identity").to_str().unwrap().into()],
            dial_timeout: Some(Duration::from_secs(2)),
        };
        Self {
            root,
            stop,
            thread: Some(thread),
            config,
        }
    }
}

#[test]
fn hybrid_host_and_identity_keys() {
    for algorithm in [Algorithm::MlDsa44Ed25519, Algorithm::MlDsa87P384] {
        let host = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
        let identity = PrivateKey::random(&mut rand::rng(), algorithm).unwrap();
        let server = NativeServer::with_keys(host, identity);
        let client = Client::dial(&server.config).unwrap();
        client.push("raw", &mut &b"authenticated"[..]).unwrap();
    }
}

#[test]
fn native_server_streaming_metadata_exec_and_validation() {
    let mut server = NativeServer::start();
    let root = server.root.path().to_owned();
    let data: Vec<_> = (0..120_000).map(|i| i as u8).collect();
    fs::write(root.join("scripts/bytes"), &data).unwrap();
    fs::write(root.join("scripts/check.sh"), b"#!/bin/sh\nout=$1\nshift\nprintf '%s\\n' \"${0##*/}\" \"$0\" \"$PDS_ENDPOINT\" \"$PWD\" > \"$out\"\nprintf '%s\\000' \"$@\" >> \"$out\"\nexit 23\n").unwrap();
    fs::write(
        root.join("scripts/signal.sh"),
        b"#!/bin/sh\nkill -TERM $$\n",
    )
    .unwrap();
    fs::create_dir(root.join("scripts/nested")).unwrap();
    let client = Client::dial(&server.config).unwrap();
    let mut pulled = Vec::new();
    client
        .pull("scripts//nested/../bytes", &mut pulled)
        .unwrap();
    assert_eq!(pulled, data);
    let entries = client.read_dir("scripts").unwrap();
    assert!(entries.contains(&DirEntry {
        name: "nested".into(),
        is_dir: true
    }));
    assert!(entries.contains(&DirEntry {
        name: "bytes".into(),
        is_dir: false
    }));
    let entries = client.read_dir("").unwrap();
    assert!(entries.contains(&DirEntry {
        name: ".pds".into(),
        is_dir: true
    }));
    let mut meta = Vec::new();
    client.meta("hosts", &mut meta).unwrap();
    let meta: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&meta).unwrap();
    assert_eq!(meta["byHost"].as_bool(), Some(true));
    client.push("raw", &mut data.as_slice()).unwrap();
    assert_eq!(fs::read(root.join("raw/latest.bin")).unwrap(), data);
    client.push("hosts", &mut &b"node bytes"[..]).unwrap();
    let mut pulled = Vec::new();
    client.pull("hosts/.self/latest.bin", &mut pulled).unwrap();
    assert_eq!(pulled, b"node bytes");
    let valid = b"{\"value\":1}\n";
    client.push("json", &mut &valid[..]).unwrap();
    assert_eq!(fs::read(root.join("json/latest.json")).unwrap(), valid);
    let error = client.push("json", &mut &b"invalid json"[..]).unwrap_err();
    assert!(format!("{error:#}").contains("invalid json"));
    assert_eq!(fs::read(root.join("json/latest.json")).unwrap(), valid);
    assert!(
        client
            .push("raw", &mut io::repeat(b'x').take(5 * 1024 * 1024 + 1))
            .is_err()
    );
    // A failed write ends this session, so reconnect for the remaining operations.
    let client = Client::dial(&server.config).unwrap();
    let output = root.join("exec-output");
    let args = vec![
        output.as_os_str().to_owned(),
        "--".into(),
        "--option=value".into(),
        OsString::from_vec(vec![b'a', 0xff]),
    ];
    assert_eq!(client.exec("check.sh", &args).unwrap(), 23);
    let output = fs::read(output).unwrap();
    let mut fields = output.splitn(5, |byte| *byte == b'\n');
    assert_eq!(fields.next().unwrap(), b"check.sh");
    let script_path = PathBuf::from(OsString::from_vec(fields.next().unwrap().to_vec()));
    assert_eq!(fields.next().unwrap(), client.endpoint().as_bytes());
    assert_eq!(
        fields.next().unwrap(),
        env::current_dir().unwrap().as_os_str().as_encoded_bytes()
    );
    assert_eq!(fields.next().unwrap(), b"--\0--option=value\0a\xff\0");
    assert!(!script_path.parent().unwrap().exists());
    assert_eq!(client.exec("signal.sh", &[]).unwrap(), 128 + libc::SIGTERM);
    assert!(client.exec("missing", &[]).is_err());
    client.close().unwrap();

    let files = |bucket: &str| {
        fs::read_dir(root.join(bucket))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>()
    };
    let client = Client::dial(&server.config).unwrap();
    client.push("versioned", &mut data.as_slice()).unwrap();
    client.close().unwrap();
    let latest = fs::read_link(root.join("versioned/latest.bin")).unwrap();
    let before = [BTreeSet::from(["latest.bin".into()]), files("versioned")];
    for (bucket, expected) in ["raw", "versioned"].into_iter().zip(before) {
        let client = Client::dial(&server.config).unwrap();
        let error = client.push(bucket, &mut BrokenInput(false)).unwrap_err();
        assert!(error.to_string().contains("input failed"), "{error:#}");
        wait_until(|| files(bucket) == expected);
        assert_eq!(
            fs::read(root.join(bucket).join("latest.bin")).unwrap(),
            data
        );
    }
    assert_eq!(
        fs::read_link(root.join("versioned/latest.bin")).unwrap(),
        latest
    );
    server.shutdown();
}

#[test]
fn all_unavailable_endpoints_report_every_address() {
    let trusted = TestServer::new(Mode::Good, None);
    let one = TcpListener::bind("127.0.0.1:0").unwrap();
    let two = TcpListener::bind("127.0.0.1:0").unwrap();
    let addresses = [
        one.local_addr().unwrap().to_string(),
        two.local_addr().unwrap().to_string(),
    ];
    drop((one, two));
    let mut config = cfg(&[&trusted]);
    config.endpoints = addresses.iter().map(|address| endpoint(address)).collect();
    let error = format!("{:#}", Client::dial(&config).err().unwrap());
    for expected in [
        "unable to contact any configured endpoint",
        &addresses[0],
        &addresses[1],
    ] {
        assert!(error.contains(expected), "{error}");
    }
    assert_eq!(trusted.state.accepts.load(Ordering::SeqCst), 0);
}
