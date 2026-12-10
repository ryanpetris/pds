use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use crate::paths;
use crate::validate::Validator;

pub const NAME_SELF: &str = ".self";
pub const NAME_META: &str = ".meta";
pub const NAME_PUSH: &str = ".push";
pub const NAME_PDS: &str = ".pds";
pub const NAME_EXEC: &str = "exec";
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientEndpoint {
    pub host: String,
    pub ssh_port: i64,
    pub http_port: i64,
}

impl ClientEndpoint {
    pub(crate) fn ssh_port(&self) -> Result<u16> {
        u16::try_from(self.ssh_port)
            .ok()
            .filter(|&port| port != 0)
            .context("sshPort must be between 1 and 65535")
    }

    pub(crate) fn http_port(&self) -> Result<Option<u16>> {
        let port = u16::try_from(self.http_port)
            .ok()
            .context("httpPort must be 0 or between 1 and 65535")?;
        Ok((port != 0).then_some(port))
    }

    pub(crate) fn matches_ssh_override(&self, override_: &str) -> bool {
        let Ok((host, port)) = split_host_port(override_) else {
            return false;
        };
        let Some(port) = decimal_port(port).filter(|&port| port != 0) else {
            return false;
        };
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return false;
        }
        if override_.starts_with('[') {
            let (address, zone) = host
                .split_once('%')
                .map_or((host, None), |(address, zone)| (address, Some(zone)));
            if address.parse::<Ipv6Addr>().is_err() || zone == Some("") {
                return false;
            }
        } else if host.contains(['%', '/', '\\', '@', '?', '#']) {
            return false;
        }
        normalized_ssh_endpoint(host, i64::from(port)) == normalized_client_ssh_endpoint(self)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Client {
    pub endpoints: Vec<ClientEndpoint>,
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::optional")]
    pub dial_timeout: Option<Duration>,
    pub trusted_keys: Vec<String>,
    pub identities: Vec<String>,
}

impl Client {
    pub fn effective_dial_timeout(&self) -> Duration {
        self.dial_timeout.unwrap_or(DEFAULT_DIAL_TIMEOUT)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.endpoints.is_empty(),
            "config: at least one endpoints entry is required"
        );
        let mut seen = HashMap::new();
        for (i, endpoint) in self.endpoints.iter().enumerate() {
            ensure!(
                !endpoint.host.trim().is_empty(),
                "config: endpoints[{i}] has no host"
            );
            let port_error = |error| anyhow::anyhow!("config: endpoints[{i}] {error}");
            endpoint.ssh_port().map_err(port_error)?;
            endpoint.http_port().map_err(port_error)?;
            let key = normalized_client_ssh_endpoint(endpoint);
            if let Some(previous) = seen.insert(key.clone(), i) {
                bail!(
                    "config: endpoints[{i}] duplicates endpoints[{previous}] SSH endpoint {key:?}"
                );
            }
        }
        ensure!(
            self.dial_timeout.is_none_or(|v| !v.is_zero()),
            "config: dialTimeout must be positive"
        );
        ensure!(
            !self.trusted_keys.is_empty(),
            "config: at least one trustedKeys entry is required"
        );
        Ok(())
    }
}

pub fn normalized_client_ssh_endpoint(endpoint: &ClientEndpoint) -> String {
    let host = endpoint.host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    normalized_ssh_endpoint(host, endpoint.ssh_port)
}

fn normalized_ssh_endpoint(host: &str, port: i64) -> String {
    let (address, zone) = host
        .split_once('%')
        .map_or((host, None), |(ip, zone)| (ip, Some(zone)));
    let host = match address.parse::<IpAddr>() {
        Ok(ip) if zone.is_none() || ip.is_ipv6() => {
            format!(
                "{ip}{}",
                zone.map_or(String::new(), |zone| format!("%{zone}"))
            )
        }
        _ => host.to_lowercase(),
    };
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Server {
    pub ssh_listen: String,
    pub http_listen: String,
    pub authorized_keys: Vec<ClientEntry>,
    pub allow_anonymous: bool,
    pub exec_bucket: String,
    pub buckets: BTreeMap<String, Bucket>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientEntry {
    pub host: String,
    pub keys: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub enum Mode {
    #[default]
    #[serde(rename = "ro")]
    ReadOnly,
    #[serde(rename = "rw")]
    ReadWrite,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Bucket {
    pub path: PathBuf,
    pub mode: Mode,
    pub versioned: bool,
    pub by_host: bool,
    pub extension: String,
    #[serde(
        deserialize_with = "deserialize_validator",
        skip_serializing_if = "Option::is_none"
    )]
    pub validator: Option<Validator>,
}

fn deserialize_validator<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Validator>, D::Error> {
    Validator::deserialize(deserializer).map(Some)
}

impl Bucket {
    pub fn writable(&self) -> bool {
        self.mode == Mode::ReadWrite
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointSpec {
    Static { addr: String },
    Interface { name: String, port: u16 },
}

impl EndpointSpec {
    pub fn is_static(&self) -> bool {
        matches!(self, Self::Static { .. })
    }
}

pub fn split_host_port(value: &str) -> Result<(&str, &str)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').context("missing ']' in address")?;
        (
            host,
            rest.strip_prefix(':').context("missing port in address")?,
        )
    } else {
        let (host, port) = value.split_once(':').context("missing port in address")?;
        ensure!(!host.contains(['[', ']']), "unexpected bracket in address");
        (host, port)
    };
    ensure!(
        !host.contains(['[', ']']) && !port.contains([':', '[', ']']),
        "invalid host:port address"
    );
    Ok((host, port))
}

pub(crate) fn tcp_host_port(address: &str) -> Result<(&str, u16)> {
    let (host, port) = split_host_port(address)?;
    ensure!(!host.is_empty(), "missing host in address");
    Ok((host, port.parse().context("invalid port in address")?))
}

pub fn parse_endpoint(value: &str) -> Result<EndpointSpec> {
    if let Some(rest) = value.strip_prefix("iface:") {
        let (name, port) =
            split_host_port(rest).with_context(|| format!("interface listen {value:?}"))?;
        ensure!(
            !name.is_empty(),
            "interface listen {value:?}: missing interface name"
        );
        ensure!(
            !name.contains(['/', '%', '[', ']']),
            "interface listen {value:?}: invalid interface name {name:?}"
        );
        let port = decimal_port(port)
            .with_context(|| format!("interface listen {value:?}: invalid port {port:?}"))?;
        Ok(EndpointSpec::Interface {
            name: name.into(),
            port,
        })
    } else {
        let (host, port) = split_host_port(value).with_context(|| format!("listen {value:?}"))?;
        ensure!(
            !value.starts_with('[') || !host.is_empty(),
            "listen {value:?}: missing host in brackets"
        );
        let port = decimal_port(port)
            .with_context(|| format!("listen {value:?}: invalid port {port:?}"))?;
        let addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(EndpointSpec::Static { addr })
    }
}

fn decimal_port(port: &str) -> Option<u16> {
    if port.bytes().all(|byte| byte.is_ascii_digit()) {
        port.parse().ok()
    } else {
        None
    }
}

impl Server {
    pub fn ssh_endpoint(&self) -> Result<EndpointSpec> {
        parse_endpoint(&self.ssh_listen)
    }

    pub fn http_endpoint(&self) -> Result<Option<EndpointSpec>> {
        if self.http_listen.is_empty() {
            Ok(None)
        } else {
            parse_endpoint(&self.http_listen).map(Some)
        }
    }

    pub(crate) fn require_writable_validators(&self) -> Result<()> {
        for (name, bucket) in &self.buckets {
            ensure!(
                !bucket.writable() || bucket.validator.is_some(),
                "config: rw bucket {name:?} requires validator"
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.ssh_listen.is_empty(), "config: sshListen is required");
        self.ssh_endpoint().context("config")?;
        if !self.http_listen.is_empty() {
            ensure!(
                self.allow_anonymous,
                "config: httpListen requires allowAnonymous: true (HTTP is unauthenticated read-only access)"
            );
            self.http_endpoint().context("config")?;
        }
        ensure!(
            !self.authorized_keys.is_empty() || self.allow_anonymous,
            "config: at least one authorizedKeys entry is required (or set allowAnonymous: true)"
        );
        for (i, entry) in self.authorized_keys.iter().enumerate() {
            ensure!(
                !entry.host.is_empty(),
                "config: authorizedKeys[{i}] has no host"
            );
            ensure!(
                !entry.keys.is_empty(),
                "config: authorizedKeys host {:?} has no keys",
                entry.host
            );
        }
        for (name, bucket) in &self.buckets {
            ensure!(
                !name.starts_with('.'),
                "config: bucket name {name:?} may not begin with '.'"
            );
            ensure!(
                !bucket.path.as_os_str().is_empty(),
                "config: bucket {name:?} has no path"
            );
            if bucket.writable() {
                ensure!(
                    !bucket.extension.is_empty(),
                    "config: rw bucket {name:?} requires extension"
                );
                ensure!(
                    valid_extension(&bucket.extension),
                    "config: rw bucket {name:?} extension {:?} must be a safe filename suffix",
                    bucket.extension
                );
            }
        }
        self.require_writable_validators()?;
        if !self.exec_bucket.is_empty() {
            let bucket = self.buckets.get(&self.exec_bucket).with_context(|| {
                format!(
                    "config: execBucket {:?} is not a defined bucket",
                    self.exec_bucket
                )
            })?;
            ensure!(
                !bucket.writable(),
                "config: execBucket {:?} must be mode ro (got rw)",
                self.exec_bucket
            );
        }
        Ok(())
    }
}

pub fn valid_extension(extension: &str) -> bool {
    let bytes = extension.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        && !extension.contains("..")
}

pub fn expand_user(path: impl AsRef<Path>) -> Result<PathBuf> {
    expand_user_at(path.as_ref(), paths::home_dir)
}

fn expand_user_at(path: &Path, home: impl FnOnce() -> Option<PathBuf>) -> Result<PathBuf> {
    if let Ok(rest) = path.strip_prefix("~") {
        let home = home().context("HOME is not defined. Set HOME or use a literal path.")?;
        Ok(home.join(rest))
    } else {
        Ok(path.into())
    }
}

pub fn tier_roots(role: Role) -> Vec<PathBuf> {
    let role = role.as_str();
    let mut roots = vec![
        Path::new("/usr/lib/pds").join(role),
        Path::new("/etc/pds").join(role),
    ];
    if let Some(config_home) = paths::config_home() {
        roots.push(config_home.join("pds").join(role));
    }
    roots
}

pub fn layer_files(root: impl AsRef<Path>) -> Vec<PathBuf> {
    let root = root.as_ref();
    let mut files = Vec::new();
    let base = root.join("config.yaml");
    if base.is_file() {
        files.push(base);
    }
    if let Ok(entries) = fs::read_dir(root.join("config.d")) {
        let mut drops: Vec<_> = entries
            .filter_map(Result::ok)
            .filter(|entry| {
                !entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && [b".yaml".as_slice(), b".yml".as_slice()]
                        .iter()
                        .any(|suffix| entry.file_name().as_encoded_bytes().ends_with(suffix))
            })
            .map(|entry| entry.path())
            .collect();
        drops.sort();
        files.extend(drops);
    }
    files
}

pub fn merge_map(dst: &mut Mapping, src: Mapping) {
    for (key, value) in src {
        match (dst.get_mut(&key), value) {
            (Some(Value::Mapping(dst)), Value::Mapping(src)) => merge_map(dst, src),
            (Some(Value::Sequence(dst)), Value::Sequence(src)) => {
                let mut seen: HashSet<_> = dst.iter().cloned().collect();
                dst.extend(src.into_iter().filter(|value| seen.insert(value.clone())));
            }
            (_, value) => {
                dst.insert(key, value);
            }
        }
    }
}

pub fn merge_config_map(dst: &mut Mapping, mut src: Mapping, role: Role) {
    if role == Role::Client
        && let Some(endpoints) = src.remove("endpoints")
    {
        dst.insert(Value::from("endpoints"), endpoints);
    }
    merge_map(dst, src);
}

pub fn merge_file(dst: &mut Mapping, path: impl AsRef<Path>, role: Role) -> Result<()> {
    let path = path.as_ref();
    let data = fs::read(path).with_context(|| format!("config: reading {}", path.display()))?;
    // The Serde entry point resolves aliases and treats `<<` as an ordinary key.
    let value = Value::deserialize(serde_yaml_ng::Deserializer::from_slice(&data))
        .with_context(|| format!("config: parsing {}", path.display()))?;
    match value {
        Value::Null(_) => Ok(()),
        Value::Mapping(src) => {
            merge_config_map(dst, src, role);
            Ok(())
        }
        _ => bail!("config: {} must contain a mapping", path.display()),
    }
}

pub fn load_merged_from_roots(
    role: Role,
    roots: &[PathBuf],
    override_path: Option<&Path>,
) -> Result<Mapping> {
    let mut merged = Mapping::new();
    for root in roots {
        for path in layer_files(root) {
            merge_file(&mut merged, path, role)?;
        }
    }
    if let Some(path) = override_path {
        merge_file(&mut merged, path, role)?;
    }
    Ok(merged)
}

pub fn load_client_unvalidated(override_path: Option<&Path>) -> Result<Client> {
    decode(load_merged_from_roots(
        Role::Client,
        &tier_roots(Role::Client),
        override_path,
    )?)
}

pub fn load_client(override_path: Option<&Path>) -> Result<Client> {
    let client = load_client_unvalidated(override_path)?;
    client.validate()?;
    Ok(client)
}

pub fn load_server(override_path: Option<&Path>) -> Result<Server> {
    let mut server: Server = decode(load_merged_from_roots(
        Role::Server,
        &tier_roots(Role::Server),
        override_path,
    )?)?;
    for (name, bucket) in &mut server.buckets {
        bucket.path = expand_user(&bucket.path)
            .with_context(|| format!("config: bucket {name:?} path {:?}", bucket.path))?;
    }
    server.validate()?;
    Ok(server)
}

pub fn decode<T: serde::de::DeserializeOwned>(mapping: Mapping) -> Result<T> {
    serde_yaml_ng::from_value(Value::Mapping(mapping)).context("config")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping(yaml: &str) -> Mapping {
        Value::deserialize(serde_yaml_ng::Deserializer::from_str(yaml))
            .unwrap()
            .as_mapping()
            .unwrap()
            .clone()
    }

    fn client() -> Client {
        Client {
            endpoints: vec![ClientEndpoint {
                host: "host.example".into(),
                ssh_port: 22,
                http_port: 0,
            }],
            trusted_keys: vec!["key".into()],
            ..Client::default()
        }
    }

    fn server() -> Server {
        Server {
            ssh_listen: ":2222".into(),
            allow_anonymous: true,
            ..Server::default()
        }
    }

    #[test]
    fn merge_rules_preserve_order_and_union_lists() {
        let mut dst = mapping("scalar: old\nlist: [a, b, {x: 1}]\nnested: {keep: 1, over: old}");
        merge_map(
            &mut dst,
            mapping("scalar: new\nlist: [b, c, c, {x: 1}]\nnested: {over: new, add: 2}"),
        );
        assert_eq!(
            dst,
            mapping("scalar: new\nlist: [a, b, {x: 1}, c]\nnested: {keep: 1, over: new, add: 2}")
        );
        let base = mapping(
            "endpoints: [{host: old, sshPort: 22}]\ntrustedKeys: [old-key]\nidentities: [old-id]",
        );
        let next = mapping(
            "endpoints: [{host: new, sshPort: 2222}]\ntrustedKeys: [new-key]\nidentities: [new-id]",
        );
        let mut merged = base.clone();
        merge_config_map(&mut merged, next.clone(), Role::Client);
        let client: Client = decode(merged).unwrap();
        assert_eq!(client.endpoints.len(), 1);
        assert_eq!(client.endpoints[0].host, "new");
        assert_eq!(client.trusted_keys, ["old-key", "new-key"]);
        assert_eq!(client.identities, ["old-id", "new-id"]);
        let mut merged = base;
        merge_config_map(&mut merged, next, Role::Server);
        assert_eq!(merged["endpoints"].as_sequence().unwrap().len(), 2);
        merge_config_map(&mut merged, mapping("endpoints: []"), Role::Client);
        assert!(merged["endpoints"].as_sequence().unwrap().is_empty());
        merge_config_map(&mut merged, mapping("endpoints: null"), Role::Client);
        assert!(decode::<Client>(merged).unwrap().endpoints.is_empty());
    }

    #[test]
    fn files_and_tiers_apply_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let roots: Vec<_> = ["vendor", "system", "user"]
            .into_iter()
            .map(|name| dir.path().join(name))
            .collect();
        for root in &roots {
            fs::create_dir_all(root.join("config.d")).unwrap();
        }
        fs::write(
            roots[0].join("config.yaml"),
            "sshListen: ':1'\nallowAnonymous: true\nbuckets: {scripts: {path: /srv/scripts}}",
        )
        .unwrap();
        fs::write(roots[1].join("config.yaml"), "sshListen: ':2'\n").unwrap();
        fs::write(roots[2].join("config.yaml"), "sshListen: ':3'\n").unwrap();
        fs::write(
            roots[2].join("config.d/20-last.yml"),
            "sshListen: ':5'\nbuckets: {metrics: {validator: none}}",
        )
        .unwrap();
        fs::write(roots[2].join("config.d/10-first.yaml"), "sshListen: ':4'\nbuckets: {metrics: {path: /data/metrics, mode: rw, extension: yaml, validator: yaml}}").unwrap();
        fs::write(roots[2].join("config.d/00-ignore.txt"), "unknown: ignored").unwrap();
        fs::create_dir(roots[2].join("config.d/99-ignore.yaml")).unwrap();
        let files = layer_files(&roots[2]);
        assert_eq!(files.len(), 3);
        assert!(files[1].ends_with("10-first.yaml"));
        let server: Server =
            decode(load_merged_from_roots(Role::Server, &roots[..2], None).unwrap()).unwrap();
        server.validate().unwrap();
        assert_eq!(server.ssh_listen, ":2");
        assert!(server.buckets.contains_key("scripts"));
        let server: Server =
            decode(load_merged_from_roots(Role::Server, &roots, None).unwrap()).unwrap();
        server.validate().unwrap();
        assert_eq!(server.ssh_listen, ":5");
        assert_eq!(server.buckets.len(), 2);
        assert!(server.buckets["metrics"].writable());
        assert_eq!(server.buckets["metrics"].validator, Some(Validator::None));
        assert_eq!(server.buckets["metrics"].extension, "yaml");
        let override_path = dir.path().join("override");
        fs::write(&override_path, "sshListen: ':6'").unwrap();
        let server: Server =
            decode(load_merged_from_roots(Role::Server, &roots, Some(&override_path)).unwrap())
                .unwrap();
        assert_eq!(server.ssh_listen, ":6");
        assert!(
            load_merged_from_roots(Role::Server, &roots, Some(&dir.path().join("missing")))
                .is_err()
        );
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        for yaml in [
            "host: legacy.example\nsshPort: 22",
            "anonymous: true",
            "endpoints: [{host: h, sshPort: 22, unknown: x}]",
            "dialTimeout: soon",
            "dialTimeout: 1000",
        ] {
            assert!(decode::<Client>(mapping(yaml)).is_err(), "{yaml}");
        }
        for yaml in [
            "unknown: true",
            "authorizedKeys: [{host: h, keys: [k], unknown: x}]",
            "buckets: {b: {path: /b, unknown: true}}",
            "buckets: {b: {mode: bad}}",
        ] {
            assert!(decode::<Server>(mapping(yaml)).is_err(), "{yaml}");
        }
        let cfg: Client = decode(mapping(
            "endpoints: [{host: mirror.example, httpPort: 8080}]",
        ))
        .unwrap();
        assert!(cfg.validate().is_err());
        assert_eq!(cfg.endpoints[0].http_port, 8080);
        assert_eq!(cfg.effective_dial_timeout(), DEFAULT_DIAL_TIMEOUT);
    }

    #[test]
    fn client_validation_and_normalized_duplicates() {
        client().validate().unwrap();
        assert!(Client::default().validate().is_err());
        for endpoint in [
            ClientEndpoint {
                host: " \t".into(),
                ssh_port: 22,
                http_port: 0,
            },
            ClientEndpoint {
                host: "h".into(),
                ssh_port: 0,
                http_port: 0,
            },
            ClientEndpoint {
                host: "h".into(),
                ssh_port: -1,
                http_port: 0,
            },
            ClientEndpoint {
                host: "h".into(),
                ssh_port: 65536,
                http_port: 0,
            },
            ClientEndpoint {
                host: "h".into(),
                ssh_port: 22,
                http_port: -1,
            },
            ClientEndpoint {
                host: "h".into(),
                ssh_port: 22,
                http_port: 65536,
            },
        ] {
            let cfg = Client {
                endpoints: vec![endpoint],
                ..client()
            };
            assert!(cfg.validate().is_err());
        }
        let mut cfg = client();
        cfg.endpoints[0].http_port = 65536;
        assert_eq!(
            cfg.validate().unwrap_err().to_string(),
            "config: endpoints[0] httpPort must be 0 or between 1 and 65535"
        );
        let mut cfg = client();
        cfg.trusted_keys.clear();
        assert!(cfg.validate().is_err());
        for (a, b) in [
            ("host.example", "host.example"),
            ("HOST.Example", " host.example "),
            ("[0:0:0:0:0:0:0:1]", "::1"),
            ("[fe80:0:0:0:0:0:0:1%eth0]", "fe80::1%eth0"),
        ] {
            let cfg = Client {
                endpoints: vec![
                    ClientEndpoint {
                        host: a.into(),
                        ssh_port: 22,
                        http_port: 0,
                    },
                    ClientEndpoint {
                        host: b.into(),
                        ssh_port: 22,
                        http_port: 8080,
                    },
                ],
                ..client()
            };
            assert!(cfg.validate().is_err(), "{a} {b}");
        }
        let mut cfg = client();
        cfg.endpoints.push(ClientEndpoint {
            host: "host.example".into(),
            ssh_port: 2222,
            http_port: 8080,
        });
        cfg.validate().unwrap();
    }

    #[test]
    fn ssh_override_uses_configured_endpoint_identity() {
        for (host, override_) in [
            ("Host.Example", "host.example:00022"),
            (" 127.0.0.1 ", "127.0.0.1:22"),
            ("[0:0:0:0:0:0:0:1]", "[::1]:22"),
            ("fe80::1%LAN", "[FE80:0:0:0:0:0:0:1%LAN]:00022"),
        ] {
            let endpoint = ClientEndpoint {
                host: host.into(),
                ssh_port: 22,
                http_port: 80,
            };
            assert!(
                endpoint.matches_ssh_override(override_),
                "{host} {override_}"
            );
        }
        let endpoint = &client().endpoints[0];
        for override_ in [
            "",
            ":22",
            "host.example:",
            "host.example:0",
            "host.example:+22",
            "host.example:-22",
            "host.example:ssh",
            "host.example:65536",
            "host.example:23",
            " host.example:22",
            "host.example :22",
            "[host.example]:22",
            "ssh://host.example:22",
        ] {
            assert!(!endpoint.matches_ssh_override(override_), "{override_}");
        }
        let endpoint = ClientEndpoint {
            host: "fe80::1%LAN".into(),
            ssh_port: 22,
            http_port: 80,
        };
        for override_ in [
            "[fe80::1%lan]:22",
            "[fe80::1%]:22",
            "[fe80::1]:22",
            "fe80::1%LAN:22",
        ] {
            assert!(!endpoint.matches_ssh_override(override_), "{override_}");
        }
    }

    #[test]
    fn dial_timeout_must_be_a_positive_duration_string() {
        for (value, millis) in [
            ("'10s'", 10_000),
            ("250ms", 250),
            ("1m30s", 90_000),
            ("1.5s", 1_500),
            ("1m 2s", 62_000),
        ] {
            let cfg: Client = decode(mapping(&format!("dialTimeout: {value}"))).unwrap();
            assert_eq!(cfg.dial_timeout, Some(Duration::from_millis(millis)));
        }
        for value in ["1000", "0.25", "true", "soon", "-1s", "-0.5s", "[]"] {
            assert!(
                decode::<Client>(mapping(&format!("dialTimeout: {value}"))).is_err(),
                "{value}"
            );
        }
        let cfg: Client = decode(mapping("dialTimeout: null")).unwrap();
        assert_eq!(cfg.dial_timeout, None);
        let cfg = Client {
            dial_timeout: Some(Duration::ZERO),
            ..client()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn server_validation() {
        assert!(Server::default().validate().is_err());
        server().validate().unwrap();
        let mut cfg = server();
        cfg.allow_anonymous = false;
        assert!(cfg.validate().is_err());
        cfg.authorized_keys.push(ClientEntry {
            host: "h".into(),
            keys: vec!["k".into()],
        });
        cfg.validate().unwrap();
        cfg.http_listen = ":8080".into();
        assert!(cfg.validate().is_err());
        cfg.allow_anonymous = true;
        cfg.validate().unwrap();
        cfg.authorized_keys[0].host.clear();
        assert!(cfg.validate().is_err());
        cfg.authorized_keys[0].host = "h".into();
        cfg.authorized_keys[0].keys.clear();
        assert!(cfg.validate().is_err());
        let mut cfg = server();
        let mut bucket = Bucket {
            path: "/data".into(),
            mode: Mode::ReadWrite,
            extension: "yaml".into(),
            ..Bucket::default()
        };
        cfg.buckets.insert("data".into(), bucket.clone());
        assert!(cfg.validate().is_err());
        bucket.validator = Some(Validator::Yaml);
        for extension in [
            "../x", "/x", ".", "..", "a/b", "x..", "a\\b", "a.", "_a", "a-", "a..b", "",
        ] {
            bucket.extension = extension.into();
            cfg.buckets.insert("data".into(), bucket.clone());
            assert!(cfg.validate().is_err(), "{extension}");
        }
        for extension in ["yaml", "json", "tar.gz", "txt", "a_b-c.d", "1"] {
            bucket.extension = extension.into();
            cfg.buckets.insert("data".into(), bucket.clone());
            cfg.validate().unwrap();
        }
        cfg.exec_bucket = "missing".into();
        assert!(cfg.validate().is_err());
        cfg.exec_bucket = "data".into();
        assert!(cfg.validate().is_err());
        cfg.buckets.get_mut("data").unwrap().mode = Mode::ReadOnly;
        cfg.validate().unwrap();
        cfg.buckets.insert(".reserved".into(), bucket);
        assert!(cfg.validate().is_err());
        cfg.buckets.remove(".reserved");
        cfg.buckets.get_mut("data").unwrap().path.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn listen_endpoints_and_accessors() {
        for (value, addr) in [
            (":0000", ":0"),
            ("127.0.0.1:02222", "127.0.0.1:2222"),
            ("[::1]:2222", "[::1]:2222"),
            ("[fe80::1%eth0]:002222", "[fe80::1%eth0]:2222"),
            ("myhost.example:65535", "myhost.example:65535"),
        ] {
            assert_eq!(
                parse_endpoint(value).unwrap(),
                EndpointSpec::Static { addr: addr.into() }
            );
        }
        for (value, name, port) in [
            ("iface:eth0:2222", "eth0", 2222),
            ("iface:tailscale0:443", "tailscale0", 443),
            ("iface:eth0:0000", "eth0", 0),
            ("iface:eth0:65535", "eth0", 65535),
        ] {
            let spec = parse_endpoint(value).unwrap();
            assert!(!spec.is_static());
            assert_eq!(
                spec,
                EndpointSpec::Interface {
                    name: name.into(),
                    port,
                }
            );
        }
        for value in [
            "2222",
            "iface:eth0",
            "iface::2222",
            "iface:",
            "iface:e:t:h0:22",
            "iface:a/b:22",
            "[::1:22",
            "[]:22",
            "::1:22",
            "host:[22]",
        ] {
            assert!(parse_endpoint(value).is_err(), "{value}");
        }
        for host in ["", "localhost", "[::1]", "iface:eth0"] {
            for port in [
                "",
                "+",
                "-",
                "+22",
                "-22",
                " 22",
                "22 ",
                "ssh",
                "65536",
                "\u{ff12}2",
            ] {
                let value = format!("{host}:{port}");
                assert!(parse_endpoint(&value).is_err(), "{value}");
            }
        }
        let mut cfg = server();
        assert!(cfg.ssh_endpoint().unwrap().is_static());
        assert!(cfg.http_endpoint().unwrap().is_none());
        cfg.http_listen = "iface:eth0:8080".into();
        assert!(matches!(
            cfg.http_endpoint().unwrap(),
            Some(EndpointSpec::Interface { .. })
        ));
    }

    #[test]
    fn config_requires_the_declared_field_types() {
        for yaml in [
            "endpoints: [{host: true, sshPort: 22}]",
            "endpoints: [{host: example, sshPort: 22.9}]",
            "endpoints: [{host: example, sshPort: '22'}]",
            "trustedKeys: [123]",
            "identities: [null]",
        ] {
            assert!(decode::<Client>(mapping(yaml)).is_err(), "{yaml}");
        }
        for yaml in [
            "sshListen: null",
            "httpListen: 123",
            "allowAnonymous: 'true'",
            "allowAnonymous: YES",
            "buckets: {b: {path: true}}",
            "buckets: {b: {path: !!binary L2RhdGE=}}",
            "buckets: {b: {byHost: 'false'}}",
            "buckets: {b: {validator: false}}",
            "buckets: {1: {path: /data}}",
        ] {
            assert!(decode::<Server>(mapping(yaml)).is_err(), "{yaml}");
        }
        let cfg: Server = decode(mapping(
            "sshListen: ':22'\nallowAnonymous: true\nbuckets: {'1': {path: 'true', versioned: false}}",
        ))
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.buckets["1"].path, Path::new("true"));
        assert!(!cfg.buckets["1"].versioned);
    }

    #[test]
    fn validator_config_requires_a_known_scalar_when_present() {
        for mode in ["ro", "rw"] {
            for value in [
                "unknown",
                "JSON",
                "null",
                "false",
                "0",
                "[json]",
                "{json: null}",
                "!json null",
            ] {
                let input = format!(
                    "buckets: {{b: {{path: /data, mode: {mode}, extension: bin, validator: {value}}}}}"
                );
                assert!(decode::<Server>(mapping(&input)).is_err(), "{input}");
            }
        }

        let cfg: Server = decode(mapping(
            "sshListen: ':22'\nallowAnonymous: true\nbuckets: {read: {path: /data}, write: {path: /data, mode: rw, extension: bin, validator: none}}",
        ))
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.buckets["read"].validator, None);
        assert_eq!(cfg.buckets["write"].validator, Some(Validator::None));
    }

    #[test]
    fn home_expansion_leaves_other_paths_alone() {
        for path in ["/", "~other/data", "relative/./data"] {
            let path = Path::new(path);
            assert_eq!(
                expand_user_at(path, || panic!("literal path does not need HOME"))
                    .unwrap()
                    .as_os_str(),
                path.as_os_str()
            );
        }
    }

    #[test]
    fn home_expansion_requires_home_for_tilde() {
        let error = expand_user_at(Path::new("~/data"), || None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "HOME is not defined. Set HOME or use a literal path."
        );
    }

    #[test]
    fn home_expansion_preserves_non_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let home = Path::new(OsStr::from_bytes(b"/home-\xff"));
        assert_eq!(
            expand_user_at(Path::new("~"), || Some(home.into())).unwrap(),
            home
        );
        let path = Path::new(OsStr::from_bytes(b"~/data-\xfe"));
        assert_eq!(
            expand_user_at(path, || Some(home.into())).unwrap(),
            home.join(OsStr::from_bytes(b"data-\xfe"))
        );
    }

    #[test]
    fn home_expansion_keeps_symlink_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let target = dir.path().join("target");
        fs::create_dir(&home).unwrap();
        fs::create_dir_all(target.join("nested")).unwrap();
        std::os::unix::fs::symlink(target.join("nested"), home.join("link")).unwrap();

        let expanded = expand_user_at(Path::new("~/link/.."), || Some(home.clone())).unwrap();
        assert_eq!(expanded, home.join("link/.."));
        assert_eq!(
            expanded.canonicalize().unwrap(),
            target.canonicalize().unwrap()
        );
    }

    #[test]
    fn yaml_config_requires_one_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        for yaml in [
            "[not-a-map]",
            "sshListen: [",
            "sshListen: one\nsshListen: two",
            "sshListen: ':22'\n---\nsshListen: ':23'",
            "sshListen: ':22'\n...\n---\n@",
        ] {
            fs::write(&path, yaml).unwrap();
            assert!(
                merge_file(&mut Mapping::new(), &path, Role::Server).is_err(),
                "{yaml}"
            );
        }
    }

    #[test]
    fn yaml_config_resolves_aliases_without_merging_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let yaml = "allowAnonymous: &enabled true
buckets:
  first: &first {path: /first, versioned: *enabled}
  second: &second {path: /second}
  copy: *first
";
        fs::write(&path, yaml).unwrap();
        let mut merged = Mapping::new();
        merge_file(&mut merged, &path, Role::Server).unwrap();
        let server = decode::<Server>(merged).unwrap();
        assert_eq!(server.buckets["copy"].path, Path::new("/first"));
        assert!(server.buckets["copy"].versioned);

        fs::write(
            &path,
            format!("{yaml}  combined: {{<<: [*first, *second]}}\n"),
        )
        .unwrap();
        let mut merged = Mapping::new();
        merge_file(&mut merged, &path, Role::Server).unwrap();
        let error = decode::<Server>(merged).unwrap_err();
        assert!(format!("{error:#}").contains("unknown field `<<`"));
    }

    #[test]
    fn yaml_drop_in_dotfiles_are_loaded() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("config.d")).unwrap();
        for (name, port) in [(".yaml", 22), (".yml", 23)] {
            fs::write(
                dir.path().join("config.d").join(name),
                format!("sshListen: ':{port}'"),
            )
            .unwrap();
        }
        assert_eq!(layer_files(dir.path()).len(), 2);
        let cfg: Server =
            decode(load_merged_from_roots(Role::Server, &[dir.path().into()], None).unwrap())
                .unwrap();
        assert_eq!(cfg.ssh_listen, ":23");
    }
}
