use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use russh::keys::ssh_key::public::KeyData;
pub use russh::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use russh::keys::{EcdsaCurve, HashAlg};

use crate::config::ClientEntry;
use crate::paths;

pub type TrustedSet = HashSet<KeyData>;
pub type ClientHostMap = HashMap<KeyData, String>;

pub(crate) const SIGNATURES: &[Algorithm] = &[
    Algorithm::MlDsa87P384,
    Algorithm::MlDsa44Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
];

// An RSA key carries no hash choice. The signature algorithm supplies it.
fn matches_key(signature: &Algorithm, key: &KeyData) -> bool {
    match signature {
        Algorithm::Rsa { .. } => key.is_rsa(),
        _ => *signature == key.algorithm(),
    }
}

pub(crate) fn supported(key: &PublicKey) -> bool {
    SIGNATURES
        .iter()
        .any(|alg| matches_key(alg, key.key_data()))
}

pub(crate) fn host_algorithms(trusted: &TrustedSet) -> Vec<Algorithm> {
    SIGNATURES
        .iter()
        .filter(|alg| trusted.iter().any(|key| matches_key(alg, key)))
        .cloned()
        .collect()
}

#[derive(Clone, Debug)]
pub enum AuthorizedKey {
    Public(PublicKey),
    Certificate(Box<Certificate>),
}

impl AuthorizedKey {
    fn supported_key(&self) -> Option<&PublicKey> {
        match self {
            Self::Public(key) if supported(key) => Some(key),
            _ => None,
        }
    }

    fn algorithm(&self) -> String {
        match self {
            Self::Public(key) => key.algorithm().to_string(),
            Self::Certificate(key) => key.algorithm().to_certificate_type(),
        }
    }
}

pub fn parse_authorized_key(input: &str) -> Result<AuthorizedKey> {
    let mut lines = input.lines();
    let line = lines.next().unwrap_or_default();
    ensure!(
        lines.next().is_none() && !line.contains('\r'),
        "expected a single-line SSH key"
    );
    let line = line.trim();
    match PublicKey::from_openssh(line) {
        Ok(key) if !matches!(key.algorithm(), Algorithm::Other(_)) => {
            Ok(AuthorizedKey::Public(key))
        }
        _ => Ok(AuthorizedKey::Certificate(Box::new(
            Certificate::from_openssh(line).context("invalid OpenSSH public key or certificate")?,
        ))),
    }
}

pub fn trusted_set(lines: &[String]) -> Result<TrustedSet> {
    let mut set = TrustedSet::new();
    for line in lines.iter().filter(|line| !line.trim().is_empty()) {
        let parsed = parse_authorized_key(line).with_context(|| format!("trusted key {line:?}"))?;
        let key = parsed.supported_key().with_context(|| {
            format!(
                "trusted key {line:?}: unsupported host key type {}",
                parsed.algorithm()
            )
        })?;
        set.insert(key.key_data().clone());
    }
    if set.is_empty() {
        bail!("no usable trusted keys");
    }
    Ok(set)
}

pub fn trusted(set: &TrustedSet, key: &PublicKey) -> bool {
    set.contains(key.key_data())
}

pub fn client_host_map(entries: &[ClientEntry]) -> Result<(ClientHostMap, Vec<String>)> {
    let mut map = ClientHostMap::new();
    let mut warnings = Vec::new();
    for entry in entries {
        for line in entry.keys.iter().filter(|line| !line.trim().is_empty()) {
            let parsed = parse_authorized_key(line)
                .with_context(|| format!("authorizedKeys host {:?} key {line:?}", entry.host))?;
            if let Some(key) = parsed.supported_key() {
                map.insert(key.key_data().clone(), entry.host.clone());
            } else {
                warnings.push(format!(
                    "authorizedKeys host {:?}: ignoring unsupported key ({})",
                    entry.host,
                    parsed.algorithm()
                ));
            }
        }
    }
    Ok((map, warnings))
}

pub fn host_for<'a>(map: &'a ClientHostMap, key: &PublicKey) -> Option<&'a str> {
    map.get(key.key_data()).map(String::as_str)
}

pub(crate) fn load_private_key(path: &Path) -> Result<PrivateKey> {
    let key = russh::keys::load_secret_key(path, None)?;
    ensure!(!key.is_encrypted(), "private key is passphrase protected");
    ensure!(
        supported(key.public_key()),
        "unsupported key type {}",
        key.algorithm()
    );
    Ok(key)
}

pub fn load_signers(dir: impl AsRef<Path>) -> Result<(Vec<PrivateKey>, Vec<String>)> {
    let mut matches: Vec<_> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with("id_") && !name.ends_with(".pub")
            })
            .map(|entry| entry.path())
            .collect(),
        Err(_) => return Ok((Vec::new(), Vec::new())),
    };
    matches.sort();
    let mut signers = Vec::new();
    let mut skipped = Vec::new();
    for path in matches {
        match load_private_key(&path) {
            Ok(key) => signers.push(key),
            Err(error) => skipped.push(format!("{}: {error:#}", path.display())),
        }
    }
    signers.sort_by_key(|key| {
        let data = key.public_key().key_data();
        let rank = SIGNATURES.iter().position(|alg| matches_key(alg, data));
        (rank, Reverse(data.rsa().map(|rsa| rsa.key_size())))
    });
    Ok((signers, skipped))
}

pub fn default_ssh_dir() -> Option<PathBuf> {
    paths::home_dir().map(|home| home.join(".ssh"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(algorithm: Algorithm) -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
    }

    #[test]
    fn trusted_keys_limit_host_algorithms_in_preference_order() {
        let ed = key(Algorithm::Ed25519);
        let hybrid = key(Algorithm::MlDsa44Ed25519);
        let set = trusted_set(&[
            ed.public_key().to_openssh().unwrap(),
            "  ".into(),
            hybrid.public_key().to_openssh().unwrap(),
        ])
        .unwrap();
        assert!(trusted(&set, ed.public_key()));
        assert!(trusted(&set, hybrid.public_key()));
        assert_eq!(
            host_algorithms(&set),
            [Algorithm::MlDsa44Ed25519, Algorithm::Ed25519]
        );
        for lines in [vec![], vec!["  ".into()], vec!["not-a-key".into()]] {
            assert!(trusted_set(&lines).is_err());
        }
    }

    #[test]
    fn authorized_keys_accept_mixed_types_and_last_host_wins() {
        let ed = key(Algorithm::Ed25519).public_key().to_openssh().unwrap();
        let ec = key(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        })
        .public_key()
        .to_openssh()
        .unwrap();
        let (map, warnings) = client_host_map(&[
            ClientEntry {
                host: "first".into(),
                keys: vec![ed.clone(), ec.clone(), " ".into()],
            },
            ClientEntry {
                host: "second".into(),
                keys: vec![ed.clone()],
            },
        ])
        .unwrap();
        assert!(warnings.is_empty());
        assert_eq!(
            host_for(&map, &PublicKey::from_openssh(&ed).unwrap()),
            Some("second")
        );
        assert_eq!(
            host_for(&map, &PublicKey::from_openssh(&ec).unwrap()),
            Some("first")
        );
        assert!(
            client_host_map(&[ClientEntry {
                host: "host".into(),
                keys: vec!["garbage".into()]
            }])
            .is_err()
        );
    }

    #[test]
    fn accepts_one_openssh_key_with_an_optional_comment() {
        let ed = key(Algorithm::Ed25519).public_key().to_openssh().unwrap();
        let set = trusted_set(std::slice::from_ref(&ed)).unwrap();
        for line in [ed.clone(), format!("\t{ed} comment words  \n")] {
            assert_eq!(trusted_set(&[line]).unwrap(), set);
        }
        for line in [
            format!("# comment\n{ed} comment words"),
            format!("command=\"echo hello\",no-pty {ed}"),
            format!("{ed}\n{ed}"),
            format!("{ed}\n\n"),
            ed.replacen("ssh-ed25519", "ssh-rsa", 1),
        ] {
            assert!(trusted_set(&[line]).is_err());
        }
    }

    #[test]
    fn signer_discovery_is_sorted_and_skips_bad_keys() {
        let dir = tempfile::tempdir().unwrap();
        let ed = key(Algorithm::Ed25519);
        let other = key(Algorithm::Ed25519);
        let hybrid = key(Algorithm::MlDsa87P384);
        for (name, private) in [("id_c", &other), ("id_b", &ed), ("id_z", &hybrid)] {
            private
                .write_openssh_file(dir.path().join(name), russh::keys::ssh_key::LineEnding::LF)
                .unwrap();
        }
        fs::write(dir.path().join("id_a"), b"broken").unwrap();
        fs::write(dir.path().join("id_b.pub"), b"ignored").unwrap();
        fs::create_dir(dir.path().join("id_directory")).unwrap();
        fs::write(dir.path().join("other"), b"ignored").unwrap();
        let (signers, skipped) = load_signers(dir.path()).unwrap();
        assert_eq!(signers, [hybrid, ed, other]);
        assert_eq!(skipped.len(), 2);
        assert!(skipped[0].contains("id_a"));
        assert!(
            load_signers(dir.path().join("missing"))
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn certificates_are_rejected_for_pinning_and_warned_for_authentication() {
        use russh::keys::ssh_key::certificate::Builder;
        let ca = key(Algorithm::Ed25519);
        let host = key(Algorithm::Ed25519);
        let mut builder = Builder::new(
            vec![1; 32],
            host.public_key().key_data().clone(),
            0,
            u64::MAX,
        )
        .unwrap();
        builder.all_principals_valid().unwrap();
        let cert = builder.sign(&ca).unwrap().to_openssh().unwrap();
        assert!(matches!(
            parse_authorized_key(&cert).unwrap(),
            AuthorizedKey::Certificate(_)
        ));
        assert!(trusted_set(std::slice::from_ref(&cert)).is_err());
        let (map, warnings) = client_host_map(&[ClientEntry {
            host: "host".into(),
            keys: vec![cert],
        }])
        .unwrap();
        assert!(map.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("-cert-v01@openssh.com"));
    }

    #[test]
    fn encrypted_keys_are_skipped_and_pkcs8_keys_load() {
        let dir = tempfile::tempdir().unwrap();
        let private = key(Algorithm::Ed25519);
        let encrypted = private.encrypt(&mut rand::rng(), "secret").unwrap();
        fs::write(
            dir.path().join("id_encrypted"),
            encrypted
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let mut pkcs8 = Vec::new();
        russh::keys::encode_pkcs8_pem(&private, &mut pkcs8).unwrap();
        fs::write(dir.path().join("id_pkcs8"), pkcs8).unwrap();
        let (signers, skipped) = load_signers(dir.path()).unwrap();
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].public_key(), private.public_key());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].contains("id_encrypted"));
    }
}
