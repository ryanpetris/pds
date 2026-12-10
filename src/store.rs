use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use serde::Serialize;
use tempfile::NamedTempFile;

use crate::config::{Bucket, Mode};
use crate::validate::Validator;

pub const MAX_PUSH: u64 = 5 << 20;

pub fn safe_segment(segment: &str) -> Result<&str> {
    ensure!(
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.contains(['/', '\\', '\0']),
        "not a valid path segment"
    );
    Ok(segment)
}

pub fn safe_resolve(base: impl AsRef<Path>, sub: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in Path::new(sub).components() {
        match component {
            Component::Normal(name) => clean.push(name),
            Component::ParentDir => {
                clean.pop();
            }
            _ => {}
        }
    }
    Ok(if clean.as_os_str().is_empty() {
        base.as_ref().to_path_buf()
    } else {
        base.as_ref().join(clean)
    })
}

pub fn open(bucket: &Bucket, sub: &str) -> Result<File> {
    Ok(File::open(safe_resolve(&bucket.path, sub)?)?)
}

pub fn stat(bucket: &Bucket, sub: &str) -> Result<Metadata> {
    Ok(fs::metadata(safe_resolve(&bucket.path, sub)?)?)
}

#[derive(Debug)]
pub struct FileInfo {
    pub name: OsString,
    pub metadata: Metadata,
}

pub fn list(bucket: &Bucket, sub: &str) -> Result<Vec<FileInfo>> {
    list_path(&safe_resolve(&bucket.path, sub)?)
}

pub(crate) fn list_path(path: &Path) -> Result<Vec<FileInfo>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if let Ok(metadata) = fs::symlink_metadata(entry.path()) {
            entries.push(FileInfo {
                name: entry.file_name(),
                metadata,
            });
        }
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

pub fn meta(bucket: &Bucket) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta<'a> {
        mode: Mode,
        versioned: bool,
        by_host: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        extension: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        validator: Option<Validator>,
    }
    Ok(serde_yaml_ng::to_string(&Meta {
        mode: bucket.mode,
        versioned: bucket.versioned,
        by_host: bucket.by_host,
        extension: bucket.writable().then_some(bucket.extension.as_str()),
        validator: if bucket.writable() {
            Some(
                bucket
                    .validator
                    .context("writable bucket requires validator")?,
            )
        } else {
            None
        },
    })?
    .into_bytes())
}

#[derive(Debug, Default)]
pub struct Committer {
    // Validation and placement share a lock to bound validation memory and keep
    // publication and latest updates in order. Uploads stream without the lock.
    lock: Mutex<()>,
}

impl Committer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn commit(&self, pusher: Pusher) -> Result<String> {
        self.commit_with_timestamp(pusher, Timestamp::now)
    }

    fn commit_with_timestamp(
        &self,
        mut pusher: Pusher,
        now: impl FnOnce() -> Timestamp,
    ) -> Result<String> {
        if let Some(error) = pusher.error.take() {
            bail!(error);
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("commit lock poisoned"))?;
        pusher.temp.as_file().sync_all()?;
        pusher.temp.as_file_mut().seek(SeekFrom::Start(0))?;
        pusher.validator.validate(pusher.temp.as_file_mut())?;
        let dir = pusher
            .temp
            .path()
            .parent()
            .context("upload has no parent directory")?
            .to_owned();
        let latest = format!("latest.{}", pusher.extension);
        if !pusher.versioned {
            pusher
                .temp
                .persist(dir.join(&latest))
                .map_err(|error| error.error)?;
            return Ok(latest);
        }

        let name = format!("{}.{}", now().strftime("%Y%m%d%H%M%S"), pusher.extension);
        pusher
            .temp
            .persist_noclobber(dir.join(&name))
            .map_err(|error| match error.error.kind() {
                io::ErrorKind::AlreadyExists => io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("version {name} already exists"),
                ),
                _ => error.error,
            })?;
        atomic_symlink(&dir, &name, &latest)
            .with_context(|| format!("published {name} but could not update {latest}"))?;
        Ok(name)
    }
}

#[derive(Debug)]
pub struct Pusher {
    extension: String,
    versioned: bool,
    validator: Validator,
    temp: NamedTempFile,
    size: u64,
    error: Option<String>,
}

impl Pusher {
    pub fn new(bucket: &Bucket, host: &str) -> Result<Self> {
        ensure!(bucket.writable(), "bucket is read-only");
        let validator = bucket
            .validator
            .context("writable bucket requires validator")?;
        let dir = if bucket.by_host {
            bucket
                .path
                .join(safe_segment(host).with_context(|| format!("invalid host {host:?}"))?)
        } else {
            bucket.path.clone()
        };
        fs::create_dir_all(&dir)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".tmp-");
        builder.permissions(fs::Permissions::from_mode(0o666));
        Ok(Self {
            extension: bucket.extension.clone(),
            versioned: bucket.versioned,
            validator,
            temp: builder.tempfile_in(dir)?,
            size: 0,
            error: None,
        })
    }

    pub fn write_at(&mut self, data: &[u8], offset: u64) -> Result<usize> {
        let result = (|| {
            let end = offset
                .checked_add(data.len() as u64)
                .context("write offset overflow")?;
            ensure!(end <= MAX_PUSH, "upload exceeds {MAX_PUSH} bytes");
            if !data.is_empty() {
                self.temp.as_file_mut().seek(SeekFrom::Start(offset))?;
                self.temp.as_file_mut().write_all(data)?;
                self.size = self.size.max(end);
            }
            Ok(data.len())
        })();
        if let Err(ref error) = result {
            self.error = Some(format!("{error:#}"));
        }
        result
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn finish(self, committer: &Committer) -> Result<String> {
        committer.commit(self)
    }
}

fn atomic_symlink(dir: &Path, target: &str, dest: &str) -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix(".latest-tmp-")
        .tempfile_in(dir)?
        .into_temp_path();
    fs::remove_file(&temp)?;
    symlink(target, &temp)?;
    fs::rename(&temp, dir.join(dest))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::Barrier;

    fn bucket(path: &Path) -> Bucket {
        Bucket {
            path: path.into(),
            mode: Mode::ReadWrite,
            extension: "yaml".into(),
            validator: Some(Validator::Yaml),
            ..Bucket::default()
        }
    }

    fn upload(bucket: &Bucket, host: &str, data: &[u8]) -> Result<Pusher> {
        let mut pusher = Pusher::new(bucket, host)?;
        pusher.write_at(data, 0)?;
        Ok(pusher)
    }

    fn commit(committer: &Committer, bucket: &Bucket, host: &str, data: &[u8]) -> Result<String> {
        upload(bucket, host, data)?.finish(committer)
    }

    fn contents(bucket: &Bucket, path: &str) -> Vec<u8> {
        let mut data = Vec::new();
        open(bucket, path).unwrap().read_to_end(&mut data).unwrap();
        data
    }

    #[test]
    fn versioned_by_host_preserves_bytes_and_latest_link() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            versioned: true,
            by_host: true,
            ..bucket(dir.path())
        };
        let committer = Committer::new();
        let data = b"a: 1\r\n# untouched formatting\r\n";
        let name = commit(&committer, &bucket, "web01", data).unwrap();
        let stamp = name.strip_suffix(".yaml").unwrap();
        assert_eq!(stamp.len(), 14);
        assert!(stamp.bytes().all(|byte| byte.is_ascii_digit()));
        assert_eq!(
            fs::read_link(dir.path().join("web01/latest.yaml")).unwrap(),
            Path::new(&name)
        );
        assert_eq!(contents(&bucket, "web01/latest.yaml"), data);
        assert_eq!(
            stat(&bucket, "web01/latest.yaml").unwrap().len(),
            data.len() as u64
        );
        assert!(commit(&committer, &bucket, "web01", b"foo: [bar").is_err());
        assert_eq!(contents(&bucket, "web01/latest.yaml"), data);
        assert_eq!(fs::read_dir(dir.path().join("web01")).unwrap().count(), 2);
    }

    #[test]
    fn reports_published_version_when_latest_update_fails() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            versioned: true,
            ..bucket(dir.path())
        };
        fs::create_dir(dir.path().join("latest.yaml")).unwrap();
        let stamp = "2006-01-02T15:04:05Z".parse::<Timestamp>().unwrap();
        let push = upload(&bucket, "", b"a: 1\n").unwrap();
        let error = Committer::new()
            .commit_with_timestamp(push, || stamp)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "published 20060102150405.yaml but could not update latest.yaml"
        );
        assert_eq!(contents(&bucket, "20060102150405.yaml"), b"a: 1\n");
    }

    #[test]
    fn latest_only_overwrites_and_validates_before_placement() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            extension: "json".into(),
            validator: Some(Validator::Json),
            ..bucket(dir.path())
        };
        let committer = Committer::new();
        assert_eq!(
            commit(&committer, &bucket, "ignored", b"{\"v\":1}").unwrap(),
            "latest.json"
        );
        commit(&committer, &bucket, "ignored", b"{\"v\":2}").unwrap();
        assert_eq!(contents(&bucket, "latest.json"), b"{\"v\":2}");
        assert!(commit(&committer, &bucket, "ignored", b"invalid").is_err());
        assert_eq!(contents(&bucket, "latest.json"), b"{\"v\":2}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(
            !fs::symlink_metadata(dir.path().join("latest.json"))
                .unwrap()
                .is_symlink()
        );
    }

    #[test]
    fn out_of_order_chunks_and_sparse_uploads() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            extension: "bin".into(),
            validator: Some(Validator::None),
            ..bucket(dir.path())
        };
        let committer = Committer::new();
        let mut pusher = Pusher::new(&bucket, "").unwrap();
        pusher.write_at(b"world", 6).unwrap();
        pusher.write_at(b"hello ", 0).unwrap();
        assert_eq!(pusher.size(), 11);
        pusher.finish(&committer).unwrap();
        assert_eq!(contents(&bucket, "latest.bin"), b"hello world");
        let mut pusher = Pusher::new(&bucket, "").unwrap();
        pusher.write_at(b"\xff", 2).unwrap();
        pusher.finish(&committer).unwrap();
        assert_eq!(contents(&bucket, "latest.bin"), b"\0\0\xff");
    }

    #[test]
    fn bad_offsets_are_sticky_and_temporary_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            extension: "bin".into(),
            validator: Some(Validator::None),
            ..bucket(dir.path())
        };
        for offset in [MAX_PUSH, 1 << 63, u64::MAX] {
            let mut pusher = Pusher::new(&bucket, "").unwrap();
            assert!(pusher.write_at(b"x", offset).is_err());
            pusher.write_at(b"okay", 0).unwrap();
            assert!(pusher.finish(&Committer::new()).is_err());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
        let mut pusher = Pusher::new(&bucket, "").unwrap();
        pusher.write_at(b"x", MAX_PUSH - 1).unwrap();
        pusher.finish(&Committer::new()).unwrap();
        assert_eq!(stat(&bucket, "latest.bin").unwrap().len(), MAX_PUSH);
        fs::remove_file(dir.path().join("latest.bin")).unwrap();
        drop(Pusher::new(&bucket, "").unwrap());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn same_second_pushes_collide_only_in_the_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            versioned: true,
            by_host: true,
            ..bucket(dir.path())
        };
        let committer = Committer::new();
        let stamp = "2006-01-02T15:04:05Z".parse::<Timestamp>().unwrap();
        let name = "20060102150405.yaml";
        let data = [b"a: 1\n", b"a: 2\n"];
        let pushes = data.map(|bytes| upload(&bucket, "web01", bytes).unwrap());
        let barrier = Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let (barrier, committer) = (&barrier, &committer);
            pushes
                .map(|pusher| {
                    scope.spawn(move || {
                        barrier.wait();
                        committer.commit_with_timestamp(pusher, || stamp)
                    })
                })
                .map(|thread| thread.join().unwrap())
        });
        let (saved, error, winner) = match results {
            [Ok(saved), Err(error)] => (saved, error, data[0]),
            [Err(error), Ok(saved)] => (saved, error, data[1]),
            results => panic!("expected one success and one collision, got {results:?}"),
        };
        assert_eq!(saved, name);
        assert_eq!(error.to_string(), format!("version {name} already exists"));
        assert_eq!(contents(&bucket, &format!("web01/{name}")), winner);
        assert_eq!(contents(&bucket, "web01/latest.yaml"), winner);
        assert_eq!(list(&bucket, "web01").unwrap().len(), 2);

        let push = upload(&bucket, "web02", b"a: 3\n").unwrap();
        assert_eq!(
            committer.commit_with_timestamp(push, || stamp).unwrap(),
            name
        );
        assert_eq!(contents(&bucket, "web02/latest.yaml"), b"a: 3\n");

        let push = upload(&bucket, "web01", b"a: 4\n").unwrap();
        let next = "2006-01-02T15:04:06Z".parse::<Timestamp>().unwrap();
        assert_eq!(
            committer.commit_with_timestamp(push, || next).unwrap(),
            "20060102150406.yaml"
        );
        assert_eq!(contents(&bucket, "web01/latest.yaml"), b"a: 4\n");
        assert_eq!(contents(&bucket, &format!("web01/{name}")), winner);
    }

    #[test]
    fn read_only_and_unsafe_host_names_fail() {
        let dir = tempfile::tempdir().unwrap();
        let read_only = Bucket {
            path: dir.path().into(),
            ..Bucket::default()
        };
        assert!(Pusher::new(&read_only, "host").is_err());
        let bucket = Bucket {
            by_host: true,
            ..bucket(dir.path())
        };
        for host in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(Pusher::new(&bucket, host).is_err(), "{host:?}");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn writable_bucket_without_validator_fails_before_creating_an_upload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bucket");
        let bucket = Bucket {
            validator: None,
            ..bucket(&path)
        };
        assert_eq!(
            Pusher::new(&bucket, "").unwrap_err().to_string(),
            "writable bucket requires validator"
        );
        assert!(meta(&bucket).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn operator_symlinks_work_for_reads_and_by_host_writes() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            by_host: true,
            ..bucket(dir.path())
        };
        fs::write(outside.path().join("secret"), b"secret").unwrap();
        symlink(outside.path(), dir.path().join("evil")).unwrap();
        assert_eq!(contents(&bucket, "evil/secret"), b"secret");
        assert_eq!(stat(&bucket, "evil/secret").unwrap().len(), 6);
        assert_eq!(list(&bucket, "evil").unwrap().len(), 1);
        commit(&Committer::new(), &bucket, "evil", b"a: 1\n").unwrap();
        assert_eq!(
            fs::read(outside.path().join("latest.yaml")).unwrap(),
            b"a: 1\n"
        );
        let full = safe_resolve(dir.path(), "../etc/passwd").unwrap();
        assert_eq!(full, dir.path().join("etc/passwd"));
        fs::create_dir(dir.path().join("real")).unwrap();
        fs::write(dir.path().join("real/file"), b"inside").unwrap();
        symlink(dir.path().join("real"), dir.path().join("absolute")).unwrap();
        assert_eq!(contents(&bucket, "absolute/file"), b"inside");
        commit(&Committer::new(), &bucket, "absolute", b"a: 1\n").unwrap();
        assert_eq!(contents(&bucket, "real/latest.yaml"), b"a: 1\n");
        symlink(
            outside.path().join("secret"),
            dir.path().join("real/latest.yaml.link"),
        )
        .unwrap();
        let entries = list(&bucket, "real").unwrap();
        assert!(
            entries
                .iter()
                .find(|entry| entry.name == "latest.yaml.link")
                .unwrap()
                .metadata
                .is_symlink()
        );
    }

    #[test]
    fn metadata_has_the_same_fields() {
        let bucket = Bucket {
            path: "/data".into(),
            mode: Mode::ReadWrite,
            versioned: true,
            by_host: true,
            extension: "yaml".into(),
            validator: Some(Validator::Yaml),
        };
        let document: serde_yaml_ng::Value =
            serde_yaml_ng::from_slice(&meta(&bucket).unwrap()).unwrap();
        assert_eq!(document["mode"], "rw");
        assert_eq!(document["versioned"], true);
        assert_eq!(document["byHost"], true);
        assert_eq!(document["extension"], "yaml");
        assert_eq!(document["validator"], "yaml");
        assert_eq!(document.as_mapping().unwrap().len(), 5);
        let read_only = Bucket {
            mode: Mode::ReadOnly,
            validator: Some(Validator::Json),
            ..Bucket::default()
        };
        let document: serde_yaml_ng::Value =
            serde_yaml_ng::from_slice(&meta(&read_only).unwrap()).unwrap();
        assert_eq!(document["mode"], "ro");
        assert_eq!(document["versioned"], false);
        assert_eq!(document["byHost"], false);
        assert!(document.get("extension").is_none());
        assert!(document.get("validator").is_none());
        assert_eq!(document.as_mapping().unwrap().len(), 3);
    }

    #[test]
    fn dangling_version_link_blocks_push_without_changing_latest() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Bucket {
            versioned: true,
            ..bucket(dir.path())
        };
        let old = "20060102150404.yaml";
        let name = "20060102150405.yaml";
        fs::write(dir.path().join(old), b"a: 1\n").unwrap();
        symlink(old, dir.path().join("latest.yaml")).unwrap();
        symlink("missing", dir.path().join(name)).unwrap();
        let push = upload(&bucket, "", b"a: 2\n").unwrap();
        let error = Committer::new()
            .commit_with_timestamp(push, || "2006-01-02T15:04:05Z".parse().unwrap())
            .unwrap_err();
        assert_eq!(error.to_string(), format!("version {name} already exists"));
        assert_eq!(
            fs::read_link(dir.path().join(name)).unwrap(),
            Path::new("missing")
        );
        assert_eq!(
            fs::read_link(dir.path().join("latest.yaml")).unwrap(),
            Path::new(old)
        );
        assert_eq!(contents(&bucket, "latest.yaml"), b"a: 1\n");
        assert_eq!(list(&bucket, "").unwrap().len(), 3);
    }
}
