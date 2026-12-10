use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    sync::Arc,
};

use russh_sftp::{
    protocol::*,
    server::{Handler, StatusReply},
};
use tokio_util::task::task_tracker::TaskTrackerToken;

use super::fs::{self, Resolved, View};
use crate::{Result, store};

enum Opened {
    File(File),
    Meta(Vec<u8>),
    Directory {
        entries: std::vec::IntoIter<russh_sftp::protocol::File>,
        attrs: FileAttributes,
    },
    Upload(store::Pusher),
}

struct State {
    view: View,
    committer: Arc<store::Committer>,
    handles: HashMap<SftpHandle, Opened>,
    next: u64,
    // Drop the token after the handles so disconnect waits for upload cleanup.
    _tracked: TaskTrackerToken,
}

impl State {
    fn insert(&mut self, id: u32, opened: Opened) -> Handle {
        self.next += 1;
        let handle: SftpHandle = self.next.to_string().into();
        self.handles.insert(handle.clone(), opened);
        Handle { id, handle }
    }
}

pub(super) struct Sftp {
    state: Option<State>,
}

impl Sftp {
    pub fn new(view: View, committer: Arc<store::Committer>, token: TaskTrackerToken) -> Self {
        Self {
            state: Some(State {
                view,
                committer,
                handles: HashMap::new(),
                next: 0,
                _tracked: token,
            }),
        }
    }

    async fn blocking<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T, StatusReply> {
        let mut state = self.state.take().expect("SFTP requests are serialized");
        let (state, result) = tokio::task::spawn_blocking(move || {
            let result = f(&mut state);
            (state, result)
        })
        .await
        .map_err(|e| StatusCode::Failure.with_message(e.to_string()))?;
        self.state = Some(state);
        result.map_err(status_error)
    }
}

impl Drop for Sftp {
    fn drop(&mut self) {
        // Only CLOSE publishes a validated file.
        if let Some(state) = self.state.take() {
            tokio::task::spawn_blocking(move || drop(state));
        }
    }
}

fn status_error(error: anyhow::Error) -> StatusReply {
    let code = match error
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
    {
        Some(std::io::ErrorKind::NotFound) => StatusCode::NoSuchFile,
        Some(std::io::ErrorKind::PermissionDenied) => StatusCode::PermissionDenied,
        Some(std::io::ErrorKind::UnexpectedEof) => StatusCode::Eof,
        _ => StatusCode::Failure,
    };
    code.with_message(format!("{error:#}"))
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

fn eof() -> anyhow::Error {
    std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()
}

impl Handler for Sftp {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::PermissionDenied.into()
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        self.blocking(move |s| {
            let write = flags.intersects(
                OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            );
            if write && s.view.host.is_none() {
                return Err(fs::denied());
            }
            let Resolved::Bucket {
                bucket,
                sub,
                meta,
                push,
            } = s.view.resolve(&path)?
            else {
                return Err(fs::invalid());
            };
            let opened = if write {
                if !push || !bucket.writable() {
                    return Err(fs::denied());
                }
                Opened::Upload(store::Pusher::new(bucket, s.view.host.as_deref().unwrap())?)
            } else if flags.contains(OpenFlags::READ) {
                if push {
                    return Err(fs::denied());
                }
                if meta {
                    Opened::Meta(store::meta(bucket)?)
                } else {
                    Opened::File(store::open(bucket, &sub)?)
                }
            } else {
                return Err(fs::invalid());
            };
            Ok(s.insert(id, opened))
        })
        .await
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.blocking(move |s| {
            let opened = s.handles.remove(&handle).ok_or_else(fs::invalid)?;
            if let Opened::Upload(pusher) = opened {
                pusher.finish(&s.committer)?;
            }
            Ok(ok(id))
        })
        .await
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        self.blocking(move |s| {
            let opened = s.handles.get_mut(&handle).ok_or_else(fs::invalid)?;
            let mut data = vec![0; len.min(32768) as usize];
            let n = match opened {
                Opened::File(file) => {
                    file.seek(SeekFrom::Start(offset))?;
                    file.read(&mut data)?
                }
                Opened::Meta(bytes) => {
                    let offset = usize::try_from(offset).map_err(|_| eof())?;
                    let bytes = bytes.get(offset..).ok_or_else(eof)?;
                    let n = bytes.len().min(data.len());
                    data[..n].copy_from_slice(&bytes[..n]);
                    n
                }
                _ => return Err(fs::invalid()),
            };
            if n == 0 {
                return Err(eof());
            }
            data.truncate(n);
            Ok(Data { id, data })
        })
        .await
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        self.blocking(move |s| {
            let opened = s.handles.get_mut(&handle).ok_or_else(fs::invalid)?;
            let Opened::Upload(pusher) = opened else {
                return Err(fs::invalid());
            };
            pusher.write_at(&data, offset)?;
            Ok(ok(id))
        })
        .await
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.blocking(move |s| {
            Ok(Attrs {
                id,
                attrs: s.view.stat(&path)?,
            })
        })
        .await
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        self.blocking(move |s| {
            let opened = s.handles.get(&handle).ok_or_else(fs::invalid)?;
            let attrs = match opened {
                Opened::File(file) => fs::attributes(&file.metadata()?),
                Opened::Meta(bytes) => fs::virtual_attrs(bytes.len() as u64, 0o100444),
                Opened::Directory { attrs, .. } => attrs.clone(),
                Opened::Upload(pusher) => fs::virtual_attrs(pusher.size(), 0o100200),
            };
            Ok(Attrs { id, attrs })
        })
        .await
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        self.blocking(move |s| {
            let entries = s.view.list(&path)?.into_iter();
            let attrs = s.view.stat(&path)?;
            Ok(s.insert(id, Opened::Directory { entries, attrs }))
        })
        .await
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        self.blocking(move |s| {
            let opened = s.handles.get_mut(&handle).ok_or_else(fs::invalid)?;
            let Opened::Directory { entries, .. } = opened else {
                return Err(fs::invalid());
            };
            let files: Vec<_> = entries.take(100).collect();
            if files.is_empty() {
                return Err(eof());
            }
            Ok(Name { id, files })
        })
        .await
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![russh_sftp::protocol::File::dummy(fs::clean(&path))],
        })
    }

    async fn readlink(&mut self, _: u32, _: String) -> Result<Name, Self::Error> {
        Err(status_error(fs::invalid()))
    }

    async fn extended(&mut self, _: u32, _: String, _: Vec<u8>) -> Result<Packet, Self::Error> {
        Err(StatusCode::OpUnsupported.into())
    }
}
