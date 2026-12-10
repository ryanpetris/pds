use std::{convert::Infallible, io, os::unix::fs::MetadataExt, path::PathBuf, sync::Arc};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioIo, TokioTimer};
use jiff::{SignedDuration, Timestamp, civil::datetime};
use serde::Serialize;
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tower_http::services::ServeFile;

use super::{
    Server,
    fs::{Resolved, View},
};
use crate::{Result, store};

/// Streaming HTTP body returned by `Server::http_response`.
pub type HttpBody = UnsyncBoxBody<Bytes, io::Error>;

fn full(bytes: impl Into<Bytes>) -> HttpBody {
    Full::new(bytes.into())
        .map_err(|never: Infallible| match never {})
        .boxed_unsync()
}

fn response(
    status: StatusCode,
    content_type: &str,
    bytes: Vec<u8>,
    head: bool,
) -> Response<HttpBody> {
    let len = bytes.len();
    let mut response = Response::new(if head {
        full(Bytes::new())
    } else {
        full(bytes)
    });
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, len.into());
    response
}

fn error(status: StatusCode, text: &str, head: bool) -> Response<HttpBody> {
    let mut response = response(
        status,
        "text/plain; charset=utf-8",
        format!("{text}\n").into_bytes(),
        head,
    );
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}

fn store_error(err: anyhow::Error, head: bool) -> Response<HttpBody> {
    match err.downcast_ref::<io::Error>().map(io::Error::kind) {
        Some(io::ErrorKind::NotFound) => error(StatusCode::NOT_FOUND, "not found", head),
        Some(io::ErrorKind::PermissionDenied) => error(StatusCode::FORBIDDEN, "forbidden", head),
        _ => error(StatusCode::INTERNAL_SERVER_ERROR, "internal error", head),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    name: String,
    size: u64,
    is_dir: bool,
    mod_time: String,
}

enum Prepared {
    Bytes(&'static str, Vec<u8>),
    File(PathBuf),
    MissingPush,
}

fn prepare(config: Arc<crate::config::Server>, path: &str) -> Result<Prepared> {
    let view = View { config, host: None };
    match view.resolve(path)? {
        Resolved::Bucket { push: true, .. } => return Ok(Prepared::MissingPush),
        Resolved::Bucket {
            bucket, meta: true, ..
        } => return Ok(Prepared::Bytes("application/yaml", store::meta(bucket)?)),
        Resolved::Bucket { bucket, sub, .. } => {
            let path = store::safe_resolve(&bucket.path, &sub)?;
            let entries = match store::list_path(&path) {
                Ok(entries) => entries,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|err| err.kind() == io::ErrorKind::NotADirectory) =>
                {
                    return Ok(Prepared::File(path));
                }
                Err(err) => return Err(err),
            };
            let mut listing = Vec::with_capacity(entries.len());
            for entry in entries {
                listing.push(Entry {
                    name: entry.name.to_string_lossy().into_owned(),
                    size: entry.metadata.len(),
                    is_dir: entry.metadata.is_dir(),
                    mod_time: format_mtime(entry.metadata.mtime())?,
                });
            }
            if sub.is_empty() {
                listing.push(Entry {
                    name: crate::config::NAME_META.into(),
                    size: store::meta(bucket)?.len() as u64,
                    is_dir: false,
                    mod_time: "1970-01-01T00:00:00Z".into(),
                });
            }
            return json(listing);
        }
        _ => (),
    }
    let entries: Vec<_> = view
        .list(path)?
        .into_iter()
        .map(|file| Entry {
            name: file.filename,
            size: file.attrs.size.unwrap_or(0),
            is_dir: file.attrs.permissions.unwrap_or(0) & 0o170000 == 0o40000,
            mod_time: Timestamp::from_second(i64::from(file.attrs.mtime.unwrap_or(0)))
                .unwrap()
                .to_string(),
        })
        .collect();
    json(entries)
}

fn format_mtime(seconds: i64) -> Result<String> {
    let utc = datetime(1970, 1, 1, 0, 0, 0, 0).checked_add(SignedDuration::from_secs(seconds))?;
    Ok(format!("{utc}Z"))
}

#[test]
fn directory_mtime_covers_the_last_day_of_year_9999() {
    assert_eq!(
        format_mtime(253_402_300_799).unwrap(),
        "9999-12-31T23:59:59Z"
    );
    assert!(format_mtime(253_402_300_800).is_err());
}

fn json(entries: Vec<Entry>) -> Result<Prepared> {
    let mut bytes = serde_json::to_vec(&entries)?;
    bytes.push(b'\n');
    Ok(Prepared::Bytes("application/json", bytes))
}

impl Server {
    /// Handle one read-only HTTP request. The HTTP listener uses this same handler.
    pub async fn http_response<B>(&self, request: Request<B>) -> Response<HttpBody> {
        let (parts, _) = request.into_parts();
        let head = parts.method == Method::HEAD;
        if !head && parts.method != Method::GET {
            return error(StatusCode::METHOD_NOT_ALLOWED, "read-only", false);
        }
        if !self.config.allow_anonymous {
            return error(StatusCode::FORBIDDEN, "forbidden", head);
        }
        let path = percent_encoding::percent_decode_str(parts.uri.path())
            .decode_utf8_lossy()
            .into_owned();
        let config = self.config.clone();
        let result = tokio::task::spawn_blocking(move || prepare(config, &path)).await;
        match result {
            Ok(Ok(Prepared::Bytes(mime, bytes))) => response(StatusCode::OK, mime, bytes, head),
            Ok(Ok(Prepared::File(path))) => {
                match ServeFile::new(path)
                    .try_call(Request::from_parts(parts, ()))
                    .await
                {
                    Ok(response) => response.map(BodyExt::boxed_unsync),
                    Err(err) => store_error(err.into(), head),
                }
            }
            Ok(Ok(Prepared::MissingPush)) => {
                error(StatusCode::NOT_FOUND, "404 page not found", head)
            }
            Ok(Err(err)) => store_error(err, head),
            Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "internal error", head),
        }
    }

    pub(super) async fn accept_http(
        &self,
        listener: TcpListener,
        stop: CancellationToken,
    ) -> Result<()> {
        let mut connections = JoinSet::new();
        let result = loop {
            tokio::select! {
                _ = stop.cancelled() => break Ok(()),
                _ = connections.join_next(), if !connections.is_empty() => (),
                accepted = listener.accept() => {
                    let socket = match accepted { Ok((socket, _)) => socket, Err(error) => break Err(error.into()) };
                    let server = self.clone();
                    connections.spawn(async move {
                        let service = hyper::service::service_fn(move |request| {
                            let server = server.clone();
                            async move { Ok::<_, Infallible>(server.http_response(request).await) }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .timer(TokioTimer::new()).header_read_timeout(super::HANDSHAKE_TIMEOUT)
                            .serve_connection(TokioIo::new(socket), service).await;
                    });
                }
            }
        };
        connections.shutdown().await;
        result
    }
}
