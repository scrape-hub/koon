pub use http::Method;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::{
    Body, Client, CookieParams, Error, Multipart, PartitionKey, ProxyServer, ProxyServerConfig,
    RequestOptions, StreamingResponse,
};

/// Polls `fut` once inside `runtime` with a waker that does nothing: the result if it is ready,
/// else the future, pinned, to be awaited or spawned as it is. Nothing it did is lost.
pub fn try_now<F: Future>(
    runtime: &tokio::runtime::Handle,
    fut: F,
) -> Result<F::Output, Pin<Box<F>>> {
    let mut fut = Box::pin(fut);
    match poll_now(runtime, fut.as_mut()) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(fut),
    }
}

/// A boxed future of a read, as [`Parked`] keeps one.
pub type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// A read that was polled once and found not ready, kept to be gone on with: dropping it would
/// lose what it had read already.
pub struct Parked<T>(Mutex<Option<Boxed<T>>>);

impl<T> Default for Parked<T> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<T> Parked<T> {
    /// The parked read, else `make()`.
    pub fn next(&self, make: impl FnOnce() -> Boxed<T>) -> Boxed<T> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(make)
    }

    /// The result of the read, polled once inside `runtime`; `None` when it is not ready, and
    /// [`next`](Self::next) then goes on with it.
    pub fn try_now(
        &self,
        runtime: &tokio::runtime::Handle,
        make: impl FnOnce() -> Boxed<T>,
    ) -> Option<T> {
        let mut read = self.next(make);
        match poll_now(runtime, read.as_mut()) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => {
                *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(read);
                None
            }
        }
    }

    /// Drops the parked read.
    pub fn clear(&self) {
        drop(self.0.lock().unwrap_or_else(PoisonError::into_inner).take());
    }
}

fn poll_now<F: Future + ?Sized>(
    runtime: &tokio::runtime::Handle,
    fut: Pin<&mut F>,
) -> Poll<F::Output> {
    let _enter = runtime.enter();
    fut.poll(&mut Context::from_waker(Waker::noop()))
}

/// The fields of a Playwright/CDP cookie as a binding read them; each binding decides which
/// of its partition key forms gives `top_level_site` and `cross_site_ancestor`.
#[derive(Default)]
pub struct CookieFields {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub url: Option<String>,
    pub expires: Option<f64>,
    pub http_only: Option<bool>,
    pub secure: Option<bool>,
    pub same_site: Option<String>,
    pub host_only: Option<bool>,
    pub top_level_site: Option<String>,
    pub cross_site_ancestor: Option<bool>,
    pub partition_key_opaque: Option<bool>,
}

impl From<CookieFields> for CookieParams {
    fn from(c: CookieFields) -> Self {
        Self {
            name: c.name,
            value: c.value,
            domain: c.domain,
            path: c.path,
            url: c.url,
            expires: c.expires,
            http_only: c.http_only.unwrap_or(false),
            secure: c.secure.unwrap_or(false),
            same_site: c.same_site,
            host_only: c.host_only,
            partition_key: PartitionKey::from_export(
                c.top_level_site,
                c.cross_site_ancestor,
                c.partition_key_opaque == Some(true),
            ),
        }
    }
}

/// A cookie as `cookies()` returns it, in the shape `set_cookies()` takes.
pub struct ExportedCookie {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub expires: Option<f64>,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
    pub host_only: Option<bool>,
    /// The top-level site of a partitioned cookie.
    pub partition_key: Option<String>,
}

impl From<CookieParams> for ExportedCookie {
    fn from(c: CookieParams) -> Self {
        Self {
            name: c.name,
            value: c.value,
            domain: c.domain,
            path: c.path,
            expires: c.expires,
            http_only: c.http_only,
            secure: c.secure,
            same_site: c.same_site,
            host_only: c.host_only,
            partition_key: c
                .partition_key
                .as_ref()
                .and_then(PartitionKey::top_level_site)
                .map(String::from),
        }
    }
}

/// One field of a multipart form: `value` (text) or `file_data`.
#[derive(Default)]
pub struct FormField {
    pub name: String,
    pub value: Option<String>,
    pub file_data: Option<Vec<u8>>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
}

/// The binding's own words for a field with both or neither of `value` and `file_data`, given
/// the field's name.
pub struct FieldErrors {
    pub both: fn(&str) -> String,
    pub neither: fn(&str) -> String,
}

/// The form of `fields`; the error is the message of the first field that is invalid.
///
/// # Errors
/// A field with both or neither of `value` and `file_data`.
pub fn build_multipart(
    fields: impl IntoIterator<Item = FormField>,
    errors: &FieldErrors,
) -> Result<Multipart, String> {
    fields
        .into_iter()
        .try_fold(Multipart::new(), |form, field| {
            match (field.file_data, field.value) {
                (Some(_), Some(_)) => Err((errors.both)(&field.name)),
                (Some(data), None) => Ok(form.file(
                    field.name,
                    field.filename.unwrap_or_else(|| "file".into()),
                    field
                        .content_type
                        .unwrap_or_else(|| "application/octet-stream".into()),
                    data,
                )),
                (None, Some(value)) => Ok(form.text(field.name, value)),
                (None, None) => Err((errors.neither)(&field.name)),
            }
        })
}

/// The body of `form` as `client`'s browser builds it, with its Content-Type set in `options`
/// in place of any other: the request is then sent like any other.
pub fn encode_multipart(client: &Client, form: Multipart, options: &mut RequestOptions) -> Body {
    let (body, content_type) = form.build_with(client.boundary_style());
    options
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
    options.headers.push(("content-type".into(), content_type));
    body.into()
}

pub type Chunk = Result<Option<Vec<u8>>, Error>;

/// A streaming response's body behind the lock, the cancel signal and the byte counter the three
/// bindings keep for it.
pub struct StreamState {
    stream: Arc<tokio::sync::Mutex<Option<StreamingResponse>>>,
    received: Arc<AtomicU64>,
    closed: tokio::sync::watch::Sender<bool>,
    consumed: &'static str,
    parked: Parked<Chunk>,
}

impl StreamState {
    /// `consumed` is the message of the error a read after `collect` or `cancel` fails with.
    pub fn new(response: StreamingResponse, consumed: &'static str) -> Self {
        Self {
            received: Arc::new(AtomicU64::new(response.bytes_received())),
            stream: Arc::new(tokio::sync::Mutex::new(Some(response))),
            closed: tokio::sync::watch::Sender::new(false),
            consumed,
            parked: Parked::default(),
        }
    }

    fn consumed(consumed: &str) -> Error {
        Error::Body(consumed.into(), None)
    }

    /// Bytes received so far (headers + body chunks read).
    pub fn bytes_received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    /// The next chunk (`None` at the end of the body); the read
    /// [`try_next_chunk`](Self::try_next_chunk) left pending goes on first. `cancel` ends a pending
    /// read with the `consumed` error and drops the body.
    pub fn next_chunk(&self) -> Boxed<Chunk> {
        self.parked.next(|| self.read())
    }

    fn read(&self) -> Boxed<Chunk> {
        let (stream, received, consumed) =
            (self.stream.clone(), self.received.clone(), self.consumed);
        let mut closed = self.closed.subscribe();
        Box::pin(async move {
            let mut guard = stream.lock().await;
            let read = {
                let resp = guard.as_mut().ok_or_else(|| Self::consumed(consumed))?;
                tokio::select! {
                    chunk = resp.next_chunk() => Some(chunk),
                    _ = closed.wait_for(|closed| *closed) => None,
                }
            };
            let Some(chunk) = read else {
                guard.take();
                return Err(Self::consumed(consumed));
            };
            let chunk = chunk.transpose()?;
            if let Some(resp) = guard.as_ref() {
                received.store(resp.bytes_received(), Ordering::Relaxed);
            }
            Ok(chunk)
        })
    }

    /// [`next_chunk`](Self::next_chunk) polled once inside `runtime`: its result when it is
    /// ready, else `None`, and the next call of `next_chunk` or this goes on with the same read.
    pub fn try_next_chunk(&self, runtime: &tokio::runtime::Handle) -> Option<Chunk> {
        self.parked.try_now(runtime, || self.read())
    }

    /// The rest of the body; consumes the stream.
    pub fn collect(&self) -> impl Future<Output = Result<Vec<u8>, Error>> + Send + 'static {
        let (stream, received, consumed) =
            (self.stream.clone(), self.received.clone(), self.consumed);
        let mut closed = self.closed.subscribe();
        async move {
            let mut resp = stream
                .lock()
                .await
                .take()
                .ok_or_else(|| Self::consumed(consumed))?;
            let body = tokio::select! {
                body = resp.collect_body() => body,
                _ = closed.wait_for(|closed| *closed) => return Err(Self::consumed(consumed)),
            };
            received.store(resp.bytes_received(), Ordering::Relaxed);
            body
        }
    }

    /// Drops the rest of the body: a read still pending and every later one fail.
    pub fn cancel(&self) {
        self.closed.send_replace(true);
        self.parked.clear();
        if let Ok(mut guard) = self.stream.try_lock() {
            guard.take();
        }
    }

    /// Decodes the body's Content-Encoding from now on ([`StreamingResponse::decode_content`]),
    /// before the first read.
    ///
    /// # Errors
    /// A read is going on, or the body is gone.
    pub fn decode_content(&self) -> Result<bool, Error> {
        let mut guard = self
            .stream
            .try_lock()
            .map_err(|_| Error::Body("the response body is being read".into(), None))?;
        let resp = guard
            .as_mut()
            .ok_or_else(|| Self::consumed(self.consumed))?;
        Ok(resp.decode_content())
    }
}

/// How a binding reads the body of a response whose head has arrived, into a buffer of its own
/// where that saves holding it twice.
pub enum BodyPlan {
    /// A body of this length, not encoded, to read straight into a buffer
    /// ([`StreamingResponse::next_chunk_by_deadline`]).
    Direct(usize),
    /// A compressed body that decodes to `len` bytes: [`StreamingResponse::decode_into`] a buffer
    /// of that length, or [`StreamingResponse::decode_collected`] when that fails.
    Encoded {
        raw: Vec<u8>,
        len: usize,
        encoding: String,
    },
    /// The whole body, decoded.
    Buffered(Vec<u8>),
}

/// Decides how the body of `response` is read, and reads what has to be read here. `head` says
/// whether the request was a HEAD.
///
/// # Errors
/// As [`StreamingResponse::collect_decoded`].
pub async fn plan_body(response: &mut StreamingResponse, head: bool) -> Result<BodyPlan, Error> {
    if let Some(body) = response.take_page_body().await {
        return body.map(BodyPlan::Buffered);
    }
    if let Some(len) = response.direct_body_len(head) {
        return Ok(BodyPlan::Direct(len));
    }
    let raw = response.collect_raw().await?;
    match response
        .decoded_len(&raw)
        .zip(response.content_encoding().map(str::to_string))
    {
        Some((len, encoding)) => Ok(BodyPlan::Encoded { raw, len, encoding }),
        None => response.decode_collected(raw).await.map(BodyPlan::Buffered),
    }
}

type RunningServer = Arc<Mutex<Option<ProxyServer>>>;

static RUNNING: Mutex<Vec<RunningServer>> = Mutex::new(Vec::new());

/// A started proxy server that runs until [`shutdown`](Self::shutdown), whatever becomes of the
/// handle.
pub struct ProxyHandle {
    server: RunningServer,
    pub port: u16,
    pub url: String,
    pub ca_cert_path: String,
    pub ca_cert_pem: Vec<u8>,
}

impl ProxyHandle {
    /// # Errors
    /// As [`ProxyServer::start`].
    pub async fn start(config: ProxyServerConfig) -> Result<Self, Error> {
        let server = ProxyServer::start(config).await?;
        let handle = Self {
            port: server.port(),
            url: server.url(),
            ca_cert_path: server.ca_cert_path().to_string_lossy().into_owned(),
            ca_cert_pem: server.ca_cert_pem()?,
            server: Arc::new(Mutex::new(Some(server))),
        };
        RUNNING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(handle.server.clone());
        Ok(handle)
    }

    /// Stops accepting and closes every open connection. Calling it again does nothing.
    pub fn shutdown(&self) {
        RUNNING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|running| !Arc::ptr_eq(running, &self.server));
        let server = self
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(server) = server {
            server.shutdown();
        }
    }
}
