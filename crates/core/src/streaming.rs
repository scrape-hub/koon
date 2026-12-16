use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use crate::client::body::{Delivery, ResponseParts};
use crate::client::headers::header_value;
use crate::client::page_limits::PageLimits;
use crate::client::response::{Allowance, decompress_body_pooled};
use crate::client::{ContentDecoder, HttpResponse};
use crate::error::{Error, Phase};

const DIRECT_BODY_MIN: u64 = 1 << 20;

/// A streaming HTTP response that delivers the body in chunks. Unlike
/// [`HttpResponse`], the body is not buffered: each
/// [`next_chunk()`](StreamingResponse::next_chunk) reads from the connection, so a slow consumer
/// applies backpressure to the server. Dropping the response closes (HTTP/1.1) or resets (HTTP/2,
/// HTTP/3) the stream. Redirects are followed and cookies stored before the response is returned,
/// like for buffered requests; the body arrives as sent, not decompressed, unless
/// [`decode_content()`](StreamingResponse::decode_content) is called.
pub struct StreamingResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers as (name, value) pairs.
    pub headers: Vec<(String, String)>,
    /// HTTP version used (e.g. "h2", "HTTP/1.1", "h3").
    pub version: String,
    /// The final URL after following redirects.
    pub url: String,
    /// Remote IP address of the peer (the proxy when one is used).
    pub remote_address: Option<String>,
    /// Whether the TLS handshake of the connection resumed a session.
    pub tls_resumed: bool,
    /// Whether an existing pooled connection was reused.
    pub connection_reused: bool,
    /// Headers of the final request as sent, in wire order and casing.
    pub request_headers: Vec<(String, String)>,
    /// The redirect this response asks for when the client did not follow it, to follow it with
    /// [`RequestOptions::redirect`](crate::RequestOptions::redirect).
    pub redirect: Option<crate::Redirect>,
    body: Delivery,
    idle_timeout: Duration,
    head_at: std::time::Instant,
    head_bytes: u64,
    bytes_sent: u64,
    decoder: Option<ContentDecoder>,
    max_body: u64,
    pub(crate) deadline: Option<tokio::time::Instant>,
    page_decode: Option<Box<PageDecode>>,
}

enum PageDecode {
    Whole {
        body: Vec<u8>,
        raw: usize,
    },
    Started {
        decoded: Vec<u8>,
        decoder: ContentDecoder,
        fed: usize,
        raw: usize,
    },
}

const DECODE_STEP: usize = 8 * 1024;

impl StreamingResponse {
    pub(crate) fn new(
        parts: ResponseParts,
        url: String,
        idle_timeout: Duration,
        total_received: Arc<AtomicU64>,
        max_body: u64,
    ) -> Self {
        Self {
            status: parts.status,
            headers: parts.headers,
            version: parts.version.to_string(),
            url,
            remote_address: parts.info.peer_addr,
            tls_resumed: parts.info.tls_resumed,
            connection_reused: parts.connection_reused,
            request_headers: parts.request_headers,
            redirect: None,
            body: Delivery::new(parts.body, total_received),
            idle_timeout,
            head_at: parts.head_at,
            head_bytes: parts.head_bytes,
            bytes_sent: parts.bytes_sent,
            decoder: None,
            max_body,
            deadline: None,
            page_decode: None,
        }
    }

    pub(crate) const fn head_at(&self) -> std::time::Instant {
        self.head_at
    }

    fn wait_end(&self) -> tokio::time::Instant {
        let at = tokio::time::Instant::now() + self.idle_timeout;
        self.deadline.map_or(at, |deadline| deadline.min(at))
    }

    async fn read_ahead(&mut self, limit: usize) -> Result<bool, Error> {
        while self.body.ahead_len() <= limit {
            let at = self.wait_end();
            let more = tokio::time::timeout_at(at, self.body.push_ahead())
                .await
                .map_err(|_| Error::Timeout)
                .and_then(|more| more)
                .map_err(|e| e.in_phase(Phase::Body))?;
            if !more {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn decode_ahead(&self, limit: usize) -> Option<PageDecode> {
        let raw = self.body.ahead_len();
        let Some(mut decoder) =
            ContentDecoder::for_headers(&self.headers).map(|d| d.limit(self.max_body))
        else {
            let mut body = Vec::with_capacity(raw);
            for chunk in self.body.ahead() {
                body.extend_from_slice(chunk);
            }
            return Some(PageDecode::Whole { body, raw });
        };
        let mut decoded = Vec::new();
        let mut fed = 0;
        for chunk in self.body.ahead() {
            for piece in chunk.chunks(DECODE_STEP) {
                decoded.extend(decoder.decode(piece).ok()?);
                fed += piece.len();
                if decoded.len() > limit {
                    return Some(PageDecode::Started {
                        decoded,
                        decoder,
                        fed,
                        raw,
                    });
                }
            }
        }
        decoded.extend(decoder.finish().ok()?);
        Some(PageDecode::Whole { body: decoded, raw })
    }

    pub(crate) async fn page(&mut self, limit: usize) -> Result<Option<HttpResponse>, Error> {
        if !self.read_ahead(limit).await? {
            return Ok(None);
        }
        let raw_len = self.body.ahead_len();
        if !matches!(self.page_decode.as_deref(), Some(PageDecode::Whole { raw, .. }) if *raw == raw_len)
        {
            self.page_decode = self.decode_ahead(limit).map(Box::new);
        }
        let Some(PageDecode::Whole { body, .. }) = self.page_decode.as_deref() else {
            return Ok(None);
        };
        if body.len() > limit {
            return Ok(None);
        }
        let body = body.clone();
        Ok(Some(HttpResponse {
            status: self.status,
            headers: self.headers.clone(),
            body,
            version: self.version.clone(),
            url: self.url.clone(),
            bytes_sent: 0,
            bytes_received: self.bytes_received() + self.body.ahead_len() as u64,
            tls_resumed: self.tls_resumed,
            connection_reused: self.connection_reused,
            remote_address: self.remote_address.clone(),
            request_headers: self.request_headers.clone(),
            redirect: None,
        }))
    }

    pub(crate) fn leave_page(&mut self) {
        self.page_decode = None;
        self.body.skip_ahead();
    }

    fn take_page_decode(&mut self) -> Option<PageDecode> {
        let decode = *self.page_decode.take()?;
        let raw = match &decode {
            PageDecode::Whole { raw, .. } | PageDecode::Started { raw, .. } => *raw,
        };
        (self.body.ahead_len() == raw).then_some(decode)
    }

    pub(crate) async fn take_page_body(&mut self) -> Option<Result<Vec<u8>, Error>> {
        match self.take_page_decode()? {
            PageDecode::Whole { body, .. } => {
                self.body.skip_ahead();
                Some(Ok(body))
            }
            PageDecode::Started {
                mut decoded,
                mut decoder,
                fed,
                ..
            } => {
                let raw = match self.collect_within(self.max_body, None).await {
                    Ok(raw) => raw,
                    Err(e) => return Some(Err(e)),
                };
                let rest = tokio::task::spawn_blocking(move || {
                    let mut rest = decoder.decode(&raw[fed..])?;
                    rest.extend(decoder.finish()?);
                    Ok::<_, Error>(rest)
                })
                .await
                .map_err(|e| Error::Io(std::io::Error::other(e)))
                .and_then(|rest| rest)
                .map_err(|e| e.in_phase(Phase::Body));
                Some(rest.map(|rest| {
                    decoded.extend(rest);
                    decoded
                }))
            }
        }
    }

    pub(crate) async fn into_response(
        mut self,
        limits: Option<&PageLimits>,
    ) -> Result<HttpResponse, Error> {
        if limits.is_none()
            && let Some(body) = self.take_page_body().await
        {
            return body.map(|body| self.into_buffered(body));
        }
        let budget = limits.and_then(|page| page.budget.as_deref());
        let raw = self
            .collect_within(limits.map_or(self.max_body, |page| page.max_body), budget)
            .await?;
        let raw_len = raw.len() as u64;
        let max = limits.map_or(self.max_body, |page| {
            page.budget.as_ref().map_or(page.max_body, |budget| {
                page.max_body.min(raw_len + budget.left())
            })
        });
        let allowance = limits
            .and_then(|page| page.budget.clone())
            .map(|budget| Allowance {
                budget,
                credit: raw_len,
            });
        let encoding = header_value(&self.headers, "content-encoding").map(str::to_string);
        let body = decompress_body_pooled(raw, encoding, max, allowance)
            .await
            .map_err(|e| e.in_phase(Phase::Body))?;
        Ok(self.into_buffered(body))
    }

    fn into_buffered(self, body: Vec<u8>) -> HttpResponse {
        HttpResponse {
            status: self.status,
            headers: self.headers,
            body,
            version: self.version,
            url: self.url,
            bytes_sent: self.bytes_sent,
            bytes_received: self.head_bytes + self.body.delivered(),
            tls_resumed: self.tls_resumed,
            connection_reused: self.connection_reused,
            remote_address: self.remote_address,
            request_headers: self.request_headers,
            redirect: self.redirect,
        }
    }

    /// Approximate bytes sent for this request (headers + body).
    /// The most bytes a decoded or collected body may have
    /// ([`ClientBuilder::max_response_body`](crate::client::ClientBuilder::max_response_body)).
    #[must_use]
    pub const fn max_body(&self) -> u64 {
        self.max_body
    }

    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// Approximate bytes received for this response so far (headers + body chunks read).
    pub fn bytes_received(&self) -> u64 {
        self.head_bytes + self.body.delivered()
    }

    /// Decode the body's Content-Encoding (gzip, deflate, br, zstd and stacked codings) from now
    /// on: [`next_chunk()`](Self::next_chunk) and [`collect_body()`](Self::collect_body) then
    /// return decoded data, and fail with [`Error::Io`] on data that does not decode or a
    /// compressed stream cut off. Call before reading the first chunk; `headers` stay as received.
    /// Returns whether there is anything to decode: `false` without a Content-Encoding (or only
    /// `identity`) and for a coding koon does not know, whose body then arrives as is.
    pub fn decode_content(&mut self) -> bool {
        self.decoder = ContentDecoder::for_headers(&self.headers).map(|d| d.limit(self.max_body));
        self.decoder.is_some()
    }

    /// The length of a body that a binding can read straight into a buffer of its own: one of a
    /// known size of at least 1 MiB (and at most
    /// [`max_body`](Self::max_body)) that is not encoded, has no transfer coding and is not
    /// bodiless. `head` says whether the request was a HEAD. Read it with
    /// [`next_chunk_by_deadline`](Self::next_chunk_by_deadline); any other body goes through
    /// [`collect_decoded`](Self::collect_decoded).
    #[must_use]
    pub fn direct_body_len(&self, head: bool) -> Option<usize> {
        if head || matches!(self.status, 100..=199 | 204 | 304) {
            return None;
        }
        if header_value(&self.headers, "transfer-encoding").is_some() {
            return None;
        }
        let encoded = header_value(&self.headers, "content-encoding")
            .is_some_and(|e| !e.trim().eq_ignore_ascii_case("identity"));
        header_value(&self.headers, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|len| !encoded && (DIRECT_BODY_MIN..=self.max_body).contains(len))
            .and_then(|len| usize::try_from(len).ok())
    }

    fn body_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::from_std(self.head_at) + self.idle_timeout
    }

    /// [`next_chunk()`](Self::next_chunk), which also gives up with [`Error::Timeout`] once the
    /// client's timeout has passed since the head arrived.
    pub async fn next_chunk_by_deadline(&mut self) -> Option<Result<Vec<u8>, Error>> {
        let deadline = self.body_deadline();
        match tokio::time::timeout_at(deadline, self.next_chunk()).await {
            Ok(chunk) => chunk,
            Err(_) => Some(Err(Error::Timeout.in_phase(Phase::Body))),
        }
    }

    /// Read the rest of the body, decoded like [`decode_content()`](Self::decode_content) (do not
    /// call that as well), into a single buffer, within the client's timeout after the head
    /// arrived. The Content-Length is reserved up front and an encoded body of more than 1 MiB is
    /// decoded on tokio's blocking pool. Errors as [`collect_body()`](Self::collect_body); all are
    /// in [`Phase::Body`].
    pub async fn collect_decoded(&mut self) -> Result<Vec<u8>, Error> {
        if let Some(body) = self.take_page_body().await {
            return body;
        }
        let raw = self.collect_raw().await?;
        self.decode_collected(raw).await
    }

    /// The rest of the body as it came, encoded, within the client's timeout after the head
    /// arrived and as far as [`max_body`](Self::max_body) allows, for
    /// [`decode_collected`](Self::decode_collected) or, when
    /// [`decoded_len`](Self::decoded_len) says how long the body is decoded,
    /// [`decode_into`](Self::decode_into).
    pub async fn collect_raw(&mut self) -> Result<Vec<u8>, Error> {
        self.collect_within(self.max_body, None).await
    }

    async fn collect_within(
        &mut self,
        max: u64,
        budget: Option<&crate::client::page_limits::Budget>,
    ) -> Result<Vec<u8>, Error> {
        let size_hint = header_value(&self.headers, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let deadline = self.deadline.unwrap_or_else(|| self.body_deadline());
        tokio::time::timeout_at(deadline, self.body.collect(size_hint, max, budget))
            .await
            .map_err(|_| Error::Timeout)
            .and_then(|raw| raw)
            .map_err(|e| e.in_phase(Phase::Body))
    }

    /// `raw`, which [`collect_raw`](Self::collect_raw) returned, decoded as
    /// [`collect_decoded`](Self::collect_decoded) does.
    pub fn decode_collected(
        &self,
        raw: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Error>> + Send + 'static {
        let encoding = header_value(&self.headers, "content-encoding").map(str::to_string);
        let max = self.max_body;
        async move {
            decompress_body_pooled(raw, encoding, max, None)
                .await
                .map_err(|e| e.in_phase(Phase::Body))
        }
    }

    /// What `raw` decodes to in bytes, when its Content-Encoding is one coding that tells it
    /// (gzip, zstd) and the size is within [`max_body`](Self::max_body): the length of a buffer
    /// to [`decode_into`](Self::decode_into).
    #[must_use]
    pub fn decoded_len(&self, raw: &[u8]) -> Option<usize> {
        let encoding = header_value(&self.headers, "content-encoding");
        crate::client::response::decoded_len_hint(raw, encoding)
            .filter(|len| *len as u64 <= self.max_body)
    }

    /// The response's Content-Encoding.
    #[must_use]
    pub fn content_encoding(&self) -> Option<&str> {
        header_value(&self.headers, "content-encoding")
    }

    /// Decodes `raw`, a body of Content-Encoding `encoding`, straight into `out`, a buffer of
    /// [`decoded_len`](Self::decoded_len) bytes the caller owns, so that a large body is not held
    /// twice.
    ///
    /// # Errors
    /// [`Error::Io`] for data that does not decode to exactly `out.len()` bytes; the caller can
    /// then fall back to [`decode_collected`](Self::decode_collected).
    pub fn decode_into(encoding: &str, raw: &[u8], out: &mut [u8]) -> Result<(), Error> {
        crate::client::response::decode_into(raw, encoding, out)
            .map_err(|e| e.in_phase(Phase::Body))
    }

    /// Receive the next body chunk. Returns `None` when the body is complete. Fails with
    /// [`Error::Timeout`] if no data arrives within the client's timeout; every error is in
    /// [`Phase::Body`].
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, Error>> {
        let chunk = self.next_bytes().await?;
        Some(chunk.map(Vec::from))
    }

    pub(crate) async fn next_bytes(&mut self) -> Option<Result<Bytes, Error>> {
        let chunk = self.read_bytes().await;
        chunk.map(|chunk| chunk.map_err(|e| e.in_phase(Phase::Body)))
    }

    async fn read_bytes(&mut self) -> Option<Result<Bytes, Error>> {
        if self.decoder.is_some()
            && let Some(decode) = self.take_page_decode()
        {
            match decode {
                PageDecode::Whole { body, .. } => {
                    self.body.skip_ahead();
                    self.decoder = None;
                    return (!body.is_empty()).then(|| Ok(Bytes::from(body)));
                }
                PageDecode::Started {
                    decoded,
                    decoder,
                    fed,
                    ..
                } => {
                    self.body.skip_ahead_prefix(fed);
                    self.decoder = Some(decoder);
                    return Some(Ok(Bytes::from(decoded)));
                }
            }
        }
        loop {
            let chunk = match tokio::time::timeout(self.idle_timeout, self.body.next()).await {
                Err(_) => return Some(Err(Error::Timeout)),
                Ok(Err(e)) => return Some(Err(e)),
                Ok(Ok(None)) => {
                    return match self.decoder.take()?.finish() {
                        Ok(rest) if rest.is_empty() => None,
                        rest => Some(rest.map(Bytes::from)),
                    };
                }
                Ok(Ok(Some(chunk))) => chunk,
            };
            if chunk.is_empty() {
                continue;
            }
            let Some(decoder) = &mut self.decoder else {
                return Some(Ok(chunk));
            };
            match decoder.decode(&chunk) {
                Ok(decoded) if decoded.is_empty() => {}
                result => return Some(result.map(Bytes::from)),
            }
        }
    }

    /// Read the rest of the body into a single buffer, capped like
    /// [`ClientBuilder::max_response_body`](crate::client::ClientBuilder::max_response_body) (past
    /// it, [`Error::ResponseTooLarge`]) whether or not [`decode_content()`](Self::decode_content)
    /// was called. The response stays available, e.g. for
    /// [`bytes_received()`](Self::bytes_received). Errors ([`Error::Timeout`]) if no data arrives
    /// within the client's timeout, or with whatever [`decode_content()`](Self::decode_content)
    /// fails with.
    pub async fn collect_body(&mut self) -> Result<Vec<u8>, Error> {
        let declared = header_value(&self.headers, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|len| self.decoder.is_none() && *len <= self.max_body);
        let mut body = Vec::with_capacity(declared.map_or(0, |len| {
            len.min(crate::client::body::MAX_PREALLOCATED_BODY) as usize
        }));
        let mut total: u64 = 0;
        while let Some(chunk) = self.next_chunk().await {
            let chunk = chunk?;
            total += chunk.len() as u64;
            if total > self.max_body {
                return Err(Error::ResponseTooLarge(self.max_body).in_phase(Phase::Body));
            }
            if let (true, Some(declared)) = (body.len() + chunk.len() > body.capacity(), declared) {
                body.reserve_exact((declared as usize).saturating_sub(body.len()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

impl StreamingResponse {
    /// Hands the headers to a binding that shows them to its caller, leaving the core the three
    /// it reads itself (Content-Encoding, Content-Length, Transfer-Encoding).
    pub fn take_headers(&mut self) -> Vec<(String, String)> {
        let read_here = self
            .headers
            .iter()
            .filter(|(name, _)| {
                ["content-encoding", "content-length", "transfer-encoding"]
                    .iter()
                    .any(|own| name.eq_ignore_ascii_case(own))
            })
            .cloned()
            .collect();
        std::mem::replace(&mut self.headers, read_here)
    }
}
