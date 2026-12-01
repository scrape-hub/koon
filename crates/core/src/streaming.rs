use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::client::ContentDecoder;
use crate::client::body::{BodyStream, ResponseParts};
use crate::client::headers::header_value;
use crate::client::response::decompress_body_pooled;
use crate::error::{Error, Phase};

const DIRECT_BODY_MIN: u64 = 1 << 20;

/// A streaming HTTP response that delivers the body in chunks. Unlike
/// [`HttpResponse`](crate::client::HttpResponse), the body is not buffered: each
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
    body: BodyStream,
    idle_timeout: Duration,
    head_at: std::time::Instant,
    bytes_sent: u64,
    bytes_received: u64,
    total_received: Arc<AtomicU64>,
    decoder: Option<ContentDecoder>,
    max_body: u64,
}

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
            body: parts.body,
            idle_timeout,
            head_at: parts.head_at,
            bytes_sent: parts.bytes_sent,
            bytes_received: parts.head_bytes,
            total_received,
            decoder: None,
            max_body,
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
        self.bytes_received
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
        let encoding = header_value(&self.headers, "content-encoding").map(str::to_string);
        let size_hint = header_value(&self.headers, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let max = self.max_body;
        let deadline = self.body_deadline();
        let raw = tokio::time::timeout_at(deadline, self.body.collect(size_hint, max))
            .await
            .map_err(|_| Error::Timeout)
            .and_then(|raw| raw)
            .map_err(|e| e.in_phase(Phase::Body))?;
        self.bytes_received += raw.len() as u64;
        self.total_received
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        decompress_body_pooled(raw, encoding, max)
            .await
            .map_err(|e| e.in_phase(Phase::Body))
    }

    /// Receive the next body chunk. Returns `None` when the body is complete. Fails with
    /// [`Error::Timeout`] if no data arrives within the client's timeout; every error is in
    /// [`Phase::Body`].
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, Error>> {
        let chunk = self.read_chunk().await;
        chunk.map(|chunk| chunk.map_err(|e| e.in_phase(Phase::Body)))
    }

    async fn read_chunk(&mut self) -> Option<Result<Vec<u8>, Error>> {
        loop {
            let chunk = match tokio::time::timeout(self.idle_timeout, self.body.next()).await {
                Err(_) => return Some(Err(Error::Timeout)),
                Ok(Err(e)) => return Some(Err(e)),
                Ok(Ok(None)) => {
                    return match self.decoder.take()?.finish() {
                        Ok(rest) if rest.is_empty() => None,
                        rest => Some(rest),
                    };
                }
                Ok(Ok(Some(chunk))) => chunk,
            };
            if chunk.is_empty() {
                continue;
            }
            self.bytes_received += chunk.len() as u64;
            self.total_received
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            let Some(decoder) = &mut self.decoder else {
                return Some(Ok(Vec::from(chunk)));
            };
            match decoder.decode(&chunk) {
                Ok(decoded) if decoded.is_empty() => {}
                result => return Some(result),
            }
        }
    }

    pub(crate) async fn peek_body(&mut self, limit: usize) -> Result<Option<Vec<u8>>, Error> {
        let mut read = std::collections::VecDeque::new();
        let mut length = 0;
        let complete = loop {
            let chunk = tokio::time::timeout(self.idle_timeout, self.body.next())
                .await
                .map_err(|_| Error::Timeout)
                .and_then(|chunk| chunk)
                .map_err(|e| e.in_phase(Phase::Body))?;
            let Some(chunk) = chunk else {
                break true;
            };
            length += chunk.len();
            read.push_back(chunk);
            if length > limit {
                break false;
            }
        };
        let whole = complete.then(|| {
            read.iter()
                .flat_map(|chunk| chunk.iter().copied())
                .collect()
        });
        let rest = std::mem::replace(&mut self.body, BodyStream::Empty);
        self.body = BodyStream::Prefixed(read, Box::new(rest));
        Ok(whole)
    }

    /// Read the rest of the body into a single buffer, capped like
    /// [`ClientBuilder::max_response_body`](crate::client::ClientBuilder::max_response_body) (past
    /// it, [`Error::ResponseTooLarge`]) whether or not [`decode_content()`](Self::decode_content)
    /// was called. The response stays available, e.g. for
    /// [`bytes_received()`](Self::bytes_received). Errors ([`Error::Timeout`]) if no data arrives
    /// within the client's timeout, or with whatever [`decode_content()`](Self::decode_content)
    /// fails with.
    pub async fn collect_body(&mut self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        let mut total: u64 = 0;
        while let Some(chunk) = self.next_chunk().await {
            let chunk = chunk?;
            total += chunk.len() as u64;
            if total > self.max_body {
                return Err(Error::ResponseTooLarge(self.max_body).in_phase(Phase::Body));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}
