use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http::{Method, Uri};
use tokio::sync::OwnedMutexGuard;
use tokio::time::Instant;

use crate::error::{Error, Phase};
use crate::pool::{ConnInfo, Mux, PoolKey, PooledMux};
use crate::proxy::{ProxyConfig, ProxyKind};
use crate::quic::QuicStack;
use crate::streaming::StreamingResponse;

use super::RequestOptions;
use super::alt_svc::{alt_origin, is_redirect, resolve_redirect};
use super::body::{BodyStream, Delivery, ExchangeError, MuxFailure, ResponseParts};
use super::cf_header_dict::HeaderDict;
use super::challenge;
use super::connection::{AlpnMode, BoxedIo, is_idle_and_open, strip_brackets};
use super::h1::SendContext as H1SendContext;
use super::h3::{NewH3, SendContext};
use super::headers::{self, HeaderInput, PageRequest, Protocol, header_value};
use super::page_limits::PageLimits;
use super::request_body::{Body, Length};
use super::response::{HttpResponse, decompress_body};

const MAX_REDIRECT_BODY: usize = 64 * 1024;

const GEO_ANSWER_LIMIT: u64 = 64 * 1024;

const PAGE_MAX_BODY: u64 = 32 * 1024 * 1024;

const QUIC_HEAD_START: Duration = Duration::from_millis(300);

const MAX_UNPROCESSED_RETRIES: usize = 2;

const REQUEST_BODY_HEADERS: &[&str] = &[
    "content-encoding",
    "content-language",
    "content-location",
    "content-type",
    "content-length",
];

pub(super) fn is_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE
    )
}

pub(super) fn has_idempotency_key(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("idempotency-key")
            || name.eq_ignore_ascii_case("x-idempotency-key")
    })
}

fn is_cross_origin(a: &Uri, b: &Uri) -> bool {
    fn origin(u: &Uri) -> (Option<&str>, Option<&str>, u16) {
        let scheme = u.scheme_str();
        let port = u
            .port_u16()
            .unwrap_or(if scheme == Some("https") { 443 } else { 80 });
        (scheme, u.host(), port)
    }
    origin(a) != origin(b)
}

fn strip_sensitive_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        !matches!(
            name.to_ascii_lowercase().as_str(),
            "authorization" | "cookie" | "proxy-authorization"
        )
    });
}

fn strip_body_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| !REQUEST_BODY_HEADERS.contains(&name.to_ascii_lowercase().as_str()));
}

fn replace_header(headers: &mut Vec<(String, String)>, name: &str, value: Option<String>) {
    let Some(value) = value else {
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        return;
    };
    match headers
        .iter_mut()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        Some((_, v)) => *v = value,
        None => headers.push((name.to_string(), value)),
    }
}

pub(crate) fn parse_url(url: &str) -> Result<Uri, Error> {
    let mut parsed = url::Url::parse(url.trim())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::UnsupportedScheme(format!(
            "'{}' in {url}: only http and https",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(Error::Url(url::ParseError::EmptyHost));
    }
    parsed.set_fragment(None);
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed
        .as_str()
        .parse()
        .map_err(|_| Error::Url(url::ParseError::InvalidDomainCharacter))
}

pub(crate) fn validate_headers(headers: &[(String, String)]) -> Result<(), Error> {
    for (name, value) in headers {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(Error::InvalidHeader(
                format!("invalid header name: {name:?}"),
                None,
            ));
        }
        if http::HeaderValue::from_bytes(value.as_bytes()).is_err() {
            return Err(Error::InvalidHeader(
                format!("invalid value for header {name}"),
                None,
            ));
        }
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) enum HeaderSource {
    Profile,
    Raw(Vec<(String, String)>),
    Preload(Vec<(String, String)>),
}

fn pool_key(
    url: &Uri,
    proxy: Option<&ProxyConfig>,
    partition: super::partition::Partition,
) -> Result<PoolKey, ExchangeError> {
    let secure = url.scheme_str() == Some("https");
    let host = strip_brackets(url.host().ok_or(ExchangeError::NotSent(Error::Url(
        url::ParseError::EmptyHost,
    )))?)
    .to_string();
    let port = url.port_u16().unwrap_or(if secure { 443 } else { 80 });
    Ok(PoolKey {
        secure,
        host,
        port,
        proxy: proxy.map(|p| p.url.to_string()),
        for_websockets: false,
        partition,
    })
}

fn request_target(url: &Uri, absolute: bool) -> String {
    if absolute {
        url.to_string()
    } else {
        url.path_and_query()
            .map_or("/".to_string(), |pq| pq.as_str().to_string())
    }
}

struct Hop {
    method: Method,
    url: Uri,
    body: Body,
    client_headers: Vec<(String, String)>,
    request_headers: Vec<(String, String)>,
    source: HeaderSource,
    cross_site_redirect: bool,
    redirected_from: Vec<Uri>,
    mode: Option<headers::Mode>,
    safari_dict: Option<HeaderDict>,
    page_request: headers::PageRequest,
    frame: Option<std::sync::Arc<headers::Frame>>,
    early_hints: Option<std::sync::Arc<super::early_hints::Navigation>>,
    accept_language: Option<String>,
    page: Option<PageLimits>,
}

#[derive(Clone)]
struct Sent {
    mode: headers::Mode,
    origin: Option<String>,
    safari_dict: Option<HeaderDict>,
}

impl Hop {
    fn replayable(&self) -> bool {
        let lists: [&[(String, String)]; 2] = match &self.source {
            HeaderSource::Raw(raw) | HeaderSource::Preload(raw) => [raw, &[]],
            HeaderSource::Profile => [&self.client_headers, &self.request_headers],
        };
        is_idempotent(&self.method) || lists.iter().any(|list| has_idempotency_key(list))
    }

    fn new(method: Method, url: Uri, body: Body, source: HeaderSource) -> Self {
        Self {
            method,
            url,
            body,
            client_headers: Vec::new(),
            request_headers: Vec::new(),
            source,
            cross_site_redirect: false,
            redirected_from: Vec::new(),
            mode: None,
            safari_dict: None,
            page_request: PageRequest::Caller,
            frame: None,
            early_hints: None,
            accept_language: None,
            page: None,
        }
    }

    fn with_page_request(mut self, page_request: PageRequest) -> Self {
        self.mode = page_request.mode();
        self.page_request = page_request;
        self
    }

    fn replay(&self) -> Option<Self> {
        let body = match self.body.length() {
            Length::None => Body::empty(),
            _ => Body::from(self.body.bytes()?.clone()),
        };
        Some(Self {
            method: self.method.clone(),
            url: self.url.clone(),
            body,
            client_headers: self.client_headers.clone(),
            request_headers: self.request_headers.clone(),
            source: self.source.clone(),
            cross_site_redirect: self.cross_site_redirect,
            redirected_from: self.redirected_from.clone(),
            mode: self.mode,
            safari_dict: self.safari_dict.clone(),
            page_request: self.page_request,
            frame: self.frame.clone(),
            early_hints: self.early_hints.clone(),
            accept_language: self.accept_language.clone(),
            page: self.page.clone(),
        })
    }

    fn redirect(
        &mut self,
        status: u16,
        next: Uri,
        sent: Sent,
        family: headers::Family,
    ) -> Result<(), Error> {
        if status != 303 && self.body.is_stream() {
            return Err(Error::Body(
                format!("cannot follow a {status} redirect: the request body is a stream"),
                None,
            ));
        }
        let to_get = (status == 303 && self.method != Method::HEAD)
            || (matches!(status, 301 | 302) && self.method == Method::POST);
        self.follow(next, to_get, sent, family);
        Ok(())
    }

    fn follow(&mut self, next: Uri, to_get: bool, sent: Sent, family: headers::Family) {
        let Sent {
            mode,
            origin,
            safari_dict,
        } = sent;
        if is_cross_origin(&self.url, &next) {
            strip_sensitive_headers(&mut self.client_headers);
            strip_sensitive_headers(&mut self.request_headers);
            if let HeaderSource::Raw(raw) = &mut self.source {
                strip_sensitive_headers(raw);
            }
            if let Some(early_hints) = self.early_hints.take() {
                early_hints.cancel();
                self.early_hints = Some(std::sync::Arc::default());
            }
        }
        if to_get && self.method != Method::GET {
            self.method = Method::GET;
            self.body = Body::empty();
            strip_body_headers(&mut self.client_headers);
            strip_body_headers(&mut self.request_headers);
            if let HeaderSource::Raw(raw) = &mut self.source {
                strip_body_headers(raw);
            }
            if matches!(self.source, HeaderSource::Profile) {
                self.redirect_origin(mode, origin, family);
            }
        }
        if matches!(self.source, HeaderSource::Profile) {
            self.redirect_referrer(&next, family);
        }
        let hosts = (self.url.host(), next.host());
        if let (Some(from), Some(to)) = hosts {
            self.cross_site_redirect |= !crate::util::same_site(from, to);
        }
        self.redirected_from
            .push(std::mem::replace(&mut self.url, next));
        self.mode = Some(mode);
        self.safari_dict = safari_dict;
    }

    fn answered(&self, location: Uri, sent: Sent) -> Option<Redirect> {
        matches!(self.source, HeaderSource::Profile).then(|| {
            Redirect(std::sync::Arc::new(Answered {
                method: self.method.clone(),
                url: self.url.clone(),
                location,
                client_headers: self.client_headers.clone(),
                request_headers: self.request_headers.clone(),
                cross_site_redirect: self.cross_site_redirect,
                redirected_from: self.redirected_from.clone(),
                sent,
            }))
        })
    }

    fn continue_redirect(&mut self, redirect: &Answered, family: headers::Family) {
        let to_get = self.method == Method::GET && redirect.method != Method::GET;
        let mut answered = Self {
            method: redirect.method.clone(),
            url: redirect.url.clone(),
            body: Body::empty(),
            client_headers: redirect.client_headers.clone(),
            request_headers: redirect.request_headers.clone(),
            source: HeaderSource::Profile,
            cross_site_redirect: redirect.cross_site_redirect,
            redirected_from: redirect.redirected_from.clone(),
            mode: None,
            safari_dict: None,
            page_request: PageRequest::Caller,
            frame: None,
            early_hints: None,
            accept_language: None,
            page: None,
        };
        answered.follow(self.url.clone(), to_get, redirect.sent.clone(), family);
        for &name in ["referer", "origin"].iter().chain(REQUEST_BODY_HEADERS) {
            let value = header_value(&answered.request_headers, name).map(str::to_string);
            replace_header(&mut self.request_headers, name, value);
        }
        self.client_headers = answered.client_headers;
        self.cross_site_redirect = answered.cross_site_redirect;
        self.redirected_from = answered.redirected_from;
        self.mode = answered.mode;
        self.safari_dict = answered.safari_dict;
    }

    fn redirect_origin(
        &mut self,
        mode: headers::Mode,
        origin: Option<String>,
        family: headers::Family,
    ) {
        for list in [&mut self.client_headers, &mut self.request_headers] {
            list.retain(|(name, _)| !name.eq_ignore_ascii_case("origin"));
        }
        if family == headers::Family::Safari
            && mode == headers::Mode::Cors
            && let Some(origin) = origin
        {
            self.request_headers.push(("Origin".to_string(), origin));
        }
    }

    fn redirect_referrer(&mut self, next: &Uri, family: headers::Family) {
        let Some(referrer) = header_value(&self.request_headers, "referer")
            .or_else(|| header_value(&self.client_headers, "referer"))
        else {
            return;
        };
        let value = headers::redirect_referrer(family, referrer, next);
        for list in [&mut self.client_headers, &mut self.request_headers] {
            match &value {
                Some(value) => list
                    .iter_mut()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("referer"))
                    .for_each(|(_, v)| v.clone_from(value)),
                None => list.retain(|(name, _)| !name.eq_ignore_ascii_case("referer")),
            }
        }
    }
}

/// A redirect response the client did not follow, to follow it with a request of the caller's (see
/// [`RequestOptions::redirect`]).
#[derive(Clone)]
pub struct Redirect(std::sync::Arc<Answered>);

impl std::fmt::Debug for Redirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redirect")
            .field("from", &self.0.url)
            .field("to", &self.0.location)
            .finish_non_exhaustive()
    }
}

struct Answered {
    method: Method,
    url: Uri,
    location: Uri,
    client_headers: Vec<(String, String)>,
    request_headers: Vec<(String, String)>,
    cross_site_redirect: bool,
    redirected_from: Vec<Uri>,
    sent: Sent,
}

fn unknown_length(headers: &mut Vec<(String, String)>, protocol: Protocol) {
    let Some(pos) = headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    else {
        return;
    };
    if protocol == Protocol::Http1 {
        let name = if headers[pos].0.starts_with('C') {
            "Transfer-Encoding"
        } else {
            "transfer-encoding"
        };
        headers[pos] = (name.to_string(), "chunked".to_string());
    } else {
        headers.remove(pos);
    }
}

const H1_CONNECTIONS_PER_HOST: usize = 6;

struct Outgoing<'a> {
    hop: &'a Hop,
    context: &'a headers::RequestContext,
    cookie: Option<&'a str>,
    restarted: bool,
    progress: &'a Progress,
    safari_dict: &'a std::sync::Mutex<Option<HeaderDict>>,
    early_hints: Option<&'a EarlyHintsSink<'a>>,
}

pub(super) type EarlyHintsSink<'a> = dyn Fn(Vec<(String, String)>, bool) + Send + Sync + 'a;

#[derive(Default)]
struct Progress {
    sending: AtomicBool,
    received: AtomicBool,
}

enum Fresh {
    Mux(Mux, ConnInfo, Option<u64>),
    H1(BoxedIo, ConnInfo),
}

enum Lease {
    Mux(PooledMux),
    Idle(BoxedIo, ConnInfo, Option<tokio::sync::OwnedSemaphorePermit>),
    New(Fresh, Option<tokio::sync::OwnedSemaphorePermit>),
}

#[derive(Clone, Copy)]
enum Retry {
    Never,
    Next,
    Open,
    OverTcp { connection_failed: bool },
    Another,
}

struct Failure {
    error: ExchangeError,
    retry: Retry,
}

enum Stage {
    Mux,
    Idle,
    Gate,
    New,
}

struct Acquire {
    stage: Stage,
    reuse_mux: bool,
    gate: Option<OwnedMutexGuard<()>>,
    route: (Option<u16>, bool),
    retries: usize,
    quic_failed: bool,
}

impl Default for Acquire {
    fn default() -> Self {
        Self {
            stage: Stage::Mux,
            reuse_mux: true,
            gate: None,
            route: (None, false),
            retries: 0,
            quic_failed: false,
        }
    }
}

impl Acquire {
    fn replay(&mut self, retry: Retry) {
        match retry {
            Retry::Open => self.stage = Stage::Gate,
            Retry::OverTcp { .. } => self.route = (None, false),
            Retry::Never | Retry::Next | Retry::Another => {}
        }
    }
}

enum HopOutcome {
    Redirect(ResponseParts, Uri, Sent),
    Restart(ResponseParts, String),
    Final(ResponseParts, Option<Redirect>),
}

impl super::Client {
    /// The time a request with `options` gets in all: its own timeout, else the client's.
    #[must_use]
    pub fn effective_timeout(&self, options: &RequestOptions) -> Duration {
        match options.timeout {
            Some(t) if t.is_zero() => super::NO_TIMEOUT,
            Some(t) => t.min(super::NO_TIMEOUT),
            None => self.config.timeout,
        }
    }

    /// Send a request and buffer the response body. `body` is anything that converts into a
    /// [`Body`]: bytes, a string, a stream, or `None`. `options` override client settings for this
    /// request; the timeout covers connecting, every redirect, reading the body and the requests
    /// that clear a challenge page (see
    /// [`solve_challenges`](super::ClientBuilder::solve_challenges)). A failed hop
    /// (never one that already got its response) is retried per
    /// [`max_retries`](super::ClientBuilder::max_retries), any retryable error for an idempotent
    /// method, else only before the request left: with the rotation's next proxy and a fresh
    /// timeout. Fails as [`request`](Self::request) does, also with
    /// [`Error::InvalidHeader`]/[`Error::Proxy`] for an invalid `options`.
    pub async fn send(
        &self,
        method: Method,
        url: &str,
        body: impl Into<Body>,
        options: RequestOptions,
    ) -> Result<HttpResponse, Error> {
        self.send_with_source(method, url, body.into(), options, HeaderSource::Profile)
            .await
    }

    pub(crate) async fn send_with_source(
        &self,
        method: Method,
        url: &str,
        body: Body,
        options: RequestOptions,
        source: HeaderSource,
    ) -> Result<HttpResponse, Error> {
        self.begin_send(method, url, body, options, source, true)
            .await?
            .into_response(None)
            .await
    }

    fn own_headers(options: &mut RequestOptions, kept: bool) -> Vec<(String, String)> {
        if kept {
            options.headers.clone()
        } else {
            std::mem::take(&mut options.headers)
        }
    }

    pub(super) async fn fetch_page(
        &self,
        method: Method,
        url: &str,
        body: Body,
        mut options: RequestOptions,
        page_request: PageRequest,
        (frame, limits): (Option<std::sync::Arc<headers::Frame>>, Option<PageLimits>),
    ) -> Result<(HttpResponse, std::time::Instant), Error> {
        let mut limits = limits.unwrap_or(PageLimits {
            max_body: u64::MAX,
            space: None,
            budget: None,
        });
        limits.max_body = limits
            .budget
            .as_ref()
            .map_or(PAGE_MAX_BODY, |budget| PAGE_MAX_BODY.min(budget.left()))
            .min(self.config.max_response_body);
        let headers = std::mem::take(&mut options.headers);
        let mut hop = self.first_hop_of(page_request, method, url, body, &options, headers)?;
        hop.frame = frame;
        hop.page = Some(limits.clone());
        let response = self.stream(hop, &options, true).await?;
        let head_at = response.head_at();
        Ok((response.into_response(Some(&limits)).await?, head_at))
    }

    /// Send a request and return when the response head arrives; the body is read with
    /// [`StreamingResponse::next_chunk`]. Redirects and retries work as for [`send`](Self::send);
    /// the timeout covers everything up to the head, then each body-chunk wait. Fails as
    /// [`send`](Self::send) does, up to the response head.
    ///
    /// The exception is a GET navigation of a client that clears challenge pages (see
    /// [`ClientBuilder::solve_challenges`](crate::client::ClientBuilder::solve_challenges)) whose
    /// answer is HTML of a size such a page can have: the first bounded part of the body is read
    /// first to tell whether it is one, so the call returns once that much arrived or the body
    /// ended. Turn challenge solving off to get the bare head.
    pub async fn send_streaming(
        &self,
        method: Method,
        url: &str,
        body: impl Into<Body>,
        options: RequestOptions,
    ) -> Result<StreamingResponse, Error> {
        self.send_streaming_with_source(method, url, body.into(), options, HeaderSource::Profile)
            .await
    }

    pub(crate) async fn send_streaming_with_source(
        &self,
        method: Method,
        url: &str,
        body: Body,
        options: RequestOptions,
        source: HeaderSource,
    ) -> Result<StreamingResponse, Error> {
        self.begin_send(method, url, body, options, source, false)
            .await
    }

    async fn begin_send(
        &self,
        method: Method,
        url: &str,
        body: Body,
        mut options: RequestOptions,
        source: HeaderSource,
        buffered: bool,
    ) -> Result<StreamingResponse, Error> {
        let started = Instant::now();
        let posted = method == Method::POST;
        let clears = matches!(source, HeaderSource::Profile)
            && self.clears_challenges(&method, url, &options);
        let headers = Self::own_headers(&mut options, clears);
        let hop = self.first_hop(method, url, body, &options, headers, source)?;
        let response = self.stream(hop, &options, buffered).await?;
        if !clears {
            return Ok(response);
        }
        self.clear_challenges(response, &options, started, posted)
            .await
    }

    async fn clear_challenges(
        &self,
        mut response: StreamingResponse,
        options: &RequestOptions,
        started: Instant,
        mut posted: bool,
    ) -> Result<StreamingResponse, Error> {
        for _ in 0..challenge::MAX_ROUNDS {
            let max_page = challenge::max_page(self.config.solve);
            if response.redirect.is_some()
                || !challenge::may_be_challenge(&response.headers, max_page)
            {
                break;
            }
            let Some(page) = response.page(max_page).await? else {
                break;
            };
            let page_url = parse_url(&page.url)?;
            let bm_verify = (!posted)
                .then(|| challenge::bm_verify(&String::from_utf8_lossy(&page.body)))
                .flatten();
            let next = match bm_verify {
                Some(form) => self
                    .run_bm_verify(&page_url, &form, options, started)
                    .await?
                    .map(|(target, referer)| challenge::NextPage {
                        target,
                        referer,
                        kind: PageRequest::ScriptNavigation,
                        form: None,
                    }),
                None => None,
            };
            let Some(next) = next else {
                break;
            };
            if posted && next.form.is_none() && matches!(next.kind, PageRequest::Reload { .. }) {
                break;
            }
            posted = next.form.is_some();
            response.leave_page();
            let (method, body, headers) = Self::next_request(options, &page_url, &next);
            let options = self.page_options(options, headers, started)?;
            let hop = self.first_hop_of(
                next.kind,
                method,
                &next.target.to_string(),
                body,
                &options,
                options.headers.clone(),
            )?;
            response = self
                .stream(hop, &options, response.deadline.is_some())
                .await?;
        }
        Ok(response)
    }

    async fn stream(
        &self,
        hop: Hop,
        options: &RequestOptions,
        buffered: bool,
    ) -> Result<StreamingResponse, Error> {
        let (parts, final_url, redirect, deadline) = self.run(hop, options).await?;
        let mut response = StreamingResponse::new(
            parts,
            final_url.to_string(),
            self.effective_timeout(options),
            self.total_bytes_received.clone(),
            self.config.max_response_body,
        );
        response.redirect = redirect;
        response.deadline = buffered.then_some(deadline);
        Ok(response)
    }

    fn pick_proxy<'a>(&'a self, request_proxy: Option<&'a ProxyConfig>) -> Option<&'a ProxyConfig> {
        request_proxy.or_else(|| self.select_proxy())
    }

    fn first_hop(
        &self,
        method: Method,
        url: &str,
        body: Body,
        options: &RequestOptions,
        headers: Vec<(String, String)>,
        source: HeaderSource,
    ) -> Result<Hop, Error> {
        let hop = Hop::new(method, parse_url(url)?, body, source);
        self.begin(hop, options, headers)
    }

    fn first_hop_of(
        &self,
        page_request: PageRequest,
        method: Method,
        url: &str,
        body: Body,
        options: &RequestOptions,
        headers: Vec<(String, String)>,
    ) -> Result<Hop, Error> {
        let hop = Hop::new(method, parse_url(url)?, body, HeaderSource::Profile)
            .with_page_request(page_request);
        self.begin(hop, options, headers)
    }

    fn begin(
        &self,
        mut hop: Hop,
        options: &RequestOptions,
        headers: Vec<(String, String)>,
    ) -> Result<Hop, Error> {
        validate_headers(&headers)?;
        hop.client_headers = self.config.custom_headers.clone();
        hop.request_headers = headers;
        hop.early_hints = (self.config.early_hints
            && super::early_hints::acts(&self.profile).is_some())
        .then(std::sync::Arc::default);
        if let Some(redirect) = options
            .redirect
            .as_ref()
            .filter(|r| r.0.location == hop.url && matches!(hop.source, HeaderSource::Profile))
        {
            hop.continue_redirect(&redirect.0, headers::Family::of(&self.profile));
        }
        Ok(hop)
    }

    async fn run(
        &self,
        mut hop: Hop,
        options: &RequestOptions,
    ) -> Result<(ResponseParts, Uri, Option<Redirect>, Instant), Error> {
        let proxy_override = options
            .proxy
            .as_deref()
            .map(ProxyConfig::parse)
            .transpose()?;
        let timeout = self.effective_timeout(options);
        let max_redirects = options.max_redirects.unwrap_or(self.config.max_redirects);
        let restartable = headers::Family::of(&self.profile) == headers::Family::Chromium
            && matches!(hop.source, HeaderSource::Profile)
            && hop.frame.is_none();
        let mut first: Option<Hop> = None;
        let mut proxy = self.pick_proxy(proxy_override.as_ref());
        let mut deadline = Instant::now() + timeout;
        let mut retries_left = self.config.max_retries;
        let mut redirects: u32 = 0;
        let mut restarted = std::collections::HashSet::new();

        loop {
            let progress = Progress::default();
            let attempt = match self.exit_language(&hop, proxy, deadline).await {
                Err(error) => Err(ExchangeError::NotSent(error)),
                Ok(accept_language) => {
                    hop.accept_language = accept_language;
                    tokio::time::timeout_at(
                        deadline,
                        Box::pin(self.attempt_hop(&hop, options, proxy, &restarted, &progress)),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(if progress.received.load(Ordering::Relaxed) {
                            ExchangeError::Received(Error::Timeout)
                        } else if progress.sending.load(Ordering::Relaxed) {
                            ExchangeError::Sent(Error::Timeout)
                        } else {
                            ExchangeError::Sent(Error::Timeout.in_phase(Phase::Connect))
                        })
                    })
                }
            };

            match attempt {
                Ok(HopOutcome::Final(parts, redirect)) => {
                    return Ok((parts, hop.url, redirect, deadline));
                }
                Ok(HopOutcome::Restart(parts, origin)) => {
                    restarted.insert(origin);
                    let _ = tokio::time::timeout_at(deadline, self.discard_body(parts)).await;
                    if let Some(first) = first.as_ref().and_then(Hop::replay) {
                        hop = first;
                    }
                }
                Ok(HopOutcome::Redirect(parts, next, sent)) => {
                    redirects += 1;
                    if redirects > max_redirects {
                        return Err(Error::TooManyRedirects);
                    }
                    let status = parts.status;
                    let _ = tokio::time::timeout_at(deadline, self.discard_body(parts)).await;
                    if restartable && redirects == 1 {
                        first = hop.replay();
                    }
                    hop.redirect(status, next, sent, headers::Family::of(&self.profile))?;
                }
                Err(e) => {
                    let retry =
                        retries_left > 0 && e.error().is_retryable() && Self::may_resend(&e, &hop);
                    if !retry {
                        return Err(e.into_phased_error());
                    }
                    retries_left -= 1;
                    proxy = self.pick_proxy(proxy_override.as_ref());
                    deadline = Instant::now() + timeout;
                }
            }
        }
    }

    async fn exit_language(
        &self,
        hop: &Hop,
        proxy: Option<&ProxyConfig>,
        deadline: Instant,
    ) -> Result<Option<String>, Error> {
        if matches!(hop.source, HeaderSource::Raw(_)) || self.session.geoip.is_none() {
            return Ok(None);
        }
        let geo = tokio::time::timeout_at(deadline, Box::pin(self.geo(proxy)))
            .await
            .unwrap_or_else(|_| Err(Error::Timeout.in_phase(Phase::Connect)))?;
        Ok(geo.and_then(|geo| geo.accept_language.clone()))
    }

    pub(super) async fn geo_answer(
        &self,
        url: &str,
        proxy: Option<&ProxyConfig>,
    ) -> Result<serde_json::Value, Error> {
        let hop = Hop::new(
            Method::GET,
            parse_url(url)?,
            Body::empty(),
            HeaderSource::Profile,
        );
        let context = headers::RequestContext::new_in(
            headers::Family::of(&self.profile),
            &hop.method,
            &hop.url,
            &[],
            &[],
            &[],
            None,
            None,
        );
        let progress = Progress::default();
        let safari_dict = std::sync::Mutex::new(None);
        let outgoing = Outgoing {
            hop: &hop,
            context: &context,
            cookie: None,
            restarted: false,
            progress: &progress,
            safari_dict: &safari_dict,
            early_hints: None,
        };
        let mut parts = self
            .exchange(&outgoing, proxy)
            .await
            .map_err(ExchangeError::into_error)?;
        if parts.status != 200 {
            return Err(Error::Protocol(format!("HTTP {}", parts.status), None));
        }
        let encoding = header_value(&parts.headers, "content-encoding").map(str::to_string);
        let raw = self
            .delivery(&mut parts)
            .collect(None, GEO_ANSWER_LIMIT, None)
            .await?;
        let body = decompress_body(raw, encoding.as_deref(), GEO_ANSWER_LIMIT)?;
        Ok(serde_json::from_slice(&body)?)
    }

    async fn attempt_hop(
        &self,
        hop: &Hop,
        options: &RequestOptions,
        proxy: Option<&ProxyConfig>,
        restarted: &std::collections::HashSet<String>,
        progress: &Progress,
    ) -> Result<HopOutcome, ExchangeError> {
        self.fire_on_request(options, hop.method.as_str(), &hop.url)
            .map_err(ExchangeError::Invalid)?;
        let (client, request) = match &hop.source {
            HeaderSource::Raw(raw) | HeaderSource::Preload(raw) => (&[][..], raw.as_slice()),
            HeaderSource::Profile => (&hop.client_headers[..], &hop.request_headers[..]),
        };
        let context = headers::RequestContext::new_in(
            headers::Family::of(&self.profile),
            &hop.method,
            &hop.url,
            client,
            request,
            &hop.redirected_from,
            hop.mode,
            hop.frame.clone(),
        )
        .with_page_request(hop.page_request);
        let credentials =
            hop.frame.as_ref().is_none_or(|f| f.sends_cookies(&hop.url)) && !context.preflight;
        let cookie_context = self.session.cookie_jar.is_some().then(|| {
            headers::cookie_context(
                self.traits.cookie_rules,
                &context,
                &hop.method,
                &hop.url,
                hop.cross_site_redirect,
            )
        });
        let cookie = self
            .session
            .cookie_jar
            .as_ref()
            .zip(cookie_context.as_ref())
            .filter(|_| credentials)
            .and_then(|(jar, context)| {
                crate::util::lock_recover(jar).cookie_header_for(&hop.url, context)
            });

        let navigation = matches!(hop.source, HeaderSource::Profile)
            && context.navigation()
            && hop.frame.is_none();
        let early_hints = hop
            .early_hints
            .as_ref()
            .filter(|_| navigation)
            .zip(super::early_hints::acts(&self.profile))
            .map(|(early_hints, acts)| {
                move |headers: Vec<(String, String)>, http3: bool| {
                    if (http3 && acts == super::early_hints::Acts::PreconnectOverH2)
                        || !early_hints.take_first()
                    {
                        return;
                    }
                    let task = tokio::spawn(super::early_hints::handle(
                        self.handle(),
                        hop.url.clone(),
                        headers,
                        proxy.cloned(),
                        acts,
                    ));
                    early_hints.track(task.abort_handle());
                }
            });

        let safari_dict = std::sync::Mutex::new(None);
        let parts = self
            .exchange(
                &Outgoing {
                    hop,
                    context: &context,
                    cookie: cookie.as_deref(),
                    restarted: !restarted.is_empty(),
                    progress,
                    safari_dict: &safari_dict,
                    early_hints: early_hints.as_ref().map(|sink| sink as &EarlyHintsSink<'_>),
                },
                proxy,
            )
            .await?;
        progress.received.store(true, Ordering::Relaxed);
        if let Some(early_hints) = hop.early_hints.as_ref().filter(|_| navigation) {
            let mime = header_value(&parts.headers, "content-type")
                .and_then(|value| value.split(';').next())
                .map(|mime| mime.trim().to_ascii_lowercase());
            if matches!(mime.as_deref(), Some("application/pdf" | "text/pdf")) {
                early_hints.cancel();
            }
        }
        if let (Some(jar), Some(context), true) =
            (&self.session.cookie_jar, &cookie_context, credentials)
        {
            crate::util::lock_recover(jar).store_from_response_in(
                &hop.url,
                &parts.headers,
                context,
            );
        }
        self.fire_on_response(options, parts.status, &hop.url, &parts.headers)
            .map_err(ExchangeError::Invalid)?;

        if navigation
            && let Some(origin) = self
                .learn_client_hints(&hop.url, &parts, restarted)
                .filter(|_| hop.body.replayable())
        {
            return Ok(HopOutcome::Restart(parts, origin));
        }

        let follow = options
            .follow_redirects
            .unwrap_or(self.config.follow_redirects);
        let location =
            header_value(&parts.headers, "location").filter(|_| is_redirect(parts.status));
        let mut redirect = None;
        if let Some(location) = location {
            let next = resolve_redirect(&hop.url, location);
            let next = if follow {
                Some(next.map_err(ExchangeError::Received)?)
            } else {
                next.ok()
            };
            if let Some(next) = next {
                let sent = Sent {
                    mode: context.mode(),
                    origin: context.origin(),
                    safari_dict: crate::util::lock_recover(&safari_dict).take(),
                };
                if follow
                    && self
                        .fire_on_redirect(options, parts.status, &next, &parts.headers)
                        .map_err(ExchangeError::Invalid)?
                {
                    return Ok(HopOutcome::Redirect(parts, next, sent));
                }
                redirect = hop.answered(next, sent);
            }
        }
        Ok(HopOutcome::Final(parts, redirect))
    }

    async fn discard_body(&self, mut parts: ResponseParts) {
        let mut body = self.delivery(&mut parts);
        while body.next().await.is_ok_and(|chunk| chunk.is_some()) {
            if body.delivered() > MAX_REDIRECT_BODY as u64 {
                return;
            }
        }
    }

    fn delivery(&self, parts: &mut ResponseParts) -> Delivery {
        Delivery::new(
            std::mem::replace(&mut parts.body, BodyStream::Empty),
            self.total_bytes_received.clone(),
        )
    }

    async fn exchange(
        &self,
        out: &Outgoing<'_>,
        proxy: Option<&ProxyConfig>,
    ) -> Result<ResponseParts, ExchangeError> {
        let url = &out.hop.url;
        let partition = out.hop.frame.as_deref().map_or_else(
            || super::partition::Partition::of_navigation(url),
            |frame| frame.partition(url),
        );
        let key = pool_key(url, proxy, partition)?;
        let parts = self.exchange_on(out, proxy, &key).await?;
        self.track_bytes(parts.bytes_sent, parts.head_bytes);
        if key.secure && (proxy.is_none() && self.follows_alt_svc() || self.socks_h3(proxy)) {
            let origin = alt_origin(&key.host, proxy);
            self.session
                .record_alt_svc(&origin, key.port, &parts.headers);
            if self.quic_stack() == Some(QuicStack::Neqo)
                && parts.version != "h3"
                && header_value(&parts.headers, "alt-svc").is_some()
                && !self.pool.has_h3(&key)
            {
                self.upgrade_to_h3(&key, proxy);
            }
        }
        Ok(parts)
    }

    async fn exchange_on(
        &self,
        out: &Outgoing<'_>,
        proxy: Option<&ProxyConfig>,
        key: &PoolKey,
    ) -> Result<ResponseParts, ExchangeError> {
        let mut order = Acquire::default();
        loop {
            let lease = self.acquire(&mut order, key, proxy).await?;
            let Failure { error, retry } =
                match Box::pin(self.send_on(lease, out, proxy, key)).await {
                    Ok(parts) => {
                        if order.quic_failed {
                            let origin = alt_origin(&key.host, proxy);
                            self.session.mark_alt_svc_broken(&origin, key.port);
                        }
                        return Ok(parts);
                    }
                    Err(failure) => failure,
                };
            match retry {
                Retry::Never => return Err(error),
                Retry::Another if order.retries >= MAX_UNPROCESSED_RETRIES => return Err(error),
                Retry::Another => order.retries += 1,
                Retry::OverTcp { connection_failed } => {
                    if connection_failed {
                        let origin = alt_origin(&key.host, proxy);
                        self.session.mark_alt_svc_broken(&origin, key.port);
                    } else {
                        order.quic_failed = true;
                    }
                }
                Retry::Next | Retry::Open => {}
            }
            if matches!(error, ExchangeError::NotSent(_)) && !matches!(retry, Retry::OverTcp { .. })
            {
                out.progress.sending.store(false, Ordering::Relaxed);
            }
            Self::retry_decision(error, out.hop)?;
            order.replay(retry);
        }
    }

    async fn acquire(
        &self,
        order: &mut Acquire,
        key: &PoolKey,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Lease, ExchangeError> {
        loop {
            match order.stage {
                Stage::Mux => {
                    order.stage = Stage::Idle;
                    if let Some(pooled) = self.pool.get_mux(key) {
                        return Ok(Lease::Mux(pooled));
                    }
                }
                Stage::Idle => {
                    let slot = self.h1_slot(key).await;
                    let Some((mut conn, info)) = self.pool.take_h1(key) else {
                        order.stage = Stage::Gate;
                        continue;
                    };
                    if is_idle_and_open(&mut conn) {
                        return Ok(Lease::Idle(conn, info, slot));
                    }
                }
                Stage::Gate => {
                    let gate = self.pool.connect_gate(key, self.may_multiplex(key)).await;
                    if gate.is_some()
                        && order.reuse_mux
                        && let Some(pooled) = self.pool.get_mux(key)
                    {
                        order.reuse_mux = false;
                        return Ok(Lease::Mux(pooled));
                    }
                    order.gate = gate;
                    order.route = self.h3_route(key, proxy).await;
                    order.stage = Stage::New;
                }
                Stage::New => {
                    let (h3_port, direct_quic) = order.route;
                    let slot = if direct_quic {
                        None
                    } else {
                        self.h1_slot(key).await
                    };
                    let fresh = self
                        .connect_fresh(key, h3_port, direct_quic, proxy)
                        .await
                        .map_err(ExchangeError::NotSent)?;
                    drop(order.gate.take());
                    let slot = if matches!(fresh, Fresh::Mux(..)) {
                        None
                    } else if slot.is_none() && direct_quic {
                        self.h1_slot(key).await
                    } else {
                        slot
                    };
                    return Ok(Lease::New(fresh, slot));
                }
            }
        }
    }

    async fn send_on(
        &self,
        lease: Lease,
        out: &Outgoing<'_>,
        proxy: Option<&ProxyConfig>,
        key: &PoolKey,
    ) -> Result<ResponseParts, Failure> {
        let proxied = proxy.is_some();
        let not_sent = |error: &ExchangeError| matches!(error, ExchangeError::NotSent(_));
        match lease {
            Lease::Mux(pooled) => {
                if matches!(pooled.mux, Mux::H2(_))
                    && self.quic_stack() == Some(QuicStack::Chromium)
                {
                    self.upgrade_to_h3(key, proxy);
                }
                let PooledMux { mux, info, id } = pooled;
                Box::pin(self.send_mux(mux, info, true, out, proxied))
                    .await
                    .map_err(|failure| {
                        if failure.connection_failed {
                            self.pool.remove_mux(key, id);
                        }
                        Failure {
                            error: failure.error,
                            retry: Retry::Next,
                        }
                    })
            }
            Lease::Idle(io, info, slot) => self
                .send_on_h1(out, proxy, key, (io, info), true, slot)
                .await
                .map_err(|error| Failure {
                    retry: if not_sent(&error) {
                        Retry::Next
                    } else {
                        Retry::Open
                    },
                    error,
                }),
            Lease::New(Fresh::Mux(mux, info, id), _) => {
                let is_h3 = matches!(mux, Mux::H3(_));
                Box::pin(self.send_mux(mux, info, false, out, proxied))
                    .await
                    .map_err(|failure| {
                        if failure.connection_failed
                            && let Some(id) = id
                        {
                            self.pool.remove_mux(key, id);
                        }
                        let retry = if is_h3 {
                            Retry::OverTcp {
                                connection_failed: failure.connection_failed,
                            }
                        } else if not_sent(&failure.error) {
                            Retry::Another
                        } else {
                            Retry::Never
                        };
                        Failure {
                            error: failure.error,
                            retry,
                        }
                    })
            }
            Lease::New(Fresh::H1(io, info), slot) => self
                .send_on_h1(out, proxy, key, (io, info), false, slot)
                .await
                .map_err(|error| Failure {
                    retry: if not_sent(&error) {
                        Retry::Another
                    } else {
                        Retry::Never
                    },
                    error,
                }),
        }
    }

    fn check_local_network(hop: &Hop, info: &ConnInfo, proxied: bool) -> Result<(), ExchangeError> {
        let Some(page) = &hop.page else {
            return Ok(());
        };
        let peer = info
            .peer_addr
            .as_deref()
            .and_then(|address| address.parse().ok());
        match page.refuses(&hop.url, peer, proxied) {
            Some(error) => Err(ExchangeError::Invalid(error)),
            None => Ok(()),
        }
    }

    async fn send_mux(
        &self,
        mux: Mux,
        info: ConnInfo,
        reused: bool,
        out: &Outgoing<'_>,
        proxied: bool,
    ) -> Result<ResponseParts, MuxFailure> {
        let hop = out.hop;
        Self::check_local_network(hop, &info, proxied).map_err(|error| MuxFailure {
            error,
            connection_failed: false,
        })?;
        match mux {
            Mux::H2(conn) => {
                let headers = self.request_headers(out, Protocol::Http2, None, &info);
                self.send_h2(
                    conn,
                    SendContext {
                        info,
                        reused,
                        method: &hop.method,
                        uri: &hop.url,
                        headers,
                        early_hints: out.early_hints,
                    },
                    &hop.body,
                )
                .await
            }
            Mux::H3(conn) => {
                let mut info = info;
                if info.accept_ch.is_none() {
                    info.accept_ch = conn.accept_ch();
                }
                let headers = self.request_headers(out, Protocol::Http3, None, &info);
                self.send_h3(
                    conn,
                    SendContext {
                        info,
                        reused,
                        method: &hop.method,
                        uri: &hop.url,
                        headers,
                        early_hints: out.early_hints,
                    },
                    &hop.body,
                )
                .await
            }
        }
    }

    fn may_multiplex(&self, key: &PoolKey) -> bool {
        key.secure
            && self
                .profile
                .tls
                .alpn
                .contains(&crate::tls::config::AlpnProtocol::Http2)
    }

    async fn h1_slot(&self, key: &PoolKey) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let limit = match headers::Family::of(&self.profile) {
            headers::Family::Chromium | headers::Family::Firefox | headers::Family::Safari => {
                H1_CONNECTIONS_PER_HOST
            }
            _ => return None,
        };
        if self.pool.is_multiplexed(key) {
            return None;
        }
        self.pool.h1_slot(key, limit).await
    }

    fn may_resend(e: &ExchangeError, hop: &Hop) -> bool {
        let resend = match e {
            ExchangeError::NotSent(_) => true,
            ExchangeError::Sent(_) => hop.replayable(),
            ExchangeError::Received(_) | ExchangeError::Invalid(_) => false,
        };
        resend && hop.body.replayable()
    }

    fn retry_decision(e: ExchangeError, hop: &Hop) -> Result<(), ExchangeError> {
        if Self::may_resend(&e, hop) {
            Ok(())
        } else {
            Err(e)
        }
    }

    async fn send_on_h1(
        &self,
        out: &Outgoing<'_>,
        proxy: Option<&ProxyConfig>,
        key: &PoolKey,
        (io, info): (BoxedIo, ConnInfo),
        reused: bool,
        slot: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<ResponseParts, ExchangeError> {
        let hop = out.hop;
        let proxy_headers = if info.absolute_form {
            proxy.map(|p| self.proxy_request_headers(p))
        } else {
            None
        };
        Self::check_local_network(hop, &info, proxy.is_some())?;
        let headers = self.request_headers(out, Protocol::Http1, proxy_headers.as_deref(), &info);
        let target = request_target(&hop.url, info.absolute_form);
        self.send_h1(
            io,
            H1SendContext {
                info,
                reused,
                pool_key: key.clone(),
                method: &hop.method,
                target: &target,
                headers,
                slot,
            },
            &hop.body,
        )
        .await
    }

    async fn h3_route(&self, key: &PoolKey, proxy: Option<&ProxyConfig>) -> (Option<u16>, bool) {
        let direct_secure = key.secure && proxy.is_none();
        let via_socks = key.secure && self.socks_h3(proxy);
        let mut h3_port = if direct_secure && self.follows_alt_svc() || via_socks {
            self.alt_svc_h3_port(&alt_origin(&key.host, proxy), key.port)
        } else {
            None
        };
        let mut h3_via_https_rr = false;
        if h3_port.is_none()
            && direct_secure
            && self.follows_https_rr()
            && !self.session.h3_broken(&key.host, key.port)
        {
            let started = tokio::time::Instant::now();
            let addresses = self.prefetch_addresses(&key.host, key.port);
            let record =
                self.https_rr_h3_port(&key.host, key.port, super::connection::HTTPS_RR_TIMEOUT);
            tokio::pin!(addresses, record);
            let mut port = None;
            let mut record_in = false;
            tokio::select! {
                found = &mut record => {
                    port = found;
                    record_in = true;
                }
                () = &mut addresses => {}
            }
            if record_in {
                addresses.await;
            } else {
                let wait = self.https_record_wait(started.elapsed());
                port = tokio::time::timeout(wait, record).await.ok().flatten();
            }
            h3_port = port;
            h3_via_https_rr = h3_port.is_some();
        }
        (h3_port, h3_via_https_rr && self.quic_stack_is_apple())
    }

    pub(super) async fn preconnect(
        &self,
        url: &Uri,
        partition: super::partition::Partition,
        proxy: Option<&ProxyConfig>,
    ) {
        let timeout = self.config.timeout.min(super::NO_TIMEOUT);
        let _ = tokio::time::timeout(timeout, self.open_preconnection(url, partition, proxy)).await;
    }

    async fn open_preconnection(
        &self,
        url: &Uri,
        partition: super::partition::Partition,
        proxy: Option<&ProxyConfig>,
    ) {
        let Ok(key) = pool_key(url, proxy, partition) else {
            return;
        };
        let _gate = self.pool.connect_gate(&key, self.may_multiplex(&key)).await;
        if self.pool.get_mux(&key).is_some() {
            return;
        }
        if let Some((conn, info)) = self.pool.take_h1(&key) {
            self.pool.put_h1(&key, conn, info);
            return;
        }
        let (h3_port, direct_quic) = self.h3_route(&key, proxy).await;
        let slot = if direct_quic {
            None
        } else {
            self.h1_slot(&key).await
        };
        let fresh = self.connect_fresh(&key, h3_port, direct_quic, proxy).await;
        if let Ok(Fresh::H1(io, info)) = fresh {
            self.pool.put_h1(&key, io, info);
        }
        drop(slot);
    }

    pub(super) async fn fetch_preload(
        &self,
        url: &Uri,
        options: &RequestOptions,
        headers: Vec<(String, String)>,
        frame: std::sync::Arc<headers::Frame>,
    ) -> Result<(u16, Vec<(String, String)>), Error> {
        let mut hop = self.first_hop(
            Method::GET,
            &url.to_string(),
            Body::empty(),
            options,
            Vec::new(),
            HeaderSource::Preload(headers),
        )?;
        hop.frame = Some(frame);
        let (mut parts, _, _, _) = self.run(hop, options).await?;
        let mut body = self.delivery(&mut parts);
        let drain = async {
            while body.next().await?.is_some() {}
            Ok::<_, Error>(())
        };
        tokio::time::timeout(self.effective_timeout(options), drain)
            .await
            .map_err(|_| Error::Timeout.in_phase(Phase::Body))?
            .map_err(|e| e.in_phase(Phase::Body))?;
        Ok((parts.status, parts.headers))
    }

    async fn connect_tcp(
        &self,
        key: &PoolKey,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Fresh, Error> {
        if key.secure {
            let (tls, peer_addr) = self
                .connect_tls(
                    &key.host,
                    key.port,
                    proxy,
                    AlpnMode::Profile,
                    &key.partition,
                )
                .await?;
            let info = ConnInfo {
                peer_addr,
                tls_resumed: tls.ssl().session_reused(),
                accept_ch: crate::tls::connector::peer_application_settings(tls.ssl())
                    .map(|alps| super::client_hints::alps_accept_ch(&alps, false).into()),
                ..ConnInfo::default()
            };
            if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
                let conn = self.h2_handshake(tls).await?;
                let id = self.pool.put_mux(key, Mux::H2(conn.clone()), info.clone());
                return Ok(Fresh::Mux(Mux::H2(conn), info, id));
            }
            self.pool.set_multiplexed(key, false);
            return Ok(Fresh::H1(Box::new(tls), info));
        }
        let absolute = proxy.is_some_and(|p| matches!(p.kind, ProxyKind::Http | ProxyKind::Https));
        let opened = self.open_stream(&key.host, key.port, proxy, false).await?;
        Ok(Fresh::H1(
            opened.io,
            ConnInfo {
                peer_addr: opened.peer_addr,
                absolute_form: absolute,
                ..ConnInfo::default()
            },
        ))
    }

    async fn connect_fresh(
        &self,
        key: &PoolKey,
        h3_port: Option<u16>,
        direct_quic: bool,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Fresh, Error> {
        match h3_port {
            Some(h3_port) if direct_quic => self.connect_direct_quic(key, h3_port, proxy).await,
            Some(h3_port) => Box::pin(self.connect_racing_quic(key, h3_port, proxy)).await,
            None => self.connect_tcp(key, proxy).await,
        }
    }

    async fn connect_racing_quic(
        &self,
        key: &PoolKey,
        h3_port: u16,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Fresh, Error> {
        let h3 = |new: NewH3| Fresh::Mux(Mux::H3(new.conn), new.info, new.id);
        let mut quic = self.start_h3(key, h3_port, proxy).await;
        if let Ok(joined) = tokio::time::timeout(QUIC_HEAD_START, &mut quic).await {
            return match connected(joined) {
                Some(new) => Ok(h3(new)),
                None => self.connect_tcp(key, proxy).await,
            };
        }
        let tcp = self.connect_tcp(key, proxy);
        tokio::pin!(tcp);
        tokio::select! {
            joined = &mut quic => match connected(joined) {
                Some(new) => Ok(h3(new)),
                None => tcp.await,
            },
            result = &mut tcp => match result {
                Ok(fresh) => Ok(fresh),
                Err(e) => connected(quic.await).map(h3).ok_or(e),
            },
        }
    }

    async fn connect_direct_quic(
        &self,
        key: &PoolKey,
        h3_port: u16,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Fresh, Error> {
        match connected(self.start_h3(key, h3_port, proxy).await.await) {
            Some(new) => Ok(Fresh::Mux(Mux::H3(new.conn), new.info, new.id)),
            None => self.connect_tcp(key, proxy).await,
        }
    }

    fn request_headers(
        &self,
        out: &Outgoing<'_>,
        protocol: Protocol,
        proxy_headers: Option<&[(String, String)]>,
        info: &ConnInfo,
    ) -> Vec<(String, String)> {
        out.progress.sending.store(true, Ordering::Relaxed);
        let hop = out.hop;
        let length = hop.body.length();
        match &hop.source {
            HeaderSource::Profile => {
                let (mut headers, safari_dict) = headers::build(&HeaderInput {
                    profile: &self.profile,
                    traits: &self.traits,
                    protocol,
                    method: &hop.method,
                    uri: &hop.url,
                    body_len: match length {
                        Length::None => None,
                        Length::Known(len) => Some(len as usize),
                        Length::Unknown => Some(0),
                    },
                    client_headers: &hop.client_headers,
                    request_headers: &hop.request_headers,
                    cookie: out.cookie,
                    proxy_headers,
                    alt_used: info.alt_used.as_deref(),
                    client_hints: Some(&self.session.client_hints),
                    accept_ch_frame: info.accept_ch.as_ref().and_then(|_| {
                        info.accept_ch_for(&super::client_hints::origin_of(&hop.url))
                    }),
                    restarted: out.restarted,
                    context: Some(out.context),
                    safari_dict: hop.safari_dict.as_ref(),
                    accept_language: hop.accept_language.as_deref(),
                });
                *crate::util::lock_recover(out.safari_dict) = safari_dict;
                if length == Length::Unknown {
                    unknown_length(&mut headers, protocol);
                }
                headers
            }
            HeaderSource::Raw(raw) => headers::build_raw(raw, protocol, &hop.url, proxy_headers),
            HeaderSource::Preload(preload) => {
                let mut headers = headers::render_preload(
                    headers::Family::of(&self.profile),
                    preload,
                    protocol,
                    &hop.url,
                    out.cookie,
                    proxy_headers,
                    info.alt_used.as_deref(),
                );
                if let Some(language) = &hop.accept_language {
                    headers::replace_accept_language(&mut headers, language);
                }
                headers
            }
        }
    }
}

fn connected(joined: Result<Result<NewH3, Error>, tokio::task::JoinError>) -> Option<NewH3> {
    joined.ok()?.ok()
}
