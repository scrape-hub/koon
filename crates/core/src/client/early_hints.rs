use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use http::Uri;

use super::client_hints::origin_of;
use super::headers::{self, Credentials, Frame, Preload, is_potentially_trustworthy};
use super::partition::{Partition, site_of};
use super::{Client, RequestOptions};
use crate::proxy::ProxyConfig;
use crate::util::GrowingLru;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Acts {
    Full,
    PreconnectOverH2,
}

pub(crate) fn acts(profile: &crate::profile::BrowserProfile) -> Option<Acts> {
    match headers::Family::of(profile) {
        headers::Family::Chromium | headers::Family::Firefox => Some(Acts::Full),
        headers::Family::Safari => {
            let layout = crate::profile::SafariLayout::of(profile);
            (!layout.ios && layout.version.0 == 18).then_some(Acts::PreconnectOverH2)
        }
        _ => None,
    }
}

#[derive(Default)]
pub(crate) struct Navigation {
    handled: AtomicBool,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl Navigation {
    pub(crate) fn take_first(&self) -> bool {
        !self.handled.swap(true, Ordering::SeqCst)
    }

    pub(crate) fn track(&self, task: tokio::task::AbortHandle) {
        crate::util::lock_recover(&self.tasks).push(task);
    }

    pub(crate) fn cancel(&self) {
        for task in crate::util::lock_recover(&self.tasks).drain(..) {
            task.abort();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rel {
    Preconnect,
    Preload,
    ModulePreload,
    DnsPrefetch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum As {
    Unspecified,
    Font,
    Image,
    Script,
    Style,
    Fetch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CrossOrigin {
    Unspecified,
    Anonymous,
    UseCredentials,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FetchPriority {
    Auto,
    High,
    Low,
}

#[derive(Clone, Debug, PartialEq)]
struct Link {
    href: Uri,
    rel: Rel,
    as_: As,
    cross_origin: CrossOrigin,
    fetch_priority: FetchPriority,
}

const LWS: &[char] = &[' ', '\t'];

fn parse_links(headers: &[(String, String)], base: &Uri) -> Vec<Link> {
    let joined = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("link"))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    split_links(&joined)
        .into_iter()
        .filter_map(|value| parse_link(value, base))
        .collect()
}

fn split_links(header: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let mut start = 0;
    let mut close = None;
    let mut escape = false;
    for (i, c) in header.char_indices() {
        match close {
            Some(end) => {
                if escape {
                    escape = false;
                } else if c == '\\' && end == '"' {
                    escape = true;
                } else if c == end {
                    close = None;
                }
            }
            None if c == ',' => {
                values.push(&header[start..i]);
                start = i + 1;
            }
            None if c == '"' => close = Some('"'),
            None if c == '<' => close = Some('>'),
            None => {}
        }
    }
    values.push(&header[start..]);
    values
        .into_iter()
        .map(|value| value.trim_matches(LWS))
        .filter(|value| !value.is_empty())
        .collect()
}

fn parse_link(value: &str, base: &Uri) -> Option<Link> {
    let rest = value.strip_prefix('<')?;
    let end = rest.find('>')?;
    let target = rest[..end].trim_matches(LWS);
    let params = rest[end + 1..].trim_matches(LWS);
    if !params.is_empty() && !params.starts_with(';') {
        return None;
    }
    let href = resolve(base, target)?;
    let mut link = Link {
        href,
        rel: Rel::DnsPrefetch,
        as_: As::Unspecified,
        cross_origin: CrossOrigin::Unspecified,
        fetch_priority: FetchPriority::Auto,
    };
    let mut rel = false;
    for (name, value) in parse_params(params)? {
        let lower = value.as_deref().map(str::to_ascii_lowercase);
        match name.as_str() {
            "rel" => {
                link.rel = match lower?.as_str() {
                    "dns-prefetch" => Rel::DnsPrefetch,
                    "preconnect" => Rel::Preconnect,
                    "preload" => Rel::Preload,
                    "modulepreload" => Rel::ModulePreload,
                    _ => return None,
                };
                rel = true;
            }
            "as" => {
                link.as_ = match lower?.as_str() {
                    "font" => As::Font,
                    "image" => As::Image,
                    "script" => As::Script,
                    "style" => As::Style,
                    "fetch" => As::Fetch,
                    _ => return None,
                };
            }
            "crossorigin" => {
                link.cross_origin = match lower.as_deref() {
                    None | Some("anonymous") => CrossOrigin::Anonymous,
                    Some("use-credentials") => CrossOrigin::UseCredentials,
                    Some(_) => return None,
                };
            }
            "type" => {
                if !valid_mime_type(value.as_deref()?) {
                    return None;
                }
            }
            "fetchpriority" => {
                link.fetch_priority = match lower.as_deref() {
                    Some("high") => FetchPriority::High,
                    Some("low") => FetchPriority::Low,
                    _ => FetchPriority::Auto,
                };
            }
            "integrity" => {}
            _ => return None,
        }
    }
    rel.then_some(link)
}

fn parse_params(params: &str) -> Option<Vec<(String, Option<String>)>> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for item in split_params(params) {
        let item = item.trim_matches(LWS);
        if item.is_empty() {
            continue;
        }
        let (name, value) = match item.find('=') {
            Some(at) => (
                item[..at].trim_matches(LWS),
                Some(item[at + 1..].trim_matches(LWS)),
            ),
            None => (item, None),
        };
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return None;
        }
        let value = match value {
            Some(quoted) if quoted.starts_with('"') => {
                if quoted.len() < 2 || !quoted.ends_with('"') {
                    return None;
                }
                Some(unquote(&quoted[1..quoted.len() - 1]))
            }
            Some("") | None => None,
            Some(token) => Some(token.to_string()),
        };
        let name = name.to_ascii_lowercase();
        if !out.iter().any(|(seen, _)| *seen == name) {
            out.push((name, value));
        }
    }
    Some(out)
}

fn split_params(params: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escape = false;
    for (i, c) in params.char_indices() {
        if quoted {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else if c == ';' {
            items.push(&params[start..i]);
            start = i + 1;
        }
    }
    items.push(&params[start..]);
    items
}

fn unquote(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn valid_mime_type(value: &str) -> bool {
    const TOP_LEVEL: &[&str] = &[
        "application",
        "audio",
        "chemical",
        "example",
        "font",
        "image",
        "message",
        "model",
        "multipart",
        "text",
        "video",
    ];
    let Some((top, sub)) = value.trim_matches(LWS).split_once('/') else {
        return false;
    };
    let top = top.to_ascii_lowercase();
    !sub.is_empty()
        && sub.bytes().all(is_token_byte)
        && top.bytes().all(is_token_byte)
        && (TOP_LEVEL.contains(&top.as_str()) || top.starts_with("x-"))
}

fn resolve(base: &Uri, href: &str) -> Option<Uri> {
    let base = url::Url::parse(&base.to_string()).ok()?;
    let mut url = base.join(href).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_fragment(None);
    url.as_str().parse().ok()
}

fn referrer_policy(headers: &[(String, String)]) -> &'static str {
    const POLICIES: &[&str] = &[
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    ];
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("referrer-policy"))
        .flat_map(|(_, value)| value.split(','))
        .filter_map(|token| {
            let token = token.trim_matches(LWS).to_ascii_lowercase();
            POLICIES.iter().find(|policy| **policy == token).copied()
        })
        .next_back()
        .unwrap_or("strict-origin-when-cross-origin")
}

fn referrer(policy: &str, page: &Uri, target: &Uri) -> Option<String> {
    let full = {
        let mut url = url::Url::parse(&page.to_string()).ok()?;
        url.set_fragment(None);
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.to_string()
    };
    let origin = format!("{}/", origin_of(page));
    let same_origin = origin_of(page) == origin_of(target);
    let downgrade = is_potentially_trustworthy(page) && !is_potentially_trustworthy(target);
    match policy {
        "no-referrer" => None,
        "unsafe-url" => Some(full),
        "origin" => Some(origin),
        "no-referrer-when-downgrade" => (!downgrade).then_some(full),
        "same-origin" => same_origin.then_some(full),
        "origin-when-cross-origin" => Some(if same_origin { full } else { origin }),
        "strict-origin" => (!downgrade).then_some(origin),
        _ if same_origin => Some(full),
        _ => (!downgrade).then_some(origin),
    }
}

struct Policies {
    policies: Vec<HashMap<String, Vec<String>>>,
    page: Uri,
}

impl Policies {
    fn from(headers: &[(String, String)], page: &Uri) -> Self {
        let policies = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-security-policy"))
            .flat_map(|(_, value)| value.split(','))
            .map(|policy| {
                let mut directives = HashMap::new();
                for directive in policy.split(';') {
                    let mut tokens = directive.split_ascii_whitespace();
                    if let Some(name) = tokens.next() {
                        directives
                            .entry(name.to_ascii_lowercase())
                            .or_insert_with(|| tokens.map(str::to_string).collect());
                    }
                }
                directives
            })
            .filter(|directives| !directives.is_empty())
            .collect();
        Self {
            policies,
            page: page.clone(),
        }
    }

    fn allows(&self, destination: As, rel: Rel, url: &Uri) -> bool {
        let chain: &[&str] = match (destination, rel) {
            (As::Image, _) => &["img-src", "default-src"],
            (As::Font, _) => &["font-src", "default-src"],
            (As::Style, _) => &["style-src-elem", "style-src", "default-src"],
            (As::Fetch, _) => &["connect-src", "default-src"],
            (As::Script, _) | (As::Unspecified, Rel::ModulePreload) => {
                &["script-src-elem", "script-src", "default-src"]
            }
            (As::Unspecified, _) => return true,
        };
        self.policies.iter().all(|policy| {
            chain
                .iter()
                .find_map(|name| policy.get(*name))
                .is_none_or(|sources| sources.iter().any(|source| self.matches(source, url)))
        })
    }

    fn matches(&self, source: &str, url: &Uri) -> bool {
        let scheme = url.scheme_str().unwrap_or("");
        let page_scheme = self.page.scheme_str().unwrap_or("");
        let scheme_ok = |wanted: &str| {
            wanted.eq_ignore_ascii_case(scheme)
                || (wanted.eq_ignore_ascii_case("http") && scheme == "https")
        };
        let lower = source.to_ascii_lowercase();
        match lower.as_str() {
            "*" => matches!(scheme, "http" | "https" | "ws" | "wss") || scheme == page_scheme,
            "'self'" => {
                origin_of(url) == origin_of(&self.page)
                    || (page_scheme == "http"
                        && scheme == "https"
                        && url.host() == self.page.host())
            }
            _ if lower.starts_with('\'') => false,
            _ if lower.ends_with(':') && !lower.contains('/') => {
                scheme_ok(&lower[..lower.len() - 1])
            }
            _ => self.host_source_matches(&lower, url, scheme_ok),
        }
    }

    fn host_source_matches(
        &self,
        source: &str,
        url: &Uri,
        scheme_ok: impl Fn(&str) -> bool,
    ) -> bool {
        let (scheme, rest) = match source.split_once("://") {
            Some((scheme, rest)) => (Some(scheme), rest),
            None => (None, source),
        };
        if let Some(scheme) = scheme {
            if !scheme_ok(scheme) {
                return false;
            }
        } else if !scheme_ok(self.page.scheme_str().unwrap_or("https")) {
            return false;
        }
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], Some(&rest[at..])),
            None => (rest, None),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        let target = url.host().unwrap_or("").to_ascii_lowercase();
        let host_ok = match host.strip_prefix("*.") {
            Some(suffix) => target.ends_with(&format!(".{suffix}")),
            None => host == "*" || target == host,
        };
        let default_port = |scheme: &str| if scheme == "https" { 443 } else { 80 };
        let url_port = url
            .port_u16()
            .unwrap_or_else(|| default_port(url.scheme_str().unwrap_or("https")));
        let port_ok = match port {
            Some("*") => true,
            Some(port) => port.parse::<u16>().is_ok_and(|port| {
                port == url_port
                    || (port == 80 && url_port == 443 && url.scheme_str() == Some("https"))
            }),
            None => {
                url_port == default_port(scheme.unwrap_or(url.scheme_str().unwrap_or("https")))
                    || (scheme == Some("http") && url_port == 443)
            }
        };
        let path_ok = path.is_none_or(|path| {
            let target = url.path();
            if path.ends_with('/') {
                target.starts_with(path)
            } else {
                target == path
            }
        });
        host_ok && port_ok && path_ok
    }
}

pub(crate) struct Cache {
    fresh_until: GrowingLru<(String, String), Instant>,
}

const MAX_CACHED_PRELOADS: usize = 1000;

impl Default for Cache {
    fn default() -> Self {
        Self {
            fresh_until: GrowingLru::new(MAX_CACHED_PRELOADS),
        }
    }
}

impl Cache {
    fn is_fresh(&mut self, key: &(String, String)) -> bool {
        match self.fresh_until.get(key) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                self.fresh_until.pop(key);
                false
            }
            None => false,
        }
    }

    fn store(
        &mut self,
        key: (String, String),
        status: u16,
        headers: &[(String, String)],
        received: Instant,
    ) {
        if let Some(lifetime) = freshness(status, headers) {
            let age = header(headers, "age")
                .and_then(|age| age.trim().parse::<u64>().ok())
                .map_or(Duration::ZERO, Duration::from_secs);
            if let Some(until) = (received + lifetime).checked_sub(age) {
                self.fresh_until.put(key, until);
                return;
            }
        }
        self.fresh_until.pop(&key);
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn freshness(status: u16, headers: &[(String, String)]) -> Option<Duration> {
    if !matches!(
        status,
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    ) {
        return None;
    }
    let directives: Vec<String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
        .flat_map(|(_, value)| value.split(','))
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();
    if directives
        .iter()
        .any(|d| d == "no-store" || d == "no-cache" || d.starts_with("no-cache="))
        || header(headers, "vary").is_some_and(|vary| vary.split(',').any(|v| v.trim() == "*"))
    {
        return None;
    }
    if let Some(max_age) = directives
        .iter()
        .find_map(|d| d.strip_prefix("max-age="))
        .and_then(|v| v.trim_matches('"').parse::<u64>().ok())
    {
        return Some(Duration::from_secs(max_age));
    }
    let date = header(headers, "date")
        .and_then(crate::cookie::parse_http_date)
        .unwrap_or_else(SystemTime::now);
    if let Some(expires) = header(headers, "expires") {
        return Some(
            crate::cookie::parse_http_date(expires)
                .and_then(|expires| expires.duration_since(date).ok())
                .unwrap_or(Duration::ZERO),
        );
    }
    let modified = header(headers, "last-modified").and_then(crate::cookie::parse_http_date)?;
    Some(date.duration_since(modified).ok()? / 10)
}

type Preconnect = Shared<BoxFuture<'static, ()>>;

pub(crate) fn handle(
    client: Client,
    page: Uri,
    headers: Vec<(String, String)>,
    proxy: Option<ProxyConfig>,
    acts: Acts,
) -> BoxFuture<'static, ()> {
    async move { handle_links(client, page, headers, proxy, acts).await }.boxed()
}

async fn handle_links(
    client: Client,
    page: Uri,
    headers: Vec<(String, String)>,
    proxy: Option<ProxyConfig>,
    acts: Acts,
) {
    let proxy_url = proxy.as_ref().map(ProxyConfig::url_with_auth);
    let links = parse_links(&headers, &page);
    let policies = Policies::from(&headers, &page);
    let policy = referrer_policy(&headers);
    let top_site = site_of(&page);
    let mut preconnects: HashMap<(String, bool), Preconnect> = HashMap::new();
    let mut preloaded = HashSet::new();
    let mut work: Vec<BoxFuture<'static, ()>> = Vec::new();
    for link in links {
        match link.rel {
            Rel::Preconnect => {
                let anonymous = acts == Acts::Full && link.cross_origin == CrossOrigin::Anonymous;
                let key = (origin_of(&link.href), anonymous);
                if preconnects.contains_key(&key) {
                    continue;
                }
                let (client, proxy, url) = (client.handle(), proxy.clone(), link.href.clone());
                let partition = Partition::new(top_site.clone(), false, anonymous);
                let preconnect = async move {
                    client.preconnect(&url, partition, proxy.as_ref()).await;
                }
                .boxed()
                .shared();
                work.push(preconnect.clone().boxed());
                preconnects.insert(key, preconnect);
            }
            Rel::Preload | Rel::ModulePreload if acts == Acts::PreconnectOverH2 => {}
            Rel::Preload | Rel::ModulePreload => {
                let Some(request) = PreloadRequest::of(&link, &page, policy) else {
                    continue;
                };
                if !policies.allows(link.as_, link.rel, &link.href)
                    || !preloaded.insert(link.href.to_string())
                {
                    continue;
                }
                let anonymous = !request.frame.sends_cookies(&link.href);
                let waits = preconnects
                    .get(&(origin_of(&link.href), anonymous))
                    .cloned();
                let (client, proxy_url, top_site) =
                    (client.handle(), proxy_url.clone(), top_site.clone());
                work.push(
                    async move {
                        if let Some(preconnect) = waits {
                            preconnect.await;
                        }
                        request.send(&client, top_site, proxy_url).await;
                    }
                    .boxed(),
                );
            }
            Rel::DnsPrefetch => {}
        }
    }
    futures_util::future::join_all(work).await;
}

struct PreloadRequest {
    url: Uri,
    page: Uri,
    frame: Frame,
    destination: &'static str,
    cors: bool,
    referer: Option<String>,
    urgency: u8,
}

impl PreloadRequest {
    fn of(link: &Link, page: &Uri, policy: &str) -> Option<Self> {
        let destination = match (link.as_, link.rel) {
            (As::Unspecified, Rel::ModulePreload) | (As::Script, _) => "script",
            (As::Unspecified, _) => return None,
            (As::Image, _) => "image",
            (As::Font, _) => "font",
            (As::Style, _) => "style",
            (As::Fetch, _) => "empty",
        };
        let cors = link.rel == Rel::ModulePreload || link.cross_origin != CrossOrigin::Unspecified;
        let credentials = match (link.cross_origin, link.rel) {
            (CrossOrigin::Unspecified, Rel::ModulePreload) | (CrossOrigin::Anonymous, _) => {
                Credentials::SameOrigin
            }
            _ => Credentials::Include,
        };
        let urgency = match (link.fetch_priority, link.as_) {
            (FetchPriority::High | FetchPriority::Auto, As::Style) => 0,
            (FetchPriority::High, _) | (FetchPriority::Auto, As::Font | As::Script) => 1,
            (FetchPriority::Low, _) | (FetchPriority::Auto, As::Image | As::Fetch) => 3,
            (FetchPriority::Auto, As::Unspecified) => 4,
        };
        Some(Self {
            url: link.href.clone(),
            page: page.clone(),
            frame: Frame {
                initiator: Some(origin_of(page)),
                top: Some(page.to_string()),
                credentials,
                ..Frame::default()
            },
            destination,
            cors,
            referer: referrer(policy, page, &link.href),
            urgency,
        })
    }

    async fn send(self, client: &Client, top_site: String, proxy_url: Option<String>) {
        let key = (top_site, self.url.to_string());
        if crate::util::lock_recover(&client.early_hint_cache).is_fresh(&key) {
            return;
        }
        let headers = headers::preload_headers(
            &Preload {
                family: headers::Family::of(&client.profile),
                url: &self.url,
                page: &self.page,
                destination: self.destination,
                cors: self.cors,
                credentials: self.frame.credentials == Credentials::Include,
                referer: self.referer,
                urgency: self.urgency,
            },
            &client.profile.headers,
        );
        let options = RequestOptions {
            follow_redirects: Some(false),
            proxy: proxy_url,
            ..RequestOptions::default()
        };
        let received = Instant::now();
        if let Ok((status, response_headers)) = client
            .fetch_preload(&self.url, &options, headers, Arc::new(self.frame))
            .await
        {
            crate::util::lock_recover(&client.early_hint_cache).store(
                key,
                status,
                &response_headers,
                received,
            );
        }
    }
}
