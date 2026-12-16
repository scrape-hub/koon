use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use btls::ex_data::Index;
use btls::nid::Nid;
use btls::ssl::{Ssl, SslRef};
use btls::x509::{X509, X509Ref};
use http::Method;
use url::Url;

use super::headers::header_value;
use super::{Client, ClientInner};
use crate::Error;
use crate::http1::{self, BodyReader, BodyState};
use crate::proxy::{ProxyConfig, ProxyKind};
use crate::tls::connector::MissingIssuers;

const MAX_URLS: usize = 5;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 20;
const CACHED_URLS: usize = 64;

#[derive(Clone)]
pub(crate) struct Route {
    pub proxy: Option<ProxyConfig>,
}

pub(crate) fn route_index() -> Index<Ssl, Route> {
    static INDEX: OnceLock<Index<Ssl, Route>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("an ex_data index for the AIA route"))
}

pub(crate) type Cache = Mutex<Vec<(Url, Vec<X509>)>>;

pub(crate) fn missing_issuers(owner: Arc<OnceLock<Weak<ClientInner>>>) -> MissingIssuers {
    Arc::new(move |ssl: &SslRef| {
        let route = ssl.ex_data(route_index()).cloned();
        let runtime = tokio::runtime::Handle::try_current().ok();
        let owner = owner.get().cloned();
        Box::new(move |cert: &X509Ref| {
            let (Some(route), Some(runtime), Some(inner)) =
                (&route, &runtime, owner.as_ref().and_then(Weak::upgrade))
            else {
                return Vec::new();
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                return Vec::new();
            }
            let client = Client { inner };
            runtime.block_on(client.fetch_issuers(cert, route.proxy.as_ref()))
        })
    })
}

pub(crate) fn ca_issuers_urls(cert: &X509Ref) -> Vec<Url> {
    let Some(entries) = cert.authority_info() else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| entry.method().nid() == Nid::AD_CA_ISSUERS)
        .filter_map(|entry| Url::parse(entry.location().uri()?).ok())
        .take(MAX_URLS)
        .filter(|url| url.scheme() == "http")
        .collect()
}

pub(crate) fn parse_issuers(body: &[u8]) -> Vec<X509> {
    if let Ok(cert) = X509::from_der(body) {
        return vec![cert];
    }
    if let Ok(certs) = X509::stack_from_pkcs7(body)
        && !certs.is_empty()
    {
        return certs;
    }
    X509::from_pem(body)
        .map(|cert| vec![cert])
        .unwrap_or_default()
}

impl Client {
    pub(super) async fn fetch_issuers(
        &self,
        cert: &X509Ref,
        proxy: Option<&ProxyConfig>,
    ) -> Vec<X509> {
        let urls = ca_issuers_urls(cert);
        if let Some(cached) = self.connector.cached_issuers(&urls) {
            return cached;
        }
        let fetches = urls.iter().map(|url| async move {
            let fetched =
                tokio::time::timeout(FETCH_TIMEOUT, self.fetch_ca_issuers(url, proxy)).await;
            match fetched {
                Ok(Ok(body)) => parse_issuers(&body),
                _ => Vec::new(),
            }
        });
        let answers = futures_util::future::join_all(fetches).await;
        for (url, issuers) in urls.into_iter().zip(answers) {
            if !issuers.is_empty() {
                self.connector.cache_issuers(url, &issuers);
                return issuers;
            }
        }
        Vec::new()
    }

    async fn fetch_ca_issuers(
        &self,
        url: &Url,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Vec<u8>, Error> {
        let mut url = url.clone();
        for _ in 0..=MAX_REDIRECTS {
            if url.scheme() != "http" {
                return Err(Error::UnsupportedScheme(url.scheme().to_string()));
            }
            let host = url
                .host_str()
                .ok_or_else(|| Error::Url(url::ParseError::EmptyHost))?
                .to_string();
            let port = url.port_or_known_default().unwrap_or(80);
            let opened = self.open_stream(&host, port, proxy, false).await?;
            let to_proxy = proxy.filter(|p| matches!(p.kind, ProxyKind::Http | ProxyKind::Https));
            let target = match to_proxy {
                Some(_) => url[..url::Position::AfterQuery].to_string(),
                None => url[url::Position::BeforePath..url::Position::AfterQuery].to_string(),
            };
            let headers = self.ca_issuers_headers(&url, to_proxy);
            let mut io = opened.io;
            http1::write_request(&mut io, &Method::GET, &target, &headers, None).await?;
            let mut reader = BodyReader::new(io);
            let head = reader.read_head().await?;
            if (300..400).contains(&head.status)
                && let Some(location) = header_value(&head.headers, "location")
            {
                url = url.join(location)?;
                continue;
            }
            if head.status != 200 {
                return Err(Error::Protocol(
                    format!("caIssuers fetch answered {}", head.status),
                    None,
                ));
            }
            let mut state = BodyState::new(head.framing(&Method::GET)?);
            let mut body = Vec::new();
            while let Some(chunk) = reader.next_body_chunk(&mut state).await? {
                body.extend_from_slice(&chunk);
                if body.len() > MAX_BYTES {
                    return Err(Error::ResponseTooLarge(MAX_BYTES as u64));
                }
            }
            let encoding = header_value(&head.headers, "content-encoding");
            return super::response::decompress_body(body, encoding, MAX_BYTES as u64);
        }
        Err(Error::TooManyRedirects)
    }

    fn ca_issuers_headers(
        &self,
        url: &Url,
        to_proxy: Option<&ProxyConfig>,
    ) -> Vec<(String, String)> {
        let host = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        let mut headers = vec![("Host".to_string(), host)];
        match to_proxy {
            Some(proxy) => {
                headers.push(("Proxy-Connection".into(), "keep-alive".into()));
                headers.extend(self.proxy_request_headers(proxy));
            }
            None => headers.push(("Connection".into(), "keep-alive".into())),
        }
        let identity = |name: &str| {
            header_value(&self.config.custom_headers, name)
                .or_else(|| header_value(&self.profile.headers, name))
                .map(str::to_string)
        };
        if let Some(agent) = identity("user-agent") {
            headers.push(("User-Agent".into(), agent));
        }
        headers.push(("Accept-Encoding".into(), "gzip, deflate".into()));
        if let Some(language) = identity("accept-language") {
            headers.push(("Accept-Language".into(), language));
        }
        headers
    }
}

impl super::Connector {
    fn cached_issuers(&self, urls: &[Url]) -> Option<Vec<X509>> {
        let cache = crate::util::lock_recover(&self.aia_cache);
        urls.iter().find_map(|url| {
            cache
                .iter()
                .find(|(cached, _)| cached == url)
                .map(|(_, issuers)| issuers.clone())
        })
    }

    fn cache_issuers(&self, url: Url, issuers: &[X509]) {
        let mut cache = crate::util::lock_recover(&self.aia_cache);
        if cache.len() >= CACHED_URLS {
            cache.remove(0);
        }
        cache.push((url, issuers.to_vec()));
    }
}
