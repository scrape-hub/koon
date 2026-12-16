use crate::util::GrowingLru;
use std::borrow::Cow;

use std::time::{Duration, Instant};

use http::Uri;

use crate::error::Error;
use crate::proxy::ProxyConfig;

const BROKEN_INITIAL: Duration = Duration::from_secs(300);
const BROKEN_MAX: Duration = Duration::from_secs(48 * 3600);

const MAX_ENTRIES: usize = 1000;

pub(super) struct AltSvcEntry {
    pub(super) h3_port: u16,
    pub(super) expires: Instant,
    pub(super) validated: bool,
}

struct Broken {
    until: Instant,
    failures: u32,
}

pub(super) struct AltSvcCache {
    entries: GrowingLru<(String, u16), AltSvcEntry>,
    broken: GrowingLru<(String, u16), Broken>,
    socks_udp_refused: GrowingLru<String, ()>,
}

impl Default for AltSvcCache {
    fn default() -> Self {
        Self {
            entries: GrowingLru::new(MAX_ENTRIES),
            broken: GrowingLru::new(MAX_ENTRIES),
            socks_udp_refused: GrowingLru::new(MAX_ENTRIES),
        }
    }
}

pub(super) fn alt_origin<'a>(host: &'a str, proxy: Option<&ProxyConfig>) -> Cow<'a, str> {
    match proxy {
        None => Cow::Borrowed(host),
        Some(proxy) => Cow::Owned(format!("{host}\u{1}{}", proxy.url_with_auth())),
    }
}

pub(super) fn proxy_endpoint(proxy: &ProxyConfig) -> String {
    format!("{}:{}", proxy.host(), proxy.port())
}

impl AltSvcCache {
    pub(super) fn mark_broken(&mut self, host: &str, port: u16) {
        let key = (host.to_string(), port);
        let mut broken = self.broken.pop(&key).unwrap_or(Broken {
            until: Instant::now(),
            failures: 0,
        });
        broken.failures += 1;
        let delay = BROKEN_INITIAL
            .checked_mul(1 << (broken.failures - 1).min(10))
            .unwrap_or(BROKEN_MAX)
            .min(BROKEN_MAX);
        broken.until = Instant::now() + delay;
        self.broken.put(key, broken);
    }

    pub(super) fn confirm(&mut self, host: &str, port: u16) {
        let key = (host.to_string(), port);
        self.broken.pop(&key);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.validated = true;
        }
    }

    pub(super) fn refuse_socks_udp(&mut self, endpoint: String) {
        self.socks_udp_refused.put(endpoint, ());
    }

    fn insert(&mut self, key: (String, u16), entry: AltSvcEntry) {
        self.entries.put(key, entry);
    }
}

pub(super) fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

pub(super) fn resolve_redirect(base: &Uri, location: &str) -> Result<Uri, Error> {
    let base = url::Url::parse(&base.to_string())?;
    let mut next = base.join(location.trim())?;
    if !matches!(next.scheme(), "http" | "https") {
        return Err(Error::UnsupportedScheme(format!(
            "'{}' in redirect target {next}",
            next.scheme()
        )));
    }
    next.set_fragment(None);
    next.as_str()
        .parse()
        .map_err(|_| Error::Url(url::ParseError::InvalidDomainCharacter))
}

fn parse_alt_svc_max_age(entry: &str) -> Option<u64> {
    entry.split(';').find_map(|part| {
        part.trim()
            .strip_prefix("ma=")
            .and_then(|v| v.trim().parse().ok())
    })
}

impl super::Client {
    pub(super) fn follows_alt_svc(&self) -> bool {
        self.profile.quic.as_ref().is_some_and(|quic| quic.alt_svc)
    }

    pub(super) fn socks_h3(&self, proxy: Option<&ProxyConfig>) -> bool {
        let Some(proxy) = proxy else {
            return false;
        };
        cfg!(feature = "socks")
            && self.config.socks_http3
            && matches!(proxy.kind, crate::proxy::ProxyKind::Socks5)
            && self.follows_alt_svc()
            && !crate::util::lock_recover(&self.session.alt_svc)
                .socks_udp_refused
                .contains(&proxy_endpoint(proxy))
    }

    pub(super) fn follows_https_rr(&self) -> bool {
        self.profile.quic.as_ref().is_some_and(|quic| {
            quic.https_rr && (!quic.https_rr_doh_only || self.connector.uses_doh())
        })
    }

    pub(super) fn quic_stack_is_apple(&self) -> bool {
        self.quic_stack() == Some(crate::quic::QuicStack::Apple)
    }

    pub(super) fn quic_stack(&self) -> Option<crate::quic::QuicStack> {
        self.profile.quic.as_ref().map(|q| q.stack)
    }

    pub(super) fn alt_svc_h3_port(&self, host: &str, port: u16) -> Option<u16> {
        let (h3_port, validated) = self.session.alt_svc_alternative(host, port)?;
        (validated || self.quic_stack() != Some(crate::quic::QuicStack::Neqo)).then_some(h3_port)
    }
}

impl super::Connector {
    fn uses_doh(&self) -> bool {
        self.doh_resolver.is_some()
    }
}

impl super::Session {
    pub(super) fn h3_broken(&self, host: &str, port: u16) -> bool {
        let mut cache = crate::util::lock_recover(&self.alt_svc);
        cache
            .broken
            .get(&(host.to_string(), port))
            .is_some_and(|b| b.until > Instant::now())
    }

    pub(super) fn mark_alt_svc_broken(&self, host: &str, port: u16) {
        crate::util::lock_recover(&self.alt_svc).mark_broken(host, port);
    }

    pub(super) fn record_alt_svc(&self, host: &str, port: u16, headers: &[(String, String)]) {
        let mut advertised = false;
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("alt-svc") {
                continue;
            }
            advertised = true;
            #[allow(clippy::significant_drop_tightening)]
            let mut cache = crate::util::lock_recover(&self.alt_svc);
            let key = (host.to_string(), port);
            if value.trim().eq_ignore_ascii_case("clear") {
                cache.entries.pop(&key);
                return;
            }
            for part in value.split(',') {
                let part = part.trim();
                let Some(rest) = part.strip_prefix("h3=\":") else {
                    continue;
                };
                let Some(end) = rest.find('"') else {
                    continue;
                };
                let Ok(h3_port) = rest[..end].parse::<u16>() else {
                    continue;
                };
                let max_age = parse_alt_svc_max_age(part).unwrap_or(86400);
                let expires = Instant::now()
                    .checked_add(Duration::from_secs(max_age))
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(86400));
                let validated = cache
                    .entries
                    .get(&key)
                    .is_some_and(|e| e.h3_port == h3_port && e.validated);
                cache.insert(
                    key,
                    AltSvcEntry {
                        h3_port,
                        expires,
                        validated,
                    },
                );
                return;
            }
        }
        if advertised {
            crate::util::lock_recover(&self.alt_svc)
                .entries
                .pop(&(host.to_string(), port));
        }
    }
}

impl super::Session {
    pub(super) fn alt_svc_alternative(&self, host: &str, port: u16) -> Option<(u16, bool)> {
        if self.h3_broken(host, port) {
            return None;
        }
        let mut cache = crate::util::lock_recover(&self.alt_svc);
        cache
            .entries
            .get(&(host.to_string(), port))
            .filter(|e| e.expires > Instant::now())
            .map(|e| (e.h3_port, e.validated))
    }
}
