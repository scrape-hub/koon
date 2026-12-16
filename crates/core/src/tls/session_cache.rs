use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use btls::ssl::{SslSession, SslVersion};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::util::GrowingLru;

const MAX_SESSIONS_PER_KEY: usize = 2;

const MAX_KEYS: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCacheExport {
    pub sessions: HashMap<String, String>,
}

type Entry = VecDeque<SslSession>;

struct Inner {
    map: GrowingLru<String, Entry>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            map: GrowingLru::new(MAX_KEYS),
        }
    }
}

#[derive(Clone)]
pub struct SessionCache {
    inner: Arc<Mutex<Inner>>,
}

impl Default for SessionCache {
    fn default() -> Self {
        Self::new()
    }
}

pub fn session_key(host: &str, port: u16, proxy: Option<&Url>) -> String {
    match proxy {
        Some(proxy) => format!("{host}:{port}|{}", proxy_id(proxy)),
        None => format!("{host}:{port}"),
    }
}

fn proxy_id(proxy: &Url) -> String {
    let mut id = format!("{}://", proxy.scheme());
    if !proxy.username().is_empty() {
        id.push_str(proxy.username());
        id.push('@');
    }
    id.push_str(proxy.host_str().unwrap_or_default());
    if let Some(port) = proxy.port() {
        id.push_str(&format!(":{port}"));
    }
    id
}

pub fn is_session_key(key: &str) -> bool {
    let key = match key.split_once('#') {
        Some((key, partition)) if crate::client::partition::is_session_suffix(partition) => key,
        Some(_) => return false,
        None => key,
    };
    let (origin, proxy) = match key.split_once('|') {
        Some((origin, proxy)) => (origin, Some(proxy)),
        None => (key, None),
    };
    let origin_ok = origin
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
    origin_ok
        && proxy.is_none_or(|proxy| Url::parse(proxy).is_ok_and(|url| proxy_id(&url) == proxy))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn expired(session: &SslSession, now: u64) -> bool {
    session.time().saturating_add(u64::from(session.timeout())) <= now
}

impl SessionCache {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
        }
    }

    pub fn insert(&self, key: &str, session: SslSession) {
        let mut inner = crate::util::lock_recover(&self.inner);
        if let Some(sessions) = inner.map.get_mut(key) {
            sessions.push_back(session);
            while sessions.len() > MAX_SESSIONS_PER_KEY {
                sessions.pop_front();
            }
        } else {
            inner.map.put(key.to_string(), VecDeque::from([session]));
        }
    }

    pub fn take(&self, key: &str) -> Option<SslSession> {
        let mut inner = crate::util::lock_recover(&self.inner);
        let sessions = inner.map.get_mut(key)?;
        let unix = unix_now();
        sessions.retain(|s| !expired(s, unix));
        let session = match sessions.back() {
            Some(newest) if newest.protocol_version() == SslVersion::TLS1_3 => sessions.pop_back(),
            Some(newest) => Some(newest.clone()),
            None => None,
        };
        if sessions.is_empty() {
            inner.map.pop(key);
        }
        session
    }

    pub fn export(&self) -> SessionCacheExport {
        let engine = base64::engine::general_purpose::STANDARD;
        let inner = crate::util::lock_recover(&self.inner);
        let sessions = inner
            .map
            .iter()
            .filter_map(|(key, sessions)| {
                let der = sessions.back()?.to_der().ok()?;
                Some((key.clone(), engine.encode(der)))
            })
            .collect();
        SessionCacheExport { sessions }
    }

    pub fn import(&self, export: &SessionCacheExport) {
        let engine = base64::engine::general_purpose::STANDARD;
        let mut inner = crate::util::lock_recover(&self.inner);
        for (key, b64) in &export.sessions {
            let Ok(der) = engine.decode(b64) else {
                continue;
            };
            let Ok(session) = SslSession::from_der(&der) else {
                continue;
            };
            inner.map.put(key.clone(), VecDeque::from([session]));
        }
    }
}
