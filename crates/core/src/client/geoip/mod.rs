mod languages;

use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::OnceCell;
use tokio::time::Duration;

use crate::error::Error;
use crate::proxy::ProxyConfig;
use crate::util::GrowingLru;

#[derive(Debug)]
pub(crate) struct Geo {
    pub accept_language: Option<String>,
}

pub(crate) struct GeoCache {
    languages: bool,
    lookups: Mutex<GrowingLru<String, Arc<OnceCell<Arc<Geo>>>>>,
}

const MAX_LOOKUPS: usize = 1000;

impl GeoCache {
    pub fn new(languages: bool) -> Self {
        Self {
            languages,
            lookups: Mutex::new(GrowingLru::new(MAX_LOOKUPS)),
        }
    }
}

const SERVICES: [(&str, Fields); 2] = [
    ("https://ipinfo.io/json", ipinfo),
    ("https://ipwho.is/", ipwhois),
];

type Fields = fn(&Value) -> Option<(&str, &str)>;

fn ipinfo(answer: &Value) -> Option<(&str, &str)> {
    Some((answer["country"].as_str()?, answer["timezone"].as_str()?))
}

fn ipwhois(answer: &Value) -> Option<(&str, &str)> {
    Some((
        answer["country_code"].as_str()?,
        answer["timezone"]["id"].as_str()?,
    ))
}

const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn locale_of(country: &str) -> String {
    let country = country.to_ascii_uppercase();
    let language = languages::LANGUAGES
        .binary_search_by(|(region, _)| (*region).cmp(country.as_str()))
        .map_or("en", |i| languages::LANGUAGES[i].1);
    format!("{language}-{country}")
}

fn read(answer: &Value, fields: Fields) -> Option<(&str, &str)> {
    let (country, time_zone) = fields(answer)?;
    let country_ok = country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic());
    let zone_ok = !time_zone.is_empty()
        && time_zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b));
    (country_ok && zone_ok).then_some((country, time_zone))
}

impl super::Client {
    pub(super) async fn geo(&self, proxy: Option<&ProxyConfig>) -> Result<Option<Arc<Geo>>, Error> {
        let Some(cache) = &self.session.geoip else {
            return Ok(None);
        };
        let key = proxy.map(ProxyConfig::url_with_auth).unwrap_or_default();
        let lookup = {
            let mut lookups = crate::util::lock_recover(&cache.lookups);
            if let Some(found) = lookups.get(&key) {
                found.clone()
            } else {
                let made = Arc::<OnceCell<Arc<Geo>>>::default();
                lookups.put(key.clone(), made.clone());
                made
            }
        };
        match lookup
            .get_or_try_init(|| self.look_up_geo(proxy, cache.languages))
            .await
        {
            Ok(geo) => Ok(Some(geo.clone())),
            Err(error) => {
                let mut lookups = crate::util::lock_recover(&cache.lookups);
                if lookups
                    .get(&key)
                    .is_some_and(|found| Arc::ptr_eq(found, &lookup))
                {
                    lookups.pop(&key);
                }
                Err(error)
            }
        }
    }

    async fn look_up_geo(
        &self,
        proxy: Option<&ProxyConfig>,
        languages: bool,
    ) -> Result<Arc<Geo>, Error> {
        let mut failures = Vec::new();
        for (url, fields) in SERVICES {
            let answer = match tokio::time::timeout(SERVICE_TIMEOUT, self.geo_answer(url, proxy))
                .await
                .unwrap_or(Err(Error::Timeout))
            {
                Ok(answer) => answer,
                Err(error) => {
                    failures.push(format!("{url}: {error}"));
                    continue;
                }
            };
            let Some((country, _time_zone)) = read(&answer, fields) else {
                failures.push(format!("{url}: no country and time zone in its answer"));
                continue;
            };
            let accept_language = languages
                .then(|| crate::profile::accept_language(&self.profile, &locale_of(country)));
            return Ok(Arc::new(Geo { accept_language }));
        }
        Err(Error::Proxy(
            format!(
                "geoip found no country and time zone of the exit IP ({})",
                failures.join("; ")
            ),
            None,
        ))
    }
}
