use super::{BrowserProfile, Os, Release, SAFARI_VERSIONS, SafariVersion, Stack};
use crate::client::headers::order_tables::{
    SAFARI_NAV, SAFARI_SONOMA_GET, SAFARI_SONOMA_LEGACY_FIRST,
};
use crate::profile::in_table_order;

const SAFARI_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

pub(super) fn safari_headers(
    fetch_metadata: bool,
    release: Release,
    user_agent: String,
) -> Vec<(String, String)> {
    let modern = release.http != Stack::Sonoma;
    let accept_encoding = if release.zstd {
        "gzip, deflate, br, zstd"
    } else {
        "gzip, deflate, br"
    };
    let mut headers = vec![
        ("user-agent", user_agent.as_str()),
        ("accept", SAFARI_ACCEPT),
        ("accept-language", "en-US,en;q=0.9"),
        ("accept-encoding", accept_encoding),
    ];
    if fetch_metadata || modern {
        headers.extend([
            ("sec-fetch-site", "none"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ]);
    }
    if modern {
        headers.push(("priority", "u=0, i"));
    }
    let order = match (modern, fetch_metadata) {
        (false, false) => SAFARI_SONOMA_LEGACY_FIRST,
        (false, true) => SAFARI_SONOMA_GET,
        (true, _) => SAFARI_NAV,
    };
    in_table_order(
        headers
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        order,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SafariLayout {
    pub(crate) stack: Stack,
    pub(crate) ios: bool,
    pub(crate) fetch_metadata: bool,
    pub(crate) chips: bool,
    pub(crate) version: (u32, u32),
}

fn http_stack(ios: bool, version: Option<(u32, u32)>) -> Stack {
    let listed = |entry: &SafariVersion| -> (u32, u32) {
        let mut parts = entry.version.split('.').map(|p| p.parse().unwrap_or(0));
        (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
    };
    let entry = match version {
        None => SAFARI_VERSIONS.last(),
        Some(version) => SAFARI_VERSIONS
            .iter()
            .rev()
            .find(|entry| listed(entry) <= version)
            .or(SAFARI_VERSIONS.first()),
    }
    .expect("the table lists Safari versions");
    let os = if ios { Os::Ios } else { Os::MacOS };
    entry.release(os).unwrap_or(entry.macos).http
}

impl SafariLayout {
    pub(crate) fn of(profile: &BrowserProfile) -> Self {
        let user_agent = profile.user_agent().unwrap_or("");
        let ios = user_agent.contains("iPhone") || user_agent.contains("iPad");
        let mut version = user_agent
            .split("Version/")
            .nth(1)
            .and_then(|version| version.split(' ').next())
            .unwrap_or("")
            .split('.')
            .map(|part| part.parse::<u32>().ok());
        let (major, minor) = (version.next().flatten(), version.next().flatten());
        let stack = http_stack(ios, major.zip(minor.or(Some(0))));
        let fetch_metadata = profile
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-mode"));
        let chips = match (major, minor) {
            (Some(18), Some(4)) => true,
            (Some(26), minor) => minor.unwrap_or(0) >= 2,
            (Some(major), _) => major > 26,
            (None, _) => true,
        };
        Self {
            stack,
            ios,
            fetch_metadata,
            chips,
            version: (major.unwrap_or(u32::MAX), minor.unwrap_or(0)),
        }
    }
}
