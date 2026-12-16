use crate::client::client_hints::Hint;

pub(crate) const CUSTOM: &str = "<custom>";

const CHROMIUM_NAV_HEAD: [&str; 3] = ["content-length", "cache-control", CUSTOM];

const CHROMIUM_NAV_TAIL: [&str; 16] = [
    "upgrade-insecure-requests",
    "content-type",
    "user-agent",
    "origin",
    "accept",
    "sec-gpc",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "sec-fetch-storage-access",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

const CHROMIUM_NAV_LEN: usize = CHROMIUM_NAV_HEAD.len() + Hint::ALL.len() + CHROMIUM_NAV_TAIL.len();

const fn chromium_nav() -> [&'static str; CHROMIUM_NAV_LEN] {
    let mut order = [""; CHROMIUM_NAV_LEN];
    let mut n = 0;
    let mut i = 0;
    while i < CHROMIUM_NAV_HEAD.len() {
        order[n] = CHROMIUM_NAV_HEAD[i];
        n += 1;
        i += 1;
    }
    i = 0;
    while i < Hint::ALL.len() {
        order[n] = Hint::ALL[i].header();
        n += 1;
        i += 1;
    }
    i = 0;
    while i < CHROMIUM_NAV_TAIL.len() {
        order[n] = CHROMIUM_NAV_TAIL[i];
        n += 1;
        i += 1;
    }
    order
}

const CHROMIUM_NAV_ORDER: [&str; CHROMIUM_NAV_LEN] = chromium_nav();

pub(crate) const CHROMIUM_NAV: &[&str] = &CHROMIUM_NAV_ORDER;

pub(super) const CHROMIUM_SERVICE_WORKER: &[&str] = &[
    "cache-control",
    "accept",
    "service-worker",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "user-agent",
    "accept-encoding",
    "accept-language",
    "cookie",
    "if-modified-since",
    "priority",
];

pub(super) const CHROMIUM_NETWORK_TAIL: &[&str] = &[
    "accept",
    "sec-gpc",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-storage-access",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

pub(crate) const FIREFOX_NAV: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "alt-used",
    "content-type",
    "content-length",
    "origin",
    "sec-fetch-storage-access",
    "connection",
    "referer",
    CUSTOM,
    "cookie",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "priority",
    "pragma",
    "cache-control",
    "te",
];

pub(super) const FIREFOX_CORS: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "alt-used",
    "referer",
    CUSTOM,
    "content-type",
    "content-length",
    "origin",
    "sec-fetch-storage-access",
    "connection",
    "cookie",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "priority",
    "te",
];

pub(super) const FIREFOX_PREFLIGHT: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "alt-used",
    "access-control-request-method",
    "access-control-request-headers",
    "referer",
    "origin",
    "sec-fetch-storage-access",
    "connection",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "priority",
    "te",
];

pub(super) const FIREFOX_REDIRECT: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "alt-used",
    "content-type",
    "content-length",
    CUSTOM,
    "referer",
    "origin",
    "sec-fetch-storage-access",
    "connection",
    "cookie",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "priority",
    "te",
];

pub(crate) const OKHTTP: &[&str] = &[
    CUSTOM,
    "content-type",
    "content-length",
    "host",
    "connection",
    "accept-encoding",
    "cookie",
    "user-agent",
];

pub(super) const OKHTTP_IF_ABSENT: &[&str] = &["connection", "accept-encoding", "user-agent"];

pub(crate) const SAFARI_SONOMA_GET: &[&str] = &[
    "accept",
    "sec-fetch-site",
    "cookie",
    "accept-encoding",
    "sec-fetch-mode",
    "user-agent",
    "accept-language",
    "sec-fetch-dest",
    CUSTOM,
];

pub(crate) const SAFARI_NAV: &[&str] = &[
    "sec-fetch-dest",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "accept-language",
    "priority",
    "accept-encoding",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_GET_REFERER: &[&str] = &[
    "accept",
    "sec-fetch-site",
    "cookie",
    "sec-fetch-dest",
    "accept-language",
    "sec-fetch-mode",
    "user-agent",
    "referer",
    "accept-encoding",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_BODY: &[&str] = &[
    "content-type",
    "accept",
    "sec-fetch-site",
    "accept-language",
    "accept-encoding",
    "sec-fetch-mode",
    "origin",
    "user-agent",
    "referer",
    "content-length",
    "sec-fetch-dest",
    "cookie",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_H3_GET: &[&str] = &[
    "accept",
    "sec-fetch-site",
    "cookie",
    "priority",
    "sec-fetch-mode",
    "user-agent",
    "accept-language",
    "sec-fetch-dest",
    "accept-encoding",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_H3_GET_REFERER: &[&str] = &[
    "accept",
    "sec-fetch-site",
    "priority",
    "accept-encoding",
    "sec-fetch-mode",
    "accept-language",
    "user-agent",
    "referer",
    "cookie",
    "sec-fetch-dest",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_H3_BODY: &[&str] = &[
    "content-type",
    "accept",
    "sec-fetch-site",
    "priority",
    "accept-language",
    "accept-encoding",
    "sec-fetch-mode",
    "origin",
    "user-agent",
    "referer",
    "content-length",
    "sec-fetch-dest",
    "cookie",
    CUSTOM,
];

pub(crate) const SAFARI_SONOMA_LEGACY_FIRST: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_LEGACY_GET: &[&str] = &[
    "cookie",
    "accept",
    "user-agent",
    "accept-language",
    "accept-encoding",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_LEGACY_GET_REFERER: &[&str] = &[
    "cookie",
    "accept",
    "accept-encoding",
    "user-agent",
    "accept-language",
    "referer",
    CUSTOM,
];

pub(super) const SAFARI_SONOMA_LEGACY_BODY: &[&str] = &[
    "accept",
    "content-type",
    "origin",
    "cookie",
    "content-length",
    "accept-language",
    "user-agent",
    "referer",
    "accept-encoding",
    CUSTOM,
];
