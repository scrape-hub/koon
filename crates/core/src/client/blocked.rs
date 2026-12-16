use super::headers::header_value;

const SCAN_BYTES: usize = 400_000;
const SMALL_PAGE: usize = 50_000;

const CF_CHL_OPT: u32 = 0;
const CAPTCHA_DELIVERY: u32 = 1;
const PX_CAPTCHA: u32 = 2;
const ACCESS_DENIED: u32 = 3;
const SEC_IF_CPT: u32 = 4;
const BM_VERIFY: u32 = 5;
const SEC_VERIFY: u32 = 6;
const SEC_CP_CHALLENGE: u32 = 7;
const AWSWAF: u32 = 8;
const CHALLENGE_JS: u32 = 9;
const INCAPSULA_INCIDENT: u32 = 10;
const INCAPSULA_RESOURCE: u32 = 11;
const KPSDK: u32 = 12;
const IPS_JS: u32 = 13;
const BLN_STORE: u32 = 14;
const UNUSUAL_TRAFFIC: u32 = 15;
const ENABLE_JS: u32 = 16;
const VALIDATE_CAPTCHA: u32 = 17;
const AUTOMATED_ACCESS: u32 = 18;
const ABUSE_COMPONENT: u32 = 19;
const FRIENDLY_GUARD: u32 = 20;
const SHOPIFY_CHALLENGE: u32 = 21;
const SCRIPT: u32 = 22;
const FORM_HIDDEN: u32 = 23;
const HIGH_DEMAND: u32 = 24;
const REQUEST_FATE: u32 = 25;
const TITLE: u32 = 26;
const MARKERS: [&str; 27] = [
    "cf_chl_opt",
    "captcha-delivery.com",
    "px-captcha",
    "access to this page has been denied",
    "sec-if-cpt",
    "bm-verify",
    "/_sec/verify",
    "/_sec/cp_challenge",
    "awswaf",
    "challenge.js",
    "incapsula incident",
    "_incapsula_resource?cwudnsai",
    "kpsdk",
    "ips.js",
    "__blnchallengestore",
    "unusual traffic from your computer",
    "/httpservice/retry/enablejs",
    "/errors/validatecaptcha",
    "to discuss automated access",
    "<abuse-component",
    "/__friendly-guard/v1/continue",
    "__shopify_challenge",
    "<script",
    "<form hidden",
    "experiencing high demand",
    "\"request_fate\":\"challengejs\"",
    "<title",
];

const BLOCK_TITLES: &[&str] = &[
    "just a moment...",
    "access denied",
    "client challenge",
    "pardon our interruption",
    "bot or not?",
];

const SMALL_PAGE_TITLE_WORDS: &[&str] = &[
    "captcha",
    "security check",
    "verifying connection",
    "human verification",
    "are you human",
    "access denied",
    "access to this page has been denied",
    "too many requests",
    "permission denied",
];

/// The bot protection that answered instead of the page, or `None` for the page itself.
///
/// Values: `cloudflare`, `akamai`, `datadome`, `perimeterx`, `aws-waf`, `imperva`, `kasada`,
/// `baleen`, `google`, `amazon`, `javascript` (a JavaScript challenge of no known vendor),
/// `block-page` (a block page of no known vendor) and `consent` (a cookie consent page). A plain
/// error status without such a page gives `None`, and so does a 2xx answer other than HTML unless
/// its headers or DataDome's JSON name a challenge. `body` is the decoded body; for a streaming
/// response, its first part.
#[must_use]
pub fn blocked_by(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    url: &str,
) -> Option<&'static str> {
    let header = |name: &str| header_value(headers, name).map(str::to_ascii_lowercase);
    if header("cf-mitigated").as_deref() == Some("challenge") {
        return Some("cloudflare");
    }
    if matches!(
        header("x-amzn-waf-action").as_deref(),
        Some("challenge" | "captcha")
    ) {
        return Some("aws-waf");
    }
    let dd_status = header("x-dd-b").or_else(|| header("x-sf-cc-x-dd-b"));
    if dd_status.is_some_and(|v| v.trim().parse::<u32>().is_ok_and(|n| n != 0)) {
        return Some("datadome");
    }
    let parsed = url::Url::parse(url).ok();
    let host = parsed
        .as_ref()
        .and_then(url::Url::host_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let path = parsed
        .as_ref()
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default();
    if ["consent.google.", "consent.yahoo.", "guce.yahoo."]
        .iter()
        .any(|h| host.starts_with(h))
    {
        return Some("consent");
    }
    if path.starts_with("/sorry/") && crate::util::site(&host).starts_with("google.") {
        return Some("google");
    }
    let content_type = header("content-type");
    if !is_text(content_type.as_deref(), body) {
        return None;
    }

    let scanned = &body[..body.len().min(SCAN_BYTES)];
    let html = match content_type.as_deref() {
        Some(ct) => ct.contains("html"),
        None => body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<'),
    };
    if (200..300).contains(&status) && !html {
        return memchr::memmem::find(scanned, b"\"url\":\"https://geo.captcha-delivery.com/")
            .map(|_| "datadome");
    }

    let size = body.len();
    let (found, title_at) = scan_markers(scanned);
    let title = title(scanned, title_at);
    let has = |marker: u32| found & (1 << marker) != 0;

    if has(CF_CHL_OPT) || title == "attention required! | cloudflare" {
        return Some("cloudflare");
    }
    if cloudflare_precursor(status, scanned) {
        return Some("cloudflare");
    }
    if size < 60_000 && has(CAPTCHA_DELIVERY) {
        return Some("datadome");
    }
    if size < SMALL_PAGE && (has(PX_CAPTCHA) || has(ACCESS_DENIED)) {
        return Some("perimeterx");
    }
    if has(SEC_IF_CPT) || (has(BM_VERIFY) && has(SEC_VERIFY)) || has(SEC_CP_CHALLENGE) {
        return Some("akamai");
    }
    if status >= 400
        && size < SMALL_PAGE
        && loads_sbsd_script(&String::from_utf8_lossy(&scanned.to_ascii_lowercase()))
    {
        return Some("akamai");
    }
    if status == 202 && (has(AWSWAF) || has(CHALLENGE_JS)) {
        return Some("aws-waf");
    }
    if title.contains("pardon our interruption")
        || has(INCAPSULA_INCIDENT)
        || has(INCAPSULA_RESOURCE)
    {
        return Some("imperva");
    }
    if status == 429 && (has(KPSDK) || has(IPS_JS)) {
        return Some("kasada");
    }
    if has(REQUEST_FATE) || (size < SMALL_PAGE && has(BLN_STORE)) {
        return Some("baleen");
    }
    if (size < SMALL_PAGE && has(UNUSUAL_TRAFFIC)) || has(ENABLE_JS) {
        return Some("google");
    }
    if has(VALIDATE_CAPTCHA) || has(AUTOMATED_ACCESS) {
        return Some("amazon");
    }
    if size < SMALL_PAGE && has(ABUSE_COMPONENT) {
        return Some("javascript");
    }
    if has(FRIENDLY_GUARD) {
        return Some("javascript");
    }
    if status >= 400 && size < SMALL_PAGE && has(SHOPIFY_CHALLENGE) && has(SCRIPT) {
        return Some("javascript");
    }
    if (size < 20_000 && has(FORM_HIDDEN) && has(SCRIPT))
        || (size < 10_000
            && title.is_empty()
            && memchr::memmem::find_iter(&scanned.to_ascii_lowercase(), b"_0x").count() > 20)
        || (status == 202 && html && size < 5_000 && has(SCRIPT))
    {
        return Some("javascript");
    }
    if (size < 30_000 && has(HIGH_DEMAND))
        || (path.contains("captcha") && html && size < SMALL_PAGE)
        || BLOCK_TITLES.contains(&title.as_str())
        || title.contains("prove your humanity")
        || (size < SMALL_PAGE && SMALL_PAGE_TITLE_WORDS.iter().any(|w| title.contains(w)))
    {
        return Some("block-page");
    }
    None
}

fn loads_sbsd_script(lowercase_html: &str) -> bool {
    lowercase_html.match_indices("?v=").any(|(at, _)| {
        let uuid = lowercase_html.as_bytes()[at + 3..].iter().take(36);
        let is_uuid = uuid.len() == 36
            && uuid.enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => *c == b'-',
                _ => c.is_ascii_hexdigit(),
            });
        let before = &lowercase_html[..at];
        let Some(quote) = before.rfind(['"', '\'']) else {
            return false;
        };
        let path = &before[quote + 1..];
        is_uuid
            && before[..quote].ends_with("src=")
            && path.starts_with('/')
            && path.matches('/').count() >= 3
    })
}

fn is_text(content_type: Option<&str>, body: &[u8]) -> bool {
    if body.starts_with(b"%PDF-") {
        return false;
    }
    match content_type {
        None => true,
        Some(ct) => ["html", "text", "xml", "json", "javascript"]
            .iter()
            .any(|t| ct.contains(t)),
    }
}

fn title(html: &[u8], at: Option<usize>) -> String {
    let Some(at) = at else {
        return String::new();
    };
    let rest = &html[at..];
    let Some(open) = memchr::memchr(b'>', rest) else {
        return String::new();
    };
    let inner = &rest[open + 1..];
    let end = memchr::memchr_iter(b'<', inner)
        .find(|&i| inner[i..].len() >= 8 && inner[i..i + 8].eq_ignore_ascii_case(b"</title>"))
        .unwrap_or(inner.len());
    String::from_utf8_lossy(&inner[..end].to_ascii_lowercase())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn scan_markers(page: &[u8]) -> (u64, Option<usize>) {
    static AUTOMATON: std::sync::LazyLock<aho_corasick::AhoCorasick> =
        std::sync::LazyLock::new(|| {
            aho_corasick::AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(MARKERS)
                .expect("the markers form an automaton")
        });
    let mut found = 0;
    let mut title_at = None;
    for hit in AUTOMATON.find_overlapping_iter(page) {
        let marker = hit.pattern().as_u32();
        found |= 1 << marker;
        if marker == TITLE && title_at.is_none() {
            title_at = Some(hit.start());
        }
    }
    (found, title_at)
}

pub(super) fn cloudflare_precursor(status: u16, body: &[u8]) -> bool {
    status >= 400
        && memchr::memmem::find(body, b"/cdn-cgi/challenge-platform/scripts/precursor/").is_some()
}
