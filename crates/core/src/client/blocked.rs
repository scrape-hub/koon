use super::headers::header_value;

const SCAN_BYTES: usize = 400_000;
const SMALL_PAGE: usize = 50_000;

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

    let mut b = scanned.to_vec();
    b.make_ascii_lowercase();
    let size = body.len();
    let title = title(&b);
    let has = |s: &str| memchr::memmem::find(&b, s.as_bytes()).is_some();

    if has("cf_chl_opt") || title == "attention required! | cloudflare" {
        return Some("cloudflare");
    }
    if size < 60_000 && has("captcha-delivery.com") {
        return Some("datadome");
    }
    if size < SMALL_PAGE && (has("px-captcha") || has("access to this page has been denied")) {
        return Some("perimeterx");
    }
    if has("sec-if-cpt") || (has("bm-verify") && has("/_sec/verify")) || has("/_sec/cp_challenge") {
        return Some("akamai");
    }
    if status >= 400 && size < SMALL_PAGE && loads_sbsd_script(&String::from_utf8_lossy(&b)) {
        return Some("akamai");
    }
    if status == 202 && (has("awswaf") || has("challenge.js")) {
        return Some("aws-waf");
    }
    if title.contains("pardon our interruption")
        || has("incapsula incident")
        || has("_incapsula_resource?cwudnsai")
    {
        return Some("imperva");
    }
    if status == 429 && (has("kpsdk") || has("ips.js")) {
        return Some("kasada");
    }
    if has("\"request_fate\":\"challengejs\"") || (size < SMALL_PAGE && has("__blnchallengestore"))
    {
        return Some("baleen");
    }
    if (size < SMALL_PAGE && has("unusual traffic from your computer"))
        || has("/httpservice/retry/enablejs")
    {
        return Some("google");
    }
    if has("/errors/validatecaptcha") || has("to discuss automated access") {
        return Some("amazon");
    }
    if size < SMALL_PAGE && has("<abuse-component") {
        return Some("javascript");
    }
    if has("/__friendly-guard/v1/continue") {
        return Some("javascript");
    }
    if status >= 400 && size < SMALL_PAGE && has("__shopify_challenge") && has("<script") {
        return Some("javascript");
    }
    if (size < 20_000 && has("<form hidden") && has("<script"))
        || (size < 10_000 && title.is_empty() && memchr::memmem::find_iter(&b, b"_0x").count() > 20)
        || (status == 202 && html && size < 5_000 && has("<script"))
    {
        return Some("javascript");
    }
    if (size < 30_000 && has("experiencing high demand"))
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

fn title(lowercase_html: &[u8]) -> String {
    let Some(start) = memchr::memmem::find(lowercase_html, b"<title") else {
        return String::new();
    };
    let rest = &lowercase_html[start..];
    let Some(open) = memchr::memchr(b'>', rest) else {
        return String::new();
    };
    let inner = &rest[open + 1..];
    let end = memchr::memmem::find(inner, b"</title>").unwrap_or(inner.len());
    String::from_utf8_lossy(&inner[..end])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}
