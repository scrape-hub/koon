use http::Uri;

use super::fetch_metadata::{compute_fetch_site, serialized_origin};
use super::{Family, Protocol};

pub(crate) struct Preload<'a> {
    pub(crate) family: Family,
    pub(crate) url: &'a Uri,
    pub(crate) page: &'a Uri,
    pub(crate) destination: &'static str,
    pub(crate) cors: bool,
    pub(crate) credentials: bool,
    pub(crate) referer: Option<String>,
    pub(crate) urgency: u8,
}

pub(crate) fn preload_headers(
    preload: &Preload,
    profile: &[(String, String)],
) -> Vec<(String, String)> {
    let from_profile = |name: &str| {
        profile
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if preload.family == Family::Firefox {
        return firefox_preload_headers(preload, profile);
    }
    let page_origin = serialized_origin(preload.page);
    let site = compute_fetch_site(preload.url, &page_origin);
    let mut headers = vec![("accept".to_string(), accept(preload.destination, profile))];
    if preload.cors && serialized_origin(preload.url) != page_origin {
        headers.push(("origin".into(), page_origin.clone()));
    }
    headers.push(("sec-fetch-site".into(), site.into()));
    let mode = if preload.cors { "cors" } else { "no-cors" };
    headers.push(("sec-fetch-mode".into(), mode.into()));
    headers.push(("sec-fetch-dest".into(), preload.destination.into()));
    if preload.credentials && site == "cross-site" && preload.url.scheme_str() == Some("https") {
        headers.push(("sec-fetch-storage-access".into(), "active".into()));
    }
    if let Some(referer) = &preload.referer {
        headers.push(("referer".into(), referer.clone()));
    }
    for name in ["user-agent", "accept-encoding", "accept-language"] {
        if let Some(value) = from_profile(name) {
            headers.push((name.into(), value));
        }
    }
    let priority = match preload.urgency {
        3 => "i".to_string(),
        urgency => format!("u={urgency}, i"),
    };
    headers.push(("priority".into(), priority));
    headers
}

const FIREFOX_STORAGE_ACCESS_FROM: u32 = 147;

pub(super) fn firefox_sends_storage_access(profile: &[(String, String)]) -> bool {
    firefox_major(profile).is_some_and(|major| major >= FIREFOX_STORAGE_ACCESS_FROM)
}

fn firefox_major(profile: &[(String, String)]) -> Option<u32> {
    let agent = profile
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("user-agent"))?;
    let digits = agent.1.split("Firefox/").nth(1)?;
    digits
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn firefox_preload_headers(
    preload: &Preload,
    profile: &[(String, String)],
) -> Vec<(String, String)> {
    let from_profile = |name: &str| {
        profile
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    let major = firefox_major(profile);
    let accept = match preload.destination {
        "style" => "text/css,*/*;q=0.1".to_string(),
        "image" if major.is_some_and(|m| m >= 158) => {
            "image/avif,image/jxl,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5".into()
        }
        "image" => "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5".into(),
        _ => "*/*".into(),
    };
    let page_origin = serialized_origin(preload.page);
    let site = compute_fetch_site(preload.url, &page_origin);
    let mut headers = Vec::new();
    if let Some(agent) = from_profile("user-agent") {
        headers.push(("user-agent".into(), agent));
    }
    headers.push(("accept".into(), accept));
    for name in ["accept-language", "accept-encoding"] {
        if let Some(value) = from_profile(name) {
            headers.push((name.into(), value));
        }
    }
    headers.push(("x-moz".into(), "early hint".into()));
    if preload.cors && serialized_origin(preload.url) != page_origin {
        headers.push(("origin".into(), page_origin));
    }
    if preload.credentials
        && site == "cross-site"
        && preload.url.scheme_str() == Some("https")
        && firefox_sends_storage_access(profile)
    {
        headers.push(("sec-fetch-storage-access".into(), "none".into()));
    }
    if let Some(referer) = &preload.referer {
        headers.push(("referer".into(), referer.clone()));
    }
    let mode = if preload.cors { "cors" } else { "no-cors" };
    headers.push(("sec-fetch-dest".into(), preload.destination.into()));
    headers.push(("sec-fetch-mode".into(), mode.into()));
    headers.push(("sec-fetch-site".into(), site.into()));
    headers.push(("te".into(), "trailers".into()));
    headers
}

fn accept(destination: &str, profile: &[(String, String)]) -> String {
    match destination {
        "style" => "text/css,*/*;q=0.1".into(),
        "image" => {
            let jxl = profile.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("accept") && value.contains("image/jxl")
            });
            format!(
                "{}image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
                if jxl { "image/jxl," } else { "" }
            )
        }
        _ => "*/*".into(),
    }
}

pub(crate) fn render_preload(
    family: Family,
    headers: &[(String, String)],
    protocol: Protocol,
    uri: &Uri,
    cookie: Option<&str>,
    proxy_headers: Option<&[(String, String)]>,
    alt_used: Option<&str>,
) -> Vec<(String, String)> {
    if family == Family::Firefox {
        return render_firefox_preload(headers, protocol, uri, cookie, proxy_headers, alt_used);
    }
    match protocol {
        Protocol::Http2 | Protocol::Http3 => {
            let mut out = headers.to_vec();
            if let Some(cookie) = cookie {
                let at = out
                    .iter()
                    .position(|(name, _)| name == "priority")
                    .unwrap_or(out.len());
                out.insert(at, ("cookie".into(), cookie.into()));
            }
            out
        }
        Protocol::Http1 => {
            let mut out = vec![
                ("Host".to_string(), super::host_header(uri)),
                ("Connection".to_string(), "keep-alive".to_string()),
            ];
            out.extend(proxy_headers.unwrap_or(&[]).iter().cloned());
            out.extend(
                headers
                    .iter()
                    .filter(|(name, _)| name != "priority")
                    .map(|(name, value)| (title_case(name), value.clone())),
            );
            if let Some(cookie) = cookie {
                out.push(("Cookie".into(), cookie.into()));
            }
            out
        }
    }
}

fn render_firefox_preload(
    headers: &[(String, String)],
    protocol: Protocol,
    uri: &Uri,
    cookie: Option<&str>,
    proxy_headers: Option<&[(String, String)]>,
    alt_used: Option<&str>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| name != "te" || protocol == Protocol::Http2)
        .cloned()
        .collect();
    let at = |out: &[(String, String)], name: &str| out.iter().position(|(n, _)| n == name);
    if let (Protocol::Http3, Some(alt)) = (protocol, alt_used) {
        let slot = at(&out, "accept-encoding").map_or(out.len(), |i| i + 1);
        out.insert(slot, ("alt-used".into(), alt.into()));
    }
    let slot = at(&out, "referer")
        .map(|i| i + 1)
        .or_else(|| at(&out, "sec-fetch-dest"))
        .unwrap_or(out.len());
    if let Some(cookie) = cookie {
        out.insert(slot, ("cookie".into(), cookie.into()));
    }
    if protocol != Protocol::Http1 {
        return out;
    }
    let connection = at(&out, "referer")
        .or_else(|| at(&out, "sec-fetch-dest"))
        .unwrap_or(out.len());
    out.insert(connection, ("connection".into(), "keep-alive".into()));
    let mut wire = vec![("Host".to_string(), super::host_header(uri))];
    wire.extend(proxy_headers.unwrap_or(&[]).iter().cloned());
    wire.extend(
        out.into_iter()
            .map(|(name, value)| (title_case(&name), value)),
    );
    wire
}

fn title_case(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect::<Vec<_>>()
        .join("-")
}
