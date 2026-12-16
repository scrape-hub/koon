use http::{Method, Uri};

use super::order::host_header;
use super::util::{is_get_or_head, page_url, remove, set};
use super::{Family, Mode, PageRequest, RequestContext};
use crate::cookie::{CookieContext, CookieRules, SameSiteRules, ThirdPartyCookies, top_level_site};
use crate::profile::{BrowserProfile, SafariLayout, SafariStack};
use crate::util::same_site;

pub(super) fn detect_mode(
    method: &Method,
    origin: Option<&str>,
    content_type: Option<&str>,
    accept: Option<&str>,
) -> Mode {
    let navigation_accept = accept.is_none_or(|a| a.to_ascii_lowercase().contains("text/html"));
    if !is_get_or_head(method) {
        return if navigation_accept && is_form_submission(method, content_type) {
            Mode::FormNavigate
        } else {
            Mode::Cors
        };
    }
    if content_type.is_some_and(|ct| !ct.trim().is_empty())
        || origin.is_some()
        || !navigation_accept
    {
        Mode::Cors
    } else {
        Mode::Navigate
    }
}

fn is_form_submission(method: &Method, content_type: Option<&str>) -> bool {
    let ct = content_type.unwrap_or("").trim().to_ascii_lowercase();
    *method == Method::POST
        && (ct.starts_with("application/x-www-form-urlencoded")
            || ct.starts_with("multipart/form-data"))
}

pub(super) fn navigate_mode(method: &Method, content_type: Option<&str>) -> Mode {
    let plain = content_type
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .starts_with("text/plain");
    if is_form_submission(method, content_type) || (*method == Method::POST && plain) {
        Mode::FormNavigate
    } else {
        Mode::Navigate
    }
}

pub(crate) fn redirect_referrer(family: Family, referrer: &str, target: &Uri) -> Option<String> {
    let page = page_url(referrer).filter(|_| family.is_browser());
    let Some(page) = page else {
        return Some(referrer.to_string());
    };
    if compute_fetch_site(target, referrer) == "same-origin" {
        Some(referrer.to_string())
    } else if is_potentially_trustworthy(&page) && !is_potentially_trustworthy(target) {
        None
    } else {
        Some(format!("{}/", serialized_origin(&page)))
    }
}

pub(crate) fn cookie_context(
    rules: CookieRules,
    context: &RequestContext,
    method: &Method,
    uri: &Uri,
    cross_site_redirect: bool,
) -> CookieContext {
    let top_level_navigation = context.navigation() && context.frame.is_none();
    let frame_top = context.frame.as_ref().and_then(|f| f.top_url());
    let page = frame_top.clone().or_else(|| context.page());
    let top_same_site = frame_top
        .as_ref()
        .is_none_or(|top| compute_fetch_site(uri, &top.to_string()) != "cross-site");
    let same_site = top_same_site
        && context.initiator.as_deref().is_none_or(|_| {
            if rules.same_site == SameSiteRules::Chromium {
                context
                    .initiator_origin
                    .as_ref()
                    .is_some_and(|origin| origin.relation(uri) != FetchSite::CrossSite)
            } else {
                page.as_ref()
                    .and_then(|page| Some(same_site(page.host()?, uri.host()?)))
                    .unwrap_or(false)
            }
        })
        && !(cross_site_redirect && rules.same_site != SameSiteRules::Chromium);
    let top_level = page
        .as_ref()
        .filter(|_| !top_level_navigation)
        .unwrap_or(uri);
    let third_party = top_level
        .host()
        .zip(uri.host())
        .is_some_and(|(top, host)| !crate::util::same_site(top, host))
        || (rules.redirect_is_third_party && cross_site_redirect && !top_level_navigation);
    CookieContext {
        same_site,
        top_level_navigation,
        safe_method: matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE"),
        rules,
        top_level_site: top_level_site(top_level),
        third_party,
    }
}

pub(crate) fn cookie_rules(profile: &BrowserProfile) -> CookieRules {
    match Family::of(profile) {
        Family::Chromium => CookieRules {
            same_site: SameSiteRules::Chromium,
            third_party: ThirdPartyCookies::Allowed,
            chips: true,
            redirect_is_third_party: false,
        },
        Family::Firefox => CookieRules {
            same_site: SameSiteRules::UnspecifiedIsNone,
            third_party: ThirdPartyCookies::Partitioned,
            chips: true,
            redirect_is_third_party: false,
        },
        Family::Safari => {
            let layout = SafariLayout::of(profile);
            CookieRules {
                same_site: SameSiteRules::UnspecifiedIsNone,
                third_party: ThirdPartyCookies::Blocked,
                chips: layout.chips,
                redirect_is_third_party: layout.stack != SafariStack::Tahoe,
            }
        }
        _ => CookieRules::NONE,
    }
}

pub(super) fn fetch_site(
    family: Family,
    mode: Mode,
    uri: &Uri,
    redirect_chain: &[Uri],
    initiator: Option<Option<&Origin>>,
) -> Option<&'static str> {
    let initiator = initiator?;
    let chain = if family == Family::Safari && mode != Mode::Cors {
        &[]
    } else {
        redirect_chain
    };
    chain
        .iter()
        .chain([uri])
        .map(|url| initiator.map_or(FetchSite::CrossSite, |origin| origin.relation(url)))
        .max()
        .map(FetchSite::as_str)
}

pub(super) fn apply_mode(
    headers: &mut Vec<(String, String)>,
    family: Family,
    mode: Mode,
    fetch_site: Option<&str>,
    caller_sets_accept: bool,
    dest: Option<&str>,
    page_request: PageRequest,
) {
    if let Some(site) = fetch_site {
        set(headers, "sec-fetch-site", site);
    }
    match mode {
        Mode::Navigate => {
            if dest.is_some_and(|d| d.eq_ignore_ascii_case("iframe")) {
                remove(headers, "sec-fetch-user");
                if family == Family::Firefox {
                    set(headers, "priority", "u=4");
                }
            }
        }
        Mode::FormNavigate => {
            if family == Family::Chromium && !headers.iter().any(|(k, _)| k == "cache-control") {
                headers.push(("cache-control".into(), "max-age=0".into()));
            }
        }
        Mode::Cors => {
            set(headers, "sec-fetch-mode", "cors");
            set(headers, "sec-fetch-dest", "empty");
            if fetch_site.is_none() {
                set(headers, "sec-fetch-site", "same-origin");
            }
            remove(headers, "sec-fetch-user");
            remove(headers, "upgrade-insecure-requests");
            if !caller_sets_accept {
                set(headers, "accept", "*/*");
            }
            match subresource_priority(family, dest) {
                Some(priority) => set(headers, "priority", priority),
                None => remove(headers, "priority"),
            }
            if let PageRequest::Xhr { sync } = page_request {
                apply_xhr(headers, family, sync);
            }
        }
    }
    if matches!(
        page_request,
        PageRequest::ScriptNavigation | PageRequest::Reload { .. }
    ) {
        remove(headers, "sec-fetch-user");
    }
    if let PageRequest::Reload { bypass_cache } = page_request {
        apply_reload(headers, family, bypass_cache);
    }
}

fn apply_xhr(headers: &mut Vec<(String, String)>, family: Family, sync: bool) {
    match family {
        Family::Chromium if sync => set(headers, "priority", "u=0, i"),
        Family::Firefox => remove(headers, "priority"),
        Family::Safari if sync => {
            headers.retain(|(k, _)| !k.starts_with("sec-fetch-"));
            set(headers, "priority", "u=5, i");
        }
        _ => {}
    }
}

fn apply_reload(headers: &mut Vec<(String, String)>, family: Family, bypass_cache: bool) {
    match family {
        Family::Chromium | Family::Safari => {
            headers.push(("cache-control".into(), "max-age=0".into()))
        }
        Family::Firefox if bypass_cache => {
            headers.push(("pragma".into(), "no-cache".into()));
            headers.push(("cache-control".into(), "no-cache".into()));
        }
        _ => {}
    }
}

pub(super) fn subresource_priority(family: Family, dest: Option<&str>) -> Option<&'static str> {
    match family {
        Family::Safari => match dest {
            Some("style" | "script") => Some("u=1, i"),
            Some("image") => Some("u=5, i"),
            _ => Some("u=3, i"),
        },
        Family::Firefox => match dest {
            Some("style") => Some("u=2"),
            Some("image") => Some("u=5, i"),
            Some("script" | "font") => None,
            _ => Some("u=4"),
        },
        Family::Chromium => match dest {
            Some("style" | "font") => Some("u=0"),
            Some("script") => Some("u=1"),
            Some("image") => Some("i"),
            _ => Some("u=1, i"),
        },
        _ => Some("u=1, i"),
    }
}

pub(super) fn insecure_accept_encoding(family: Family) -> Option<&'static str> {
    matches!(family, Family::Chromium | Family::Firefox | Family::Safari).then_some("gzip, deflate")
}

pub(super) fn apply_insecure_context(headers: &mut Vec<(String, String)>, family: Family) {
    headers.retain(|(k, _)| !k.starts_with("sec-fetch-"));
    if family == Family::Chromium {
        headers.retain(|(k, _)| !k.starts_with("sec-ch-") && k != "priority");
    }
    if let Some(encoding) = insecure_accept_encoding(family) {
        set(headers, "accept-encoding", encoding);
    }
}

pub fn is_potentially_trustworthy(uri: &Uri) -> bool {
    match uri.scheme_str() {
        Some("https" | "wss") => true,
        _ => {
            let host = crate::client::connection::strip_brackets(uri.host().unwrap_or(""));
            host == "localhost"
                || host.ends_with(".localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
    }
}

pub(super) fn serialized_origin(uri: &Uri) -> String {
    format!(
        "{}://{}",
        uri.scheme_str().unwrap_or("https"),
        host_header(uri)
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FetchSite {
    SameOrigin,
    SameSite,
    CrossSite,
}

impl FetchSite {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossSite => "cross-site",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Origin {
    scheme: String,
    host: String,
    port: u16,
    site: String,
}

impl Origin {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let uri = value.parse::<Uri>().ok()?;
        let scheme = uri.scheme_str().unwrap_or("").to_string();
        let host = uri.host().unwrap_or("").to_string();
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        Some(Self {
            site: crate::util::site(&host),
            scheme,
            host,
            port,
        })
    }

    pub(crate) fn relation(&self, request_url: &Uri) -> FetchSite {
        let scheme = request_url.scheme_str().unwrap_or("");
        let host = request_url.host().unwrap_or("");
        let port = request_url
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        if scheme != self.scheme {
            return FetchSite::CrossSite;
        }
        if host == self.host && port == self.port {
            return FetchSite::SameOrigin;
        }
        if host.eq_ignore_ascii_case(&self.host) || crate::util::site(host) == self.site {
            FetchSite::SameSite
        } else {
            FetchSite::CrossSite
        }
    }
}

pub(super) fn compute_fetch_site(request_url: &Uri, origin_value: &str) -> &'static str {
    Origin::parse(origin_value)
        .map_or(FetchSite::CrossSite, |origin| origin.relation(request_url))
        .as_str()
}
