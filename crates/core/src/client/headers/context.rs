use http::{Method, Uri};

use super::fetch_metadata::{detect_mode, fetch_site, navigate_mode, serialized_origin};
use super::util::{
    header_value, is_cors_preflight, is_get_or_head, merge_caller_headers, page_url,
};
use super::{Family, Mode, PageRequest};

#[derive(Debug, Clone, Default)]
pub(crate) struct Frame {
    pub(crate) initiator: Option<String>,
    pub(crate) top: Option<String>,
    pub(crate) credentials: Credentials,
    pub(crate) hints: Option<Vec<String>>,
    pub(crate) worker: bool,
    pub(crate) priority: Option<String>,
    pub(crate) navigation: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(dead_code)]
pub(crate) enum Credentials {
    #[default]
    Include,
    SameOrigin,
    Omit,
}

impl Frame {
    pub(crate) fn partition(&self, url: &Uri) -> crate::client::partition::Partition {
        use crate::client::partition::{Partition, site_of};
        let parse = |s: &str| s.parse::<Uri>().ok();
        let top_site = self
            .top
            .as_deref()
            .and_then(parse)
            .map_or_else(|| site_of(url), |top| site_of(&top));
        let frame_site = if self.navigation {
            site_of(url)
        } else {
            self.initiator
                .as_deref()
                .and_then(parse)
                .map_or_else(|| top_site.clone(), |initiator| site_of(&initiator))
        };
        let cross_site = frame_site != top_site;
        Partition::new(top_site, cross_site, !self.sends_cookies(url))
    }

    pub(crate) fn sends_cookies(&self, uri: &Uri) -> bool {
        match self.credentials {
            Credentials::Include => true,
            Credentials::Omit => false,
            Credentials::SameOrigin => self
                .initiator
                .as_deref()
                .is_some_and(|initiator| initiator == serialized_origin(uri)),
        }
    }

    pub(crate) fn top_url(&self) -> Option<Uri> {
        self.top.as_deref().and_then(|t| t.parse().ok())
    }
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub(super) mode: Mode,
    pub(crate) initiator: Option<String>,
    pub(super) own_origin: Option<String>,
    pub(super) fetch_site: Option<&'static str>,
    pub(super) element_cors: bool,
    pub(super) redirected: bool,
    pub(super) origin_from_redirect: bool,
    pub(super) page_request: PageRequest,
    pub(crate) frame: Option<std::sync::Arc<Frame>>,
    pub(super) initiator_origin: Option<super::fetch_metadata::Origin>,
    pub(super) caller: Vec<(String, String)>,
    pub(crate) preflight: bool,
}

impl RequestContext {
    pub fn new(
        family: Family,
        method: &Method,
        uri: &Uri,
        client: &[(String, String)],
        request: &[(String, String)],
        redirect_chain: &[Uri],
        mode: Option<Mode>,
    ) -> Self {
        Self::new_in(
            family,
            method,
            uri,
            client,
            request,
            redirect_chain,
            mode,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_in(
        family: Family,
        method: &Method,
        uri: &Uri,
        client: &[(String, String)],
        request: &[(String, String)],
        redirect_chain: &[Uri],
        mode: Option<Mode>,
        frame: Option<std::sync::Arc<Frame>>,
    ) -> Self {
        let caller = merge_caller_headers(client, request);
        let preflight = is_cors_preflight(method, client, request);
        let caller_value = |name: &str| header_value(&caller, name);
        let mode = match (mode, caller_value("sec-fetch-mode")) {
            (Some(mode), _) => mode,
            (None, Some(m)) if m.eq_ignore_ascii_case("navigate") => {
                navigate_mode(method, caller_value("content-type"))
            }
            (None, Some(_)) => Mode::Cors,
            (None, None) => detect_mode(
                method,
                caller_value("origin"),
                caller_value("content-type"),
                caller_value("accept"),
            ),
        };
        let referer_origin = frame
            .as_ref()
            .and_then(|f| f.initiator.clone())
            .or_else(|| {
                caller_value("referer")
                    .and_then(page_url)
                    .map(|page| serialized_origin(&page))
            });
        let element_cors = family == Family::Chromium
            && caller_value("sec-fetch-mode").is_some_and(|m| m.eq_ignore_ascii_case("cors"))
            && caller_value("sec-fetch-dest").is_some_and(|d| !d.eq_ignore_ascii_case("empty"));
        let request_origin = caller_value("origin")
            .map(str::to_string)
            .or_else(|| referer_origin.clone());
        let cors = mode == Mode::Cors
            && caller_value("sec-fetch-mode").is_none_or(|m| m.eq_ignore_ascii_case("cors"));
        let tainted = cors
            && request_origin
                .as_deref()
                .is_some_and(|origin| taints(redirect_chain, uri, origin));
        let cross_origin = cors
            && request_origin
                .as_deref()
                .is_some_and(|origin| origin != serialized_origin(uri));
        let own_origin = (family.is_browser()
            && caller_value("origin").is_none()
            && (!is_get_or_head(method) || element_cors || cross_origin || tainted))
            .then(|| {
                if tainted {
                    "null".to_string()
                } else {
                    referer_origin
                        .clone()
                        .unwrap_or_else(|| serialized_origin(uri))
                }
            });
        let origin_from_redirect = !redirect_chain.is_empty()
            && is_get_or_head(method)
            && !element_cors
            && own_origin.is_some();
        let initiator = request_origin.or_else(|| own_origin.clone());
        let initiator_origin = initiator
            .as_deref()
            .and_then(super::fetch_metadata::Origin::parse);
        let fetch_site = fetch_site(
            family,
            mode,
            uri,
            redirect_chain,
            initiator.as_ref().map(|_| initiator_origin.as_ref()),
        );
        Self {
            mode,
            initiator,
            own_origin,
            fetch_site,
            element_cors,
            redirected: !redirect_chain.is_empty(),
            origin_from_redirect,
            page_request: PageRequest::Caller,
            frame,
            caller,
            preflight,
            initiator_origin,
        }
    }

    pub(crate) fn with_page_request(mut self, page_request: PageRequest) -> Self {
        self.page_request = page_request;
        self
    }

    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }

    pub(crate) fn origin(&self) -> Option<String> {
        header_value(&self.caller, "origin")
            .map(str::to_string)
            .or_else(|| self.own_origin.clone())
    }

    pub(crate) fn navigation(&self) -> bool {
        self.mode != Mode::Cors
    }

    pub(crate) fn page(&self) -> Option<Uri> {
        self.initiator.as_deref()?.parse().ok()
    }
}

fn taints(redirect_chain: &[Uri], uri: &Uri, origin: &str) -> bool {
    redirect_chain
        .iter()
        .zip(redirect_chain.iter().skip(1).chain([uri]))
        .any(|(from, to)| {
            let from = serialized_origin(from);
            from != serialized_origin(to) && from != origin
        })
}
