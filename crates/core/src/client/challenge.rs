use http::{Method, Uri};

use crate::Body;
use tokio::time::Instant;

use super::RequestOptions;
use super::alt_svc::resolve_redirect;
use super::headers::{self, PageRequest};
use crate::error::Error;

pub(super) const MAX_ROUNDS: usize = 3;

const MAX_PAGE: usize = 32 * 1024;

pub(super) const fn max_page(solve: bool) -> usize {
    let _ = solve;
    MAX_PAGE
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct BmVerify {
    verify: String,
    body: String,
    frames: Vec<String>,
}

pub(super) fn bm_verify(html: &str) -> Option<BmVerify> {
    if !html.contains("bm-verify") || html.contains("id=\"akam-logo\"") {
        return None;
    }
    let i: u64 = after(html, "var i =")?
        .split(';')
        .next()?
        .trim()
        .parse()
        .ok()?;
    let digits = after(html, "var j = i + Number(")?.split(')').next()?;
    let mut n = String::new();
    for part in digits.split('+') {
        let (text, rest) = js_string(part.trim())?;
        if !rest.trim().is_empty() {
            return None;
        }
        n.push_str(text);
    }
    let n: u64 = n.parse().ok()?;
    let pow = i.checked_add(n).filter(|j| *j <= 1 << 53)?;
    let (token, rest) = js_string(after(html, "JSON.stringify({\"bm-verify\":")?.trim_start())?;
    let tail: String = rest
        .chars()
        .take(24)
        .filter(|c| !c.is_whitespace())
        .collect();
    if !tail.starts_with(",\"pow\":j}") {
        return None;
    }
    let (method, rest) = js_string(after(html, ".open(")?.trim_start())?;
    let (verify, _) = js_string(rest.trim_start().strip_prefix(',')?.trim_start())?;
    if !method.eq_ignore_ascii_case("POST") {
        return None;
    }
    Some(BmVerify {
        verify: verify.to_string(),
        body: format!(
            "{{\"bm-verify\":{},\"pow\":{pow}}}",
            serde_json::to_string(token).ok()?
        ),
        frames: frames(html),
    })
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.find(marker).map(|at| &text[at + marker.len()..])
}

fn js_string(text: &str) -> Option<(&str, &str)> {
    let quote = text.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let end = text[1..].find(quote)? + 1;
    let value = &text[1..end];
    (!value.contains('\\')).then(|| (value, &text[end + 1..]))
}

fn frames(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(start) = lower[at..].find("<iframe").map(|s| s + at) {
        let end = lower[start..].find('>').map_or(lower.len(), |e| e + start);
        at = end;
        let noscript_open = lower[..start].rfind("<noscript");
        let noscript_close = lower[..start].rfind("</noscript");
        if noscript_open.is_some_and(|open| noscript_close.is_none_or(|close| close < open)) {
            continue;
        }
        let tag = &html[start..end];
        let Some(value) = attribute(tag, "src") else {
            continue;
        };
        if !value.trim().is_empty() {
            out.push(value.trim().to_string());
        }
    }
    out
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(found) = lower[from..].find(name).map(|f| f + from) {
        from = found + name.len();
        let preceded = lower[..found].ends_with(|c: char| c.is_ascii_whitespace());
        let rest = lower[from..].trim_start();
        if !preceded || !rest.starts_with('=') {
            continue;
        }
        let value_at = tag.len() - rest.len() + 1;
        let value = tag[value_at..].trim_start();
        return match value.chars().next()? {
            q @ ('"' | '\'') => value[1..].find(q).map(|e| &value[1..=e]),
            _ => value.split(|c: char| c.is_ascii_whitespace()).next(),
        };
    }
    None
}

fn next_page(page: &str, answer: &[u8]) -> Option<String> {
    let answer: serde_json::Value = serde_json::from_slice(answer).ok()?;
    let answer = answer.as_object()?;
    if let Some(reload) = answer.get("reload") {
        let reload = match reload {
            serde_json::Value::Bool(b) => *b,
            serde_json::Value::Number(n) => n.as_f64() == Some(1.0),
            serde_json::Value::String(s) => s.trim().parse::<f64>().ok() == Some(1.0),
            _ => false,
        };
        return reload.then(|| without_bm_verify(page));
    }
    match answer.get("location")? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            None
        }
        other => Some(other.to_string()),
    }
}

fn without_bm_verify(href: &str) -> String {
    let at = ["?bm-verify=", "&bm-verify="]
        .iter()
        .filter_map(|m| href.find(m))
        .min();
    match at {
        Some(at) => {
            let end = href[at..].find('#').map_or(href.len(), |e| e + at);
            format!("{}{}", &href[..at], &href[end..])
        }
        None => href.to_string(),
    }
}

impl super::Client {
    pub(super) fn clears_challenges(
        &self,
        method: &Method,
        url: &str,
        options: &RequestOptions,
    ) -> bool {
        let navigates = *method == Method::GET || (self.config.solve && *method == Method::POST);
        if !self.config.solve_challenges || self.session.cookie_jar.is_none() || !navigates {
            return false;
        }
        let Ok(uri) = super::execute::parse_url(url) else {
            return false;
        };
        let context = headers::RequestContext::new(
            headers::Family::of(&self.profile),
            method,
            &uri,
            &self.config.custom_headers,
            &options.headers,
            &[],
            None,
        );
        let dest = headers::header_value(&options.headers, "sec-fetch-dest")
            .or_else(|| headers::header_value(&self.config.custom_headers, "sec-fetch-dest"));
        context.navigation() && dest.is_none_or(|d| d.eq_ignore_ascii_case("document"))
    }

    pub(super) async fn run_bm_verify(
        &self,
        page: &Uri,
        challenge: &BmVerify,
        options: &RequestOptions,
        started: Instant,
    ) -> Result<Option<(Uri, Option<String>)>, Error> {
        let family = headers::Family::of(&self.profile);
        let page_url = page.to_string();
        let referer = |target: &Uri| headers::redirect_referrer(family, &page_url, target);
        let with_referer = |target: &Uri, mut headers: Vec<(String, String)>| {
            if let Some(referer) = referer(target) {
                headers.push(("referer".into(), referer));
            }
            headers
        };

        let verify = resolve_redirect(page, &challenge.verify)?;
        let xhr_headers = with_referer(
            &verify,
            vec![("content-type".into(), "application/json".into())],
        );
        let answer = self
            .fetch_page(
                Method::POST,
                &verify.to_string(),
                challenge.body.clone().into(),
                self.subresource_options(options, xhr_headers, started)?,
                PageRequest::Xhr { sync: true },
                (None, None),
            )
            .await?
            .0;
        for src in &challenge.frames {
            let Ok(frame) = resolve_redirect(page, src) else {
                continue;
            };
            let frame_headers =
                with_referer(&frame, vec![("sec-fetch-dest".into(), "iframe".into())]);
            let _ = self
                .fetch_page(
                    Method::GET,
                    &frame.to_string(),
                    super::Body::empty(),
                    self.subresource_options(options, frame_headers, started)?,
                    PageRequest::Caller,
                    (None, None),
                )
                .await;
        }
        let Some(next) = next_page(&page_url, &answer.body) else {
            return Ok(None);
        };
        let next = resolve_redirect(page, &next)?;
        let referer = referer(&next);
        Ok(Some((next, referer)))
    }

    pub(super) fn page_options(
        &self,
        options: &RequestOptions,
        headers: Vec<(String, String)>,
        started: Instant,
    ) -> Result<RequestOptions, Error> {
        let left = self
            .effective_timeout(options)
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or(Error::Timeout)?;
        Ok(RequestOptions {
            headers,
            proxy: options.proxy.clone(),
            timeout: Some(left),
            follow_redirects: options.follow_redirects,
            max_redirects: options.max_redirects,
            on_request: options.on_request.clone(),
            on_response: options.on_response.clone(),
            on_redirect: options.on_redirect.clone(),
            redirect: None,
        })
    }

    pub(super) fn subresource_options(
        &self,
        options: &RequestOptions,
        headers: Vec<(String, String)>,
        started: Instant,
    ) -> Result<RequestOptions, Error> {
        Ok(RequestOptions {
            follow_redirects: Some(true),
            max_redirects: Some(20),
            on_redirect: None,
            ..self.page_options(options, headers, started)?
        })
    }

    pub(super) fn navigation_headers(
        options: &RequestOptions,
        referer: Option<String>,
    ) -> Vec<(String, String)> {
        let own = |k: &str| {
            ["referer", "origin", "content-type", "content-length"]
                .iter()
                .any(|name| k.eq_ignore_ascii_case(name))
                || k.to_ascii_lowercase().starts_with("sec-fetch-")
        };
        let mut headers: Vec<(String, String)> = options
            .headers
            .iter()
            .filter(|(k, _)| !own(k))
            .cloned()
            .collect();
        if let Some(referer) = referer {
            headers.push(("referer".into(), referer));
        }
        headers
    }

    pub(super) fn next_request(
        options: &RequestOptions,
        page: &Uri,
        next: &NextPage,
    ) -> (Method, Body, Vec<(String, String)>) {
        let mut headers = Self::navigation_headers(options, next.referer.clone());
        match &next.form {
            Some(form) => {
                headers.push(("origin".into(), super::client_hints::origin_of(page)));
                headers.push(("content-type".into(), form.content_type.clone()));
                headers.push(("sec-fetch-mode".into(), "navigate".into()));
                (Method::POST, Body::from(form.body.clone()), headers)
            }
            None => (Method::GET, Body::empty(), headers),
        }
    }
}

pub(super) struct NextPage {
    pub(super) target: Uri,
    pub(super) referer: Option<String>,
    pub(super) kind: PageRequest,
    pub(super) form: Option<FormPost>,
}

pub(super) struct FormPost {
    pub(super) body: Vec<u8>,
    pub(super) content_type: String,
}

pub(super) fn is_html(headers: &[(String, String)]) -> bool {
    headers::header_value(headers, "content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"))
}

pub(super) fn may_be_challenge(headers: &[(String, String)], max: usize) -> bool {
    is_html(headers)
        && headers::header_value(headers, "content-length")
            .and_then(|len| len.trim().parse::<usize>().ok())
            .is_none_or(|len| len <= max)
}
