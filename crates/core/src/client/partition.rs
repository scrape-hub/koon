use http::Uri;

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub(crate) struct Partition {
    top_site: String,
    cross_site: bool,
    anonymous: bool,
}

pub(crate) fn site_of(url: &Uri) -> String {
    format!(
        "{}://{}",
        url.scheme_str().unwrap_or("https"),
        crate::util::site(url.host().unwrap_or_default())
    )
}

impl Partition {
    pub(crate) fn of_navigation(url: &Uri) -> Self {
        Self {
            top_site: site_of(url),
            cross_site: false,
            anonymous: false,
        }
    }

    pub(crate) fn new(top_site: String, cross_site: bool, anonymous: bool) -> Self {
        Self {
            top_site,
            cross_site,
            anonymous,
        }
    }

    pub(crate) fn key(&self) -> String {
        format!(
            "{}/{}{}",
            self.top_site,
            u8::from(self.cross_site),
            if self.anonymous { 'a' } else { 'c' }
        )
    }

    pub(crate) fn session_suffix(&self, host: &str) -> String {
        let own = format!("https://{}", crate::util::site(host));
        if !self.cross_site && !self.anonymous && self.top_site == own {
            String::new()
        } else {
            format!("#{}", self.key())
        }
    }
}

pub(crate) fn is_session_suffix(suffix: &str) -> bool {
    let Some((site, flags)) = suffix.rsplit_once('/') else {
        return false;
    };
    let mut chars = flags.chars();
    let cross = chars.next();
    let anonymous = chars.next();
    site.contains("://")
        && matches!(cross, Some('0' | '1'))
        && matches!(anonymous, Some('a' | 'c'))
        && chars.next().is_none()
}
