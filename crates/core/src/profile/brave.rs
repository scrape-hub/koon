use crate::Error;

use super::chrome::{
    BrandVersion, Brands, ChromiumRelease, ChromiumVariant, HintOverrides, chrome_device,
    chrome_language, chromium_profile,
};
use super::{BrowserProfile, Os, table_version};

/// Brave browser profile factory.
///
/// Brave sends Chrome's TLS/HTTP2/HTTP3 fingerprint of the same Chromium version without
/// `trust_anchors` or the server padding trial, `sec-gpc: 1` requests, a farbled Accept-Language
/// ([`BrowserProfile::farble_accept_language`]), and client hints limited to the User-Agent ones
/// with reduced full versions. Profiles are named by the Chromium major Brave reports (`brave154`
/// is Brave 1.96).
pub struct Brave;

pub(super) use super::releases::BRAVE_CHROMIUM;

const BRAVE_SENT_HINTS: &[&str] = &[
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-arch",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-model",
    "sec-ch-ua-bitness",
    "sec-ch-ua-wow64",
    "sec-ch-ua-full-version-list",
];

impl Brave {
    /// Oldest supported Brave, by its Chromium major version.
    pub const MIN_VERSION: u32 = BRAVE_CHROMIUM[0].0;

    /// Newest supported Brave, by its Chromium major version.
    pub const LATEST_VERSION: u32 = BRAVE_CHROMIUM[BRAVE_CHROMIUM.len() - 1].0;

    /// Operating systems Brave profiles exist for.
    pub const PLATFORMS: &'static [Os] = &[Os::Windows, Os::MacOS, Os::Linux, Os::Android];

    /// Brave on Chromium `major` on `os`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an unsupported version or OS.
    pub fn version(major: u32, os: Os) -> Result<BrowserProfile, Error> {
        let (major, ..) =
            table_version("Brave", major, os, Self::PLATFORMS, BRAVE_CHROMIUM, |t| t.0)?;
        Ok(brave_profile(major, os))
    }

    /// Latest Brave on the default OS ([`super::DEFAULT_OS`]): the profile the name `brave` resolves to.
    #[must_use]
    pub fn latest() -> BrowserProfile {
        brave_profile(Self::LATEST_VERSION, super::DEFAULT_OS)
    }
}

const BRAVE: ChromiumVariant = ChromiumVariant {
    brand: "Brave",
    brands: Brands::Grease,
    brand_version: BrandVersion::Major,
    ua_infix: None,
    ua_suffix: None,
    ua_suffix_android: None,
    jxl: true,
    signed_exchange: false,
    zstd: true,
    accept_language: "en-US,en",
    sec_gpc: true,
    language: chrome_language,
    farble_accept_language: true,
    quic: true,
    field_trials: false,
    device: chrome_device,
    hints: HintOverrides {
        model: Some(""),
        sent_hints: Some(BRAVE_SENT_HINTS),
        ..HintOverrides::NONE
    },
    http2_without_push: false,
};

fn brave_profile(major: u32, os: Os) -> BrowserProfile {
    let reduced = format!("{major}.0.0.0");
    let release = ChromiumRelease {
        chromium_major: major,
        brand_major: major,
        brand_full: &reduced,
        chromium_full: &reduced,
        opera: None,
    };
    chromium_profile(&BRAVE, &release, os, None)
}
