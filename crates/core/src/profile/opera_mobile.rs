use crate::Error;

use super::chrome::{
    ANDROID_DEVICE, BrandVersion, Brands, ChromiumRelease, ChromiumVariant, Device, HintOverrides,
    chromium_profile,
};
use super::releases::{OPERA_MOBILE_SINCE_BRANDS_CHROMIUM_FIRST, OPERA_MOBILE_SINCE_CHROME_HTTP2};
use super::{BrowserProfile, LanguageSource, Os, last_row, table_version};

/// Opera for Android profile factory.
///
/// Sends Chrome on Android's fingerprint without `trust_anchors` or the server padding trial, with
/// its own User-Agent, brands and client hints; 102 also with an `ENABLE_PUSH`-free HTTP/2 SETTINGS.
/// Numbered apart from desktop Opera (profiles are named `opera-mobile102`); Android only.
pub struct OperaMobile;

pub(super) use super::releases::OPERA_MOBILE_CHROMIUM;

const OPERA_MOBILE_VIEWPORT_PX: (u32, u32) = (2205, 4189);

impl OperaMobile {
    /// Oldest supported Opera for Android major version.
    pub const MIN_VERSION: u32 = OPERA_MOBILE_CHROMIUM[0].0;

    /// Newest supported Opera for Android major version.
    pub const LATEST_VERSION: u32 = OPERA_MOBILE_CHROMIUM[OPERA_MOBILE_CHROMIUM.len() - 1].0;

    /// Operating systems Opera for Android profiles exist for.
    pub const PLATFORMS: &'static [Os] = &[Os::Android];

    /// Opera for Android `major` on `os` (Android).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an unsupported version or OS.
    pub fn version(major: u32, os: Os) -> Result<BrowserProfile, Error> {
        let row = table_version(
            "Opera Mobile",
            major,
            os,
            Self::PLATFORMS,
            OPERA_MOBILE_CHROMIUM,
            |t| t.0,
        )?;
        Ok(opera_mobile_profile(row))
    }

    /// Latest Opera for Android: the profile the name `opera-mobile` resolves to.
    #[must_use]
    pub fn latest() -> BrowserProfile {
        opera_mobile_profile(last_row(OPERA_MOBILE_CHROMIUM))
    }
}

const OPERA_MOBILE: ChromiumVariant = ChromiumVariant {
    brand: "OperaMobile",
    brands: Brands::OperaMobile {
        chromium_first: true,
    },
    brand_version: BrandVersion::Major,
    ua_infix: None,
    ua_suffix: Some(" OPR/"),
    ua_suffix_android: None,
    jxl: true,
    signed_exchange: true,
    zstd: false,
    accept_language: "en-US,en;q=0.9",
    sec_gpc: false,
    language: opera_android_language,
    farble_accept_language: false,
    quic: true,
    field_trials: false,
    device: opera_mobile_device,
    hints: HintOverrides {
        platform_version: Some("17"),
        no_form_factors: true,
        ..HintOverrides::NONE
    },
    http2_without_push: false,
};

fn opera_android_language(_: Os) -> LanguageSource {
    LanguageSource::OperaAndroid
}

fn opera_mobile_device(_: Os) -> Option<Device> {
    Some(ANDROID_DEVICE.with_viewport(OPERA_MOBILE_VIEWPORT_PX))
}

fn opera_mobile_profile(
    row: (u32, u32, u32, &'static str, &'static str, &'static str),
) -> BrowserProfile {
    let (major, chromium, opera, full, opera_full, chromium_full) = row;
    let variant = ChromiumVariant {
        brands: Brands::OperaMobile {
            chromium_first: major >= OPERA_MOBILE_SINCE_BRANDS_CHROMIUM_FIRST,
        },
        http2_without_push: major < OPERA_MOBILE_SINCE_CHROME_HTTP2,
        ..OPERA_MOBILE
    };
    let release = ChromiumRelease {
        chromium_major: chromium,
        brand_major: major,
        brand_full: full,
        chromium_full,
        opera: Some((opera, opera_full)),
    };
    chromium_profile(&variant, &release, Os::Android, None)
}
