use crate::Error;

use super::chrome::{
    BrandVersion, Brands, ChromiumRelease, ChromiumVariant, Device, HintOverrides, chromium_profile,
};
use super::releases::{
    SAMSUNG_SINCE_DEVICE_LANGUAGE, SAMSUNG_SINCE_RENAMED_BRAND, SAMSUNG_SINCE_ZSTD,
};
use super::{BrowserProfile, LanguageSource, NetworkQuality, Os, last_row, table_version};

/// Samsung Internet for Android profile factory.
///
/// Sends Chrome on Android's TLS/HTTP2/header fingerprint with its own User-Agent and brands, and up
/// to 30 an `Accept-Encoding` without zstd. Never uses HTTP/3 or a Finch field trial. Device client
/// hints report a Galaxy A33 5G, not the Pixel of the other Android profiles.
pub struct Samsung;

pub(super) use super::releases::SAMSUNG_CHROMIUM;

const GALAXY_A33_MODEL: &str = "SM-A336B";
const GALAXY_A33_PLATFORM_VERSION: &str = "15.0.0";

const GALAXY_A33: Device = Device::new(4 * 1024, 2.8125, (1080, 1916));

const SAMSUNG_NETWORK_QUALITY: NetworkQuality = NetworkQuality {
    navigation: (100, u32::MAX),
    subresource: (0, u32::MAX),
};

impl Samsung {
    /// Oldest supported Samsung Internet major version.
    pub const MIN_VERSION: u32 = SAMSUNG_CHROMIUM[0].0;

    /// Newest supported Samsung Internet major version.
    pub const LATEST_VERSION: u32 = SAMSUNG_CHROMIUM[SAMSUNG_CHROMIUM.len() - 1].0;

    /// Operating systems Samsung Internet profiles exist for.
    pub const PLATFORMS: &'static [Os] = &[Os::Android];

    /// Samsung Internet `major` on `os` (Android).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an unsupported version or OS.
    pub fn version(major: u32, os: Os) -> Result<BrowserProfile, Error> {
        let row = table_version(
            "Samsung Internet",
            major,
            os,
            Self::PLATFORMS,
            SAMSUNG_CHROMIUM,
            |t| t.0,
        )?;
        Ok(samsung_profile(row))
    }

    /// Latest Samsung Internet on Android: the profile the name `samsung` resolves to.
    #[must_use]
    pub fn latest() -> BrowserProfile {
        samsung_profile(last_row(SAMSUNG_CHROMIUM))
    }
}

const SAMSUNG: ChromiumVariant = ChromiumVariant {
    brand: "Samsung Internet",
    brands: Brands::Grease,
    brand_version: BrandVersion::MajorMinor,
    ua_infix: Some("SamsungBrowser/"),
    ua_suffix: None,
    ua_suffix_android: None,
    jxl: true,
    signed_exchange: true,
    zstd: false,
    accept_language: "en-US,en",
    sec_gpc: false,
    language: samsung_language,
    farble_accept_language: false,
    quic: false,
    field_trials: false,
    device: galaxy_a33,
    hints: HintOverrides {
        full_version_is_chromium: true,
        model: Some(GALAXY_A33_MODEL),
        platform_version: Some(GALAXY_A33_PLATFORM_VERSION),
        network_quality: Some(SAMSUNG_NETWORK_QUALITY),
        ..HintOverrides::NONE
    },
    http2_without_push: false,
};

fn galaxy_a33(_: Os) -> Option<Device> {
    Some(GALAXY_A33)
}

fn samsung_language(_: Os) -> LanguageSource {
    LanguageSource::Samsung
}

fn samsung_device_language(_: Os) -> LanguageSource {
    LanguageSource::SamsungDevice
}

fn samsung_profile(row: (u32, u32, &'static str, &'static str)) -> BrowserProfile {
    let (major, chromium, full, chromium_full) = row;
    let device_language = major >= SAMSUNG_SINCE_DEVICE_LANGUAGE;
    let variant = ChromiumVariant {
        brand: if major >= SAMSUNG_SINCE_RENAMED_BRAND {
            "Samsung Browser"
        } else {
            SAMSUNG.brand
        },
        zstd: major >= SAMSUNG_SINCE_ZSTD,
        accept_language: if device_language {
            "en-US,en;q=0.9"
        } else {
            SAMSUNG.accept_language
        },
        language: if device_language {
            samsung_device_language
        } else {
            samsung_language
        },
        ..SAMSUNG
    };
    let release = ChromiumRelease {
        chromium_major: chromium,
        brand_major: major,
        brand_full: full,
        chromium_full,
        opera: None,
    };
    chromium_profile(&variant, &release, Os::Android, None)
}
