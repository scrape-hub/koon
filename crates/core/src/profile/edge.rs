use crate::Error;

use super::chrome::{
    BrandVersion, Brands, ChromiumRelease, ChromiumVariant, Device, HintOverrides, MACOS_DEVICE,
    WINDOWS_DEVICE, chromium_profile,
};
use super::{BrowserProfile, LanguageSource, Os, UiTable, last_row, table_version};

/// Edge browser profile factory.
///
/// Edge uses the same Chromium engine as Chrome, so TLS and H2 are identical, except that Edge
/// never sends the `trust_anchors` extension or runs the server padding field trial. Headers differ
/// in the brand string and the user-agent suffix (`Edg/`, on Android `EdgA/` after Chrome's mobile
/// User-Agent). The Edge major version is the Chromium one.
pub struct Edge;

impl Edge {
    /// Oldest supported Edge major version.
    pub const MIN_VERSION: u32 = EDGE_FULL_VERSIONS[0].0;

    /// Newest supported Edge major version.
    pub const LATEST_VERSION: u32 = EDGE_FULL_VERSIONS[EDGE_FULL_VERSIONS.len() - 1].0;

    /// Operating systems Edge profiles exist for.
    pub const PLATFORMS: &'static [Os] = &[Os::Windows, Os::MacOS, Os::Android];

    /// Edge `major` on `os`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an unsupported version or OS.
    pub fn version(major: u32, os: Os) -> Result<BrowserProfile, Error> {
        let row = table_version(
            "Edge",
            major,
            os,
            Self::PLATFORMS,
            EDGE_FULL_VERSIONS,
            |t| t.0,
        )?;
        Ok(edge_profile(row, os))
    }

    /// Latest Edge on Windows: the profile the name `edge` resolves to.
    #[must_use]
    pub fn latest() -> BrowserProfile {
        edge_profile(last_row(EDGE_FULL_VERSIONS), Os::Windows)
    }
}

use super::releases::EDGE_FULL_VERSIONS;

const EDGE_ANDROID_FULL_VERSIONS: &[(u32, &str)] = &[(153, "153.0.4234.49")];

fn edge_device(os: Os) -> Option<Device> {
    match os {
        Os::Windows => Some(WINDOWS_DEVICE.with_viewport((921, 920))),
        Os::MacOS => Some(MACOS_DEVICE.with_viewport((1016, 663))),
        _ => None,
    }
}

const EDGE: ChromiumVariant = ChromiumVariant {
    brand: "Microsoft Edge",
    brands: Brands::Grease,
    brand_version: BrandVersion::Major,
    ua_infix: None,
    ua_suffix: Some(" Edg/"),
    ua_suffix_android: Some(" EdgA/"),
    jxl: false,
    signed_exchange: true,
    zstd: true,
    accept_language: "en-US,en;q=0.9",
    sec_gpc: false,
    language: edge_language,
    farble_accept_language: false,
    quic: true,
    field_trials: false,
    device: edge_device,
    hints: HintOverrides::NONE,
    http2_without_push: false,
};

fn edge_language(os: Os) -> LanguageSource {
    match os {
        Os::MacOS => LanguageSource::LanguageThenTable(UiTable::Edge),
        Os::Android => LanguageSource::DeviceThenTable(UiTable::Edge),
        _ => LanguageSource::UiTable(UiTable::Edge),
    }
}

fn edge_profile(row: (u32, &'static str, &'static str), os: Os) -> BrowserProfile {
    let (major, mut full, chromium_full) = row;
    if os == Os::Android
        && let Some(&(_, android)) = EDGE_ANDROID_FULL_VERSIONS
            .iter()
            .find(|&&(m, _)| m == major)
    {
        full = android;
    }
    let release = ChromiumRelease {
        chromium_major: major,
        brand_major: major,
        brand_full: full,
        chromium_full,
        opera: None,
    };
    chromium_profile(&EDGE, &release, os, None)
}
