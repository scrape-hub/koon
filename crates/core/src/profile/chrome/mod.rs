mod client_hints;
mod headers;
mod http2;
mod quic;
mod tls;
mod variant;

use crate::Error;
use crate::tls::config::TrustAnchorId;

use super::releases::CHROME_SINCE_TRUST_ANCHORS;
use super::{BrowserProfile, LanguageSource, Os, UiTable, table_version};
pub(super) use client_hints::{ANDROID_DEVICE, Device, MACOS_DEVICE, WINDOWS_DEVICE};
use client_hints::{CHROME_DEFAULT_MAJOR, CHROME_FULL_VERSIONS, full_version_for_os};
pub(super) use tls::chromium_trust_anchor_ids;
pub(super) use variant::{
    BrandVersion, Brands, ChromiumRelease, ChromiumVariant, HintOverrides, chrome_device,
    chromium_profile,
};

/// Chrome browser profile factory.
///
/// The H2 and QUIC fingerprints are identical across
/// [`MIN_VERSION`](Self::MIN_VERSION)-[`LATEST_VERSION`](Self::LATEST_VERSION); the TLS
/// `ClientHello` is version-dependent. From 151 on a client may be drawn into the
/// `PqcBandwidthExperiment` field trial and ask for server padding.
pub struct Chrome;

impl Chrome {
    /// Oldest supported Chrome major version.
    pub const MIN_VERSION: u32 = CHROME_FULL_VERSIONS[0].0;

    /// Newest supported Chrome major version.
    pub const LATEST_VERSION: u32 = CHROME_FULL_VERSIONS[CHROME_FULL_VERSIONS.len() - 1].0;

    /// The Chrome major a name without a version (`chrome`) resolves to: the one Google's update
    /// service installs, which stays behind [`LATEST_VERSION`](Self::LATEST_VERSION) while a new
    /// major rolls out.
    pub const DEFAULT_VERSION: u32 = CHROME_DEFAULT_MAJOR;

    /// Operating systems Chrome profiles exist for.
    pub const PLATFORMS: &'static [Os] = &[Os::Windows, Os::MacOS, Os::Linux, Os::Android];

    /// Chrome `major` on `os`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an unsupported version or OS, or if `major`'s Chrome Root
    /// Store is not embedded although it sends `trust_anchors`.
    pub fn version(major: u32, os: Os) -> Result<BrowserProfile, Error> {
        let row = table_version(
            "Chrome",
            major,
            os,
            Self::PLATFORMS,
            CHROME_FULL_VERSIONS,
            |t| t.0,
        )?;
        let trust_anchor_ids =
            chromium_trust_anchor_ids(major, major >= CHROME_SINCE_TRUST_ANCHORS)?;
        Ok(chrome_profile(row, os, trust_anchor_ids))
    }

    /// Chrome [`DEFAULT_VERSION`](Self::DEFAULT_VERSION) on the default OS ([`super::DEFAULT_OS`]): the profile
    /// the name `chrome` resolves to.
    #[must_use]
    pub fn latest() -> BrowserProfile {
        let row = *CHROME_FULL_VERSIONS
            .iter()
            .find(|row| row.0 == Self::DEFAULT_VERSION)
            .expect("the default Chrome version has a row");
        let trust_anchor_ids =
            chromium_trust_anchor_ids(row.0, row.0 >= CHROME_SINCE_TRUST_ANCHORS)
                .expect("the default Chrome version's Chrome Root Store is embedded");
        chrome_profile(row, super::DEFAULT_OS, trust_anchor_ids)
    }
}

const CHROME: ChromiumVariant = ChromiumVariant {
    brand: "Google Chrome",
    brands: Brands::Grease,
    brand_version: BrandVersion::Major,
    ua_infix: None,
    ua_suffix: None,
    ua_suffix_android: None,
    jxl: true,
    signed_exchange: true,
    zstd: true,
    accept_language: "en-US,en;q=0.9",
    sec_gpc: false,
    language: chrome_language,
    farble_accept_language: false,
    quic: true,
    field_trials: true,
    device: chrome_device,
    hints: HintOverrides::NONE,
    http2_without_push: false,
};

pub(super) fn chrome_language(os: Os) -> LanguageSource {
    match os {
        Os::Android => LanguageSource::DeviceThenTable(UiTable::ChromiumAndroid),
        _ => LanguageSource::UiTable(UiTable::Chromium),
    }
}

fn chrome_profile(
    row: (u32, [&'static str; 4]),
    os: Os,
    trust_anchor_ids: Option<Vec<TrustAnchorId>>,
) -> BrowserProfile {
    let (major, versions) = row;
    let full = full_version_for_os(versions, os);
    let release = ChromiumRelease {
        chromium_major: major,
        brand_major: major,
        brand_full: full,
        chromium_full: full,
        opera: None,
    };
    chromium_profile(&CHROME, &release, os, trust_anchor_ids)
}
