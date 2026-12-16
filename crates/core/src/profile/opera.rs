use crate::Error;
use crate::tls::config::TrustAnchorId;

use super::chrome::{
    BrandVersion, Brands, ChromiumRelease, ChromiumVariant, HintOverrides, chrome_device,
    chromium_profile, chromium_trust_anchor_ids,
};
use super::releases::OPERA_SINCE_TRUST_ANCHORS;
use super::{BrowserProfile, LanguageSource, Os, UiTable, last_row, table_version};

/// Opera browser profile factory.
///
/// Opera uses the same Chromium engine as Chrome, so TLS/H2/QUIC are identical to Chrome of the
/// same Chromium version, `trust_anchors` included (from Opera 136 on). Headers differ in the brand
/// string and the `OPR/` user-agent suffix.
pub struct Opera;

pub(super) use super::releases::OPERA_CHROMIUM;

impl Opera {
    /// Oldest supported Opera major version.
    pub const MIN_VERSION: u32 = OPERA_CHROMIUM[0].0;

    /// Newest supported Opera major version.
    pub const LATEST_VERSION: u32 = OPERA_CHROMIUM[OPERA_CHROMIUM.len() - 1].0;

    /// Operating systems Opera profiles exist for.
    pub const PLATFORMS: &'static [Os] = &[Os::Windows, Os::MacOS, Os::Linux];

    /// Opera `major` on `os`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an unsupported version or OS, or if `major`'s Chrome Root
    /// Store is not embedded although it sends `trust_anchors`.
    pub fn version(major: u32, os: Os) -> Result<BrowserProfile, Error> {
        let row = table_version("Opera", major, os, Self::PLATFORMS, OPERA_CHROMIUM, |t| t.0)?;
        let trust_anchor_ids =
            chromium_trust_anchor_ids(row.1, major >= OPERA_SINCE_TRUST_ANCHORS)?;
        Ok(opera_profile(row, os, trust_anchor_ids))
    }

    /// Latest Opera on the default OS ([`super::DEFAULT_OS`]): the profile the name `opera` resolves to.
    #[must_use]
    pub fn latest() -> BrowserProfile {
        let row = last_row(OPERA_CHROMIUM);
        let trust_anchor_ids = chromium_trust_anchor_ids(row.1, row.0 >= OPERA_SINCE_TRUST_ANCHORS)
            .expect("the latest Opera version's Chrome Root Store is embedded");
        opera_profile(row, super::DEFAULT_OS, trust_anchor_ids)
    }
}

const OPERA: ChromiumVariant = ChromiumVariant {
    brand: "Opera",
    brands: Brands::Grease,
    brand_version: BrandVersion::Major,
    ua_infix: None,
    ua_suffix: Some(" OPR/"),
    ua_suffix_android: None,
    jxl: true,
    signed_exchange: true,
    zstd: true,
    accept_language: "en-US,en;q=0.9",
    sec_gpc: false,
    language: opera_language,
    farble_accept_language: false,
    quic: true,
    field_trials: false,
    device: chrome_device,
    hints: HintOverrides::NONE,
    http2_without_push: false,
};

fn opera_language(_: Os) -> LanguageSource {
    LanguageSource::UiTable(UiTable::Opera)
}

fn opera_profile(
    row: (u32, u32, &'static str, &'static str),
    os: Os,
    trust_anchor_ids: Option<Vec<TrustAnchorId>>,
) -> BrowserProfile {
    let (major, chromium, opera_full, chromium_full) = row;
    let release = ChromiumRelease {
        chromium_major: chromium,
        brand_major: major,
        brand_full: opera_full,
        chromium_full,
        opera: None,
    };
    chromium_profile(&OPERA, &release, os, trust_anchor_ids)
}
