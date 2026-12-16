use crate::client::headers::order_tables::CHROMIUM_NAV;
use crate::profile::in_table_order;
use crate::profile::releases::{
    CHROME_SINCE_MACOS_TRUST_ANCHOR_ORDER, CHROME_SINCE_MACOS_TRUST_ANCHOR_ORDER_ENDED,
    CHROME_SINCE_PQC_BANDWIDTH,
};
use crate::profile::{
    BrowserProfile, HeaderFamily, LanguageSource, NetworkQuality, Os, UaClientHints,
};
use crate::tls::config::{TrustAnchorId, TrustAnchorOrder};

use super::client_hints::{ChromiumUaClientHints, Device, chromium_ua_client_hints_on};
use super::headers::{BrandListKind, chromium_brand_list, chromium_navigation_accept};
use super::http2::chrome_http2;
use super::quic::chromium_quic;
use super::tls::{CHROME_152_MACOS_TRUST_ANCHOR_ORDER, chromium_tls, pqc_bandwidth_experiment};

pub(in crate::profile) enum Brands {
    Grease,
    OperaMobile { chromium_first: bool },
}

pub(in crate::profile) enum BrandVersion {
    Major,
    MajorMinor,
}

pub(in crate::profile) struct ChromiumVariant {
    pub brand: &'static str,
    pub brands: Brands,
    pub brand_version: BrandVersion,
    pub ua_infix: Option<&'static str>,
    pub ua_suffix: Option<&'static str>,
    pub ua_suffix_android: Option<&'static str>,
    pub jxl: bool,
    pub signed_exchange: bool,
    pub zstd: bool,
    pub accept_language: &'static str,
    pub sec_gpc: bool,
    pub language: fn(Os) -> LanguageSource,
    pub farble_accept_language: bool,
    pub quic: bool,
    pub field_trials: bool,
    pub device: fn(Os) -> Option<Device>,
    pub hints: HintOverrides,
    pub http2_without_push: bool,
}

pub(in crate::profile) struct HintOverrides {
    pub full_version_is_chromium: bool,
    pub model: Option<&'static str>,
    pub platform_version: Option<&'static str>,
    pub no_form_factors: bool,
    pub sent_hints: Option<&'static [&'static str]>,
    pub network_quality: Option<NetworkQuality>,
}

impl HintOverrides {
    pub(in crate::profile) const NONE: Self = Self {
        full_version_is_chromium: false,
        model: None,
        platform_version: None,
        no_form_factors: false,
        sent_hints: None,
        network_quality: None,
    };
}

pub(in crate::profile) struct ChromiumRelease<'a> {
    pub chromium_major: u32,
    pub brand_major: u32,
    pub brand_full: &'a str,
    pub chromium_full: &'a str,
    pub opera: Option<(u32, &'a str)>,
}

pub(in crate::profile) fn chrome_device(_: Os) -> Option<Device> {
    None
}

pub(in crate::profile) fn chromium_profile(
    variant: &ChromiumVariant,
    release: &ChromiumRelease<'_>,
    os: Os,
    trust_anchor_ids: Option<Vec<TrustAnchorId>>,
) -> BrowserProfile {
    let major = release.chromium_major;
    let mut tls = chromium_tls(major, trust_anchor_ids);
    if variant.field_trials && major >= CHROME_SINCE_PQC_BANDWIDTH {
        tls.server_padding_trial = Some(pqc_bandwidth_experiment());
    }
    let quic = variant.quic.then(|| chromium_quic(&tls));
    if variant.field_trials
        && os == Os::MacOS
        && (CHROME_SINCE_MACOS_TRUST_ANCHOR_ORDER..CHROME_SINCE_MACOS_TRUST_ANCHOR_ORDER_ENDED)
            .contains(&major)
    {
        tls.trust_anchor_ids = Some(
            CHROME_152_MACOS_TRUST_ANCHOR_ORDER
                .iter()
                .map(|id| TrustAnchorId::from_static(id))
                .collect(),
        );
        tls.trust_anchor_order = TrustAnchorOrder::Listed;
    }
    BrowserProfile {
        farble_accept_language: variant.farble_accept_language,
        multipart: Some(crate::BoundaryStyle::WebKit),
        language_source: Some((variant.language)(os)),
        header_family: Some(HeaderFamily::Chromium),
        ua_client_hints: Some(client_hints(variant, release, os)),
        quic,
        tls,
        http2: http2(variant),
        headers: headers(variant, release, os),
    }
}

fn http2(variant: &ChromiumVariant) -> crate::http2::Http2Config {
    let mut http2 = chrome_http2();
    if variant.http2_without_push {
        http2.enable_push = None;
        http2.max_concurrent_streams = Some(1000);
    }
    http2
}

fn brand_version(variant: &ChromiumVariant, release: &ChromiumRelease<'_>) -> String {
    match variant.brand_version {
        BrandVersion::Major => release.brand_major.to_string(),
        BrandVersion::MajorMinor => release
            .brand_full
            .splitn(3, '.')
            .take(2)
            .collect::<Vec<_>>()
            .join("."),
    }
}

fn opera_mobile_brands(chromium_first: bool, versions: [&str; 4]) -> String {
    let [mobile, opera, chromium, grease] = versions;
    let mobile = format!("\"OperaMobile\";v=\"{mobile}\"");
    let opera = format!("\"Opera\";v=\"{opera}\"");
    let chromium = format!("\"Chromium\";v=\"{chromium}\"");
    let grease = format!("\" Not A;Brand\";v=\"{grease}\"");
    if chromium_first {
        format!("{chromium}, {mobile}, {opera}, {grease}")
    } else {
        format!("{mobile}, {opera}, {chromium}, {grease}")
    }
}

fn client_hints(variant: &ChromiumVariant, release: &ChromiumRelease<'_>, os: Os) -> UaClientHints {
    let mut hints = chromium_ua_client_hints_on(ChromiumUaClientHints {
        os,
        chromium_major: release.chromium_major,
        brand: variant.brand,
        brand_full: release.brand_full,
        chromium_full: release.chromium_full,
        device: (variant.device)(os),
    });
    let overrides = &variant.hints;
    if overrides.full_version_is_chromium {
        hints.full_version = release.chromium_full.to_string();
    }
    if let Some(model) = overrides.model {
        hints.model = model.to_string();
    }
    if let Some(platform_version) = overrides.platform_version {
        hints.platform_version = platform_version.to_string();
    }
    if overrides.no_form_factors {
        hints.form_factors = Vec::new();
    }
    if let Some(sent) = overrides.sent_hints {
        hints.sent_hints = Some(sent.iter().map(ToString::to_string).collect());
    }
    hints.network_quality = overrides.network_quality;
    if let Brands::OperaMobile { chromium_first } = variant.brands {
        let (_, opera_full) = release.opera.expect("Opera for Android reports Opera");
        hints.full_version_list = opera_mobile_brands(
            chromium_first,
            [
                release.brand_full,
                opera_full,
                release.chromium_full,
                "99.0.0.0",
            ],
        );
    }
    hints
}

fn headers(
    variant: &ChromiumVariant,
    release: &ChromiumRelease<'_>,
    os: Os,
) -> Vec<(String, String)> {
    let major = release.chromium_major;
    let (platform, ua_os) = match os {
        Os::Windows => ("\"Windows\"", "Windows NT 10.0; Win64; x64"),
        Os::MacOS => ("\"macOS\"", "Macintosh; Intel Mac OS X 10_15_7"),
        Os::Linux => ("\"Linux\"", "X11; Linux x86_64"),
        Os::Android => ("\"Android\"", "Linux; Android 10; K"),
        Os::Ios => unreachable!("no Chromium profile for iOS"),
    };
    let mobile = os == Os::Android;
    let safari = if mobile {
        "Mobile Safari/537.36"
    } else {
        "Safari/537.36"
    };
    let brand_version = brand_version(variant, release);
    let infix = variant
        .ua_infix
        .map(|infix| format!("{infix}{brand_version} "))
        .unwrap_or_default();
    let suffix = if mobile {
        variant.ua_suffix_android.or(variant.ua_suffix)
    } else {
        variant.ua_suffix
    }
    .map(|suffix| format!("{suffix}{}.0.0.0", release.brand_major))
    .unwrap_or_default();
    let user_agent = format!(
        "Mozilla/5.0 ({ua_os}) AppleWebKit/537.36 (KHTML, like Gecko) {infix}Chrome/{major}.0.0.0 {safari}{suffix}"
    );
    let sec_ch_ua = match variant.brands {
        Brands::Grease => chromium_brand_list(
            major,
            variant.brand,
            &brand_version,
            &major.to_string(),
            BrandListKind::Short,
        ),
        Brands::OperaMobile { chromium_first } => {
            let (opera_major, _) = release.opera.expect("Opera for Android reports Opera");
            opera_mobile_brands(
                chromium_first,
                [
                    &release.brand_major.to_string(),
                    &opera_major.to_string(),
                    &major.to_string(),
                    "99",
                ],
            )
        }
    };
    let accept_encoding = if variant.zstd {
        "gzip, deflate, br, zstd"
    } else {
        "gzip, deflate, br"
    };
    let mut headers = vec![
        ("sec-ch-ua".into(), sec_ch_ua),
        (
            "sec-ch-ua-mobile".into(),
            if mobile { "?1" } else { "?0" }.into(),
        ),
        ("sec-ch-ua-platform".into(), platform.into()),
        ("upgrade-insecure-requests".into(), "1".into()),
        ("user-agent".into(), user_agent),
        (
            "accept".into(),
            chromium_navigation_accept(major, variant.jxl, variant.signed_exchange),
        ),
    ];
    if variant.sec_gpc {
        headers.push(("sec-gpc".into(), "1".into()));
    }
    headers.extend([
        ("sec-fetch-site".into(), "none".into()),
        ("sec-fetch-mode".into(), "navigate".into()),
        ("sec-fetch-user".into(), "?1".into()),
        ("sec-fetch-dest".into(), "document".into()),
        ("accept-encoding".into(), accept_encoding.into()),
        ("accept-language".into(), variant.accept_language.into()),
        ("priority".into(), "u=0, i".into()),
    ]);
    in_table_order(headers, CHROMIUM_NAV)
}
