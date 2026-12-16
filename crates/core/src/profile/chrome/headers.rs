use crate::profile::releases::CHROME_SINCE_JXL;

pub(super) fn chromium_navigation_accept(
    chromium_major: u32,
    jxl: bool,
    signed_exchange: bool,
) -> String {
    let jxl = if jxl && chromium_major >= CHROME_SINCE_JXL {
        "image/jxl,"
    } else {
        ""
    };
    let exchange = if signed_exchange {
        ",application/signed-exchange;v=b3;q=0.7"
    } else {
        ""
    };
    format!(
        "text/html,application/xhtml+xml,application/xml;q=0.9,{jxl}image/avif,image/webp,image/apng,*/*;q=0.8{exchange}"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BrandListKind {
    Short,
    Full,
}

pub fn chromium_brand_list(
    chromium_major: u32,
    brand: &str,
    brand_version: &str,
    chromium_version: &str,
    kind: BrandListKind,
) -> String {
    const GREASE_CHARS: [char; 11] = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'];
    const GREASE_VERSIONS: [&str; 3] = ["8", "99", "24"];
    const ORDERS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];

    let seed = chromium_major as usize;
    let grease_brand = format!(
        "Not{}A{}Brand",
        GREASE_CHARS[seed % 11],
        GREASE_CHARS[(seed + 1) % 11]
    );
    let grease_version = GREASE_VERSIONS[seed % 3];
    let grease_version = if kind == BrandListKind::Full {
        format!("{grease_version}.0.0.0")
    } else {
        grease_version.to_string()
    };
    let order = ORDERS[seed % 6];

    let items: [String; 3] = [
        format!("\"{grease_brand}\";v=\"{grease_version}\""),
        format!("\"Chromium\";v=\"{chromium_version}\""),
        format!("\"{brand}\";v=\"{brand_version}\""),
    ];

    let mut shuffled: [&str; 3] = [""; 3];
    for i in 0..3 {
        shuffled[order[i]] = &items[i];
    }

    format!("{}, {}, {}", shuffled[0], shuffled[1], shuffled[2])
}
