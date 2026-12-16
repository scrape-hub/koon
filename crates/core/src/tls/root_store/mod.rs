use std::sync::OnceLock;

use btls::ssl::SslContextBuilder;
use btls::x509::X509;
use btls::x509::X509NameRef;
use btls::x509::store::{X509Store, X509StoreBuilder};
use btls::x509::verify::X509VerifyFlags;

use super::config::TrustAnchorId;
use crate::Error;

#[rustfmt::skip]
mod chrome_root_store;

#[rustfmt::skip]
mod subject_index;

struct ChromeAnchor {
    #[expect(dead_code, reason = "the tests check it against the DER")]
    sha256: &'static str,
    trust_anchor_id: &'static [u8],
    stores: u32,
    der: &'static [u8],
}

fn der_of(chrome: bool, index: u16) -> &'static [u8] {
    if chrome {
        chrome_root_store::ANCHORS[usize::from(index)].der
    } else {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS[usize::from(index)].as_ref()
    }
}

fn certs_with_subject(name: &X509NameRef) -> Vec<X509> {
    let hash = name.canonical_hash();
    let start = subject_index::SUBJECTS.partition_point(|&(h, ..)| h < hash);
    let mut found: Vec<(&[u8], X509)> = Vec::new();
    for &(h, chrome, index) in &subject_index::SUBJECTS[start..] {
        if h != hash {
            break;
        }
        let der = der_of(chrome, index);
        if found.iter().any(|(seen, _)| *seen == der) {
            continue;
        }
        if let Ok(cert) = X509::from_der(der)
            && cert.subject_name().canonical_eq(name)
        {
            found.push((der, cert));
        }
    }
    found.into_iter().map(|(_, cert)| cert).collect()
}

fn build(extra: &[X509]) -> Result<X509Store, Error> {
    let mut builder = X509StoreBuilder::new()?;
    builder.set_subject_lookup(certs_with_subject)?;
    for cert in extra {
        for builtin in certs_with_subject(cert.subject_name()) {
            builder.add_cert(&builtin)?;
        }
        builder.add_cert(cert)?;
    }
    builder.set_flags(X509VerifyFlags::PARTIAL_CHAIN);
    Ok(builder.build())
}

pub fn load(builder: &mut SslContextBuilder) -> Result<(), Error> {
    static SHARED: OnceLock<X509Store> = OnceLock::new();
    let shared = match SHARED.get() {
        Some(shared) => shared.clone(),
        None => {
            let built = build(&[])?;
            SHARED.get_or_init(|| built).clone()
        }
    };
    builder.set_verify_cert_store(shared)?;
    Ok(())
}

pub fn with_extra(extra: &[X509]) -> Result<X509Store, Error> {
    build(extra)
}

pub fn chrome_trust_anchor_ids(major: u32) -> Option<Vec<TrustAnchorId>> {
    let index = chrome_root_store::RELEASES
        .iter()
        .position(|&(chrome, _)| chrome == major)?;
    let mut ids: Vec<TrustAnchorId> = chrome_root_store::ANCHORS
        .iter()
        .filter(|anchor| anchor.stores & (1 << index) != 0 && !anchor.trust_anchor_id.is_empty())
        .map(|anchor| TrustAnchorId::from_static(anchor.trust_anchor_id))
        .collect();
    ids.sort_unstable();
    Some(ids)
}
