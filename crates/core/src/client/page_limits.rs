use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use http::Uri;

use crate::error::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum AddressSpace {
    Loopback,
    Local,
    Public,
}

impl AddressSpace {
    pub(crate) fn of(ip: IpAddr) -> Self {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        match ip {
            IpAddr::V4(v4) if v4.is_loopback() || v4.is_unspecified() => Self::Loopback,
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                if v4.is_private() || v4.is_link_local() || a == 0 || (a == 100 && b & 0xc0 == 64) {
                    Self::Local
                } else {
                    Self::Public
                }
            }
            IpAddr::V6(v6) if v6.is_loopback() || v6.is_unspecified() => Self::Loopback,
            IpAddr::V6(v6) => {
                let first = v6.segments()[0];
                if first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 {
                    Self::Local
                } else {
                    Self::Public
                }
            }
        }
    }

    pub(crate) fn of_host(url: &Uri) -> Option<Self> {
        let host = url.host()?.to_ascii_lowercase();
        if host == "localhost" || host.ends_with(".localhost") {
            return Some(Self::Loopback);
        }
        host_ip(url).map(Self::of)
    }
}

pub(crate) fn host_ip(url: &Uri) -> Option<IpAddr> {
    url.host()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

#[derive(Clone)]
pub(crate) struct PageLimits {
    pub(crate) max_body: u64,
    pub(crate) space: Option<AddressSpace>,
    pub(crate) budget: Option<std::sync::Arc<Budget>>,
}

impl PageLimits {
    pub(crate) fn refuses(&self, url: &Uri, peer: Option<IpAddr>, proxied: bool) -> Option<Error> {
        let page = self
            .space
            .filter(|space| *space != AddressSpace::Loopback)?;
        let target = if proxied {
            AddressSpace::of_host(url)
        } else {
            peer.map(AddressSpace::of)
                .or_else(|| AddressSpace::of_host(url))
        };
        target.filter(|target| *target < page).map(|_| {
            Error::InvalidArgument(
                format!("{url}: a request to the local network from a public page"),
                None,
            )
        })
    }
}

pub(crate) struct Budget(AtomicU64);

impl Budget {
    #[allow(dead_code)]
    pub(crate) fn new(bytes: u64) -> Self {
        Self(AtomicU64::new(bytes))
    }

    pub(crate) fn left(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn take(&self, bytes: u64) -> bool {
        let mut left = self.0.load(Ordering::Relaxed);
        loop {
            let Some(rest) = left.checked_sub(bytes) else {
                return false;
            };
            match self
                .0
                .compare_exchange_weak(left, rest, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(current) => left = current,
            }
        }
    }
}
