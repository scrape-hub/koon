use std::net::{IpAddr, SocketAddr};

const DNS_PORT: u16 = 53;

pub(super) fn nameserver() -> Option<SocketAddr> {
    nameservers()
        .into_iter()
        .next()
        .map(|ip| SocketAddr::new(ip, DNS_PORT))
}

#[cfg(any(unix, test))]
fn resolv_conf_nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next()?;
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            words.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

#[cfg(unix)]
fn nameservers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| resolv_conf_nameservers(&text))
        .unwrap_or_default()
}

#[cfg(windows)]
fn nameservers() -> Vec<IpAddr> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const UP: i32 = 1;
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut listed = false;
    for _ in 0..4 {
        buffer.resize((size as usize).div_ceil(8), 0);
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_INCLUDE_PREFIX,
                null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match result {
            0 => {
                listed = true;
                break;
            }
            ERROR_BUFFER_OVERFLOW => {}
            _ => return Vec::new(),
        }
    }
    if !listed {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    unsafe {
        while !adapter.is_null() {
            let current = &*adapter;
            if current.OperStatus == UP {
                let mut server = current.FirstDnsServerAddress;
                while !server.is_null() {
                    let address = (*server).Address.lpSockaddr;
                    if !address.is_null() {
                        match (*address).sa_family {
                            AF_INET => {
                                let v4 = &*address.cast::<SOCKADDR_IN>();
                                found.push(IpAddr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()));
                            }
                            AF_INET6 => {
                                let v6 = &*address.cast::<SOCKADDR_IN6>();
                                found.push(IpAddr::from(v6.sin6_addr.u.Byte));
                            }
                            _ => {}
                        }
                    }
                    server = (*server).Next;
                }
            }
            adapter = current.Next;
        }
    }
    found.retain(|ip| match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(s[..7] == [0xfec0, 0, 0, 0xffff, 0, 0, 0] && (1..=3).contains(&s[7]))
        }
        IpAddr::V4(_) => true,
    });
    found
}

#[cfg(not(any(unix, windows)))]
fn nameservers() -> Vec<IpAddr> {
    Vec::new()
}
