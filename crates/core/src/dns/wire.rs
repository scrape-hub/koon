use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::resolver::HttpsRecord;
use crate::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecordType {
    A,
    Aaaa,
    Https,
}

impl RecordType {
    fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
            Self::Https => 65,
        }
    }
}

const MAX_PAYLOAD: u16 = 1232;

pub(super) fn build_query(fqdn: &str, rtype: RecordType) -> Result<Vec<u8>, Error> {
    let invalid = |why: &str| Error::Dns(format!("Invalid DNS name '{fqdn}': {why}"), None);
    let ascii;
    let fqdn = if fqdn.is_ascii() {
        fqdn
    } else {
        ascii = url::Host::parse(fqdn.trim_end_matches('.'))
            .map_err(|e| invalid(&e.to_string()))?
            .to_string();
        &ascii
    };

    let mut wire = Vec::with_capacity(32 + fqdn.len());
    wire.extend_from_slice(&rand::random::<u16>().to_be_bytes());
    wire.extend_from_slice(&[0x01, 0x00]);
    wire.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    let name_start = wire.len();
    let lowered = fqdn.to_ascii_lowercase();
    let name = lowered.strip_suffix('.').unwrap_or(&lowered);
    if !name.is_empty() {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(invalid("label length"));
            }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
    }
    wire.push(0);
    if wire.len() - name_start > 255 {
        return Err(invalid("name too long"));
    }
    wire.extend_from_slice(&rtype.code().to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    wire.push(0);
    wire.extend_from_slice(&41u16.to_be_bytes());
    wire.extend_from_slice(&MAX_PAYLOAD.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Ok(wire)
}

#[derive(Debug)]
pub(super) struct Response {
    pub id: u16,
    pub is_response: bool,
    pub truncated: bool,
    pub rcode: u16,
    pub addrs: Vec<IpAddr>,
    pub https: Vec<HttpsRecord>,
}

impl Response {
    pub(super) fn rcode_name(&self) -> String {
        match self.rcode {
            0 => "No Error".into(),
            1 => "Query Format Error".into(),
            2 => "Server Failure".into(),
            3 => "Non-Existent Domain".into(),
            4 => "Not Implemented".into(),
            5 => "Query Refused".into(),
            code => format!("Unknown response code {code}"),
        }
    }
}

pub(super) fn parse_response(bytes: &[u8]) -> Result<Response, Error> {
    parse(bytes).map_err(|why| Error::Dns(format!("Malformed DNS response: {why}"), None))
}

struct Reader<'a> {
    msg: &'a [u8],
    at: usize,
}

type Parsed<T> = Result<T, &'static str>;

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Parsed<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|&end| end <= self.msg.len());
        let end = end.ok_or("truncated")?;
        let bytes = &self.msg[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> Parsed<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn skip_name(&mut self) -> Parsed<()> {
        loop {
            let len = self.take(1)?[0];
            match len {
                0 => return Ok(()),
                l if l & 0xc0 == 0xc0 => {
                    self.take(1)?;
                    return Ok(());
                }
                l if l & 0xc0 != 0 => return Err("bad label"),
                l => {
                    self.take(usize::from(l))?;
                }
            }
        }
    }
}

fn parse(msg: &[u8]) -> Parsed<Response> {
    let mut r = Reader { msg, at: 0 };
    let id = r.u16()?;
    let flags = r.u16()?;
    let questions = r.u16()?;
    let answers = r.u16()?;
    let authority = r.u16()?;
    let additional = r.u16()?;
    for _ in 0..questions {
        r.skip_name()?;
        r.take(4)?;
    }

    let mut response = Response {
        id,
        is_response: flags & 0x8000 != 0,
        truncated: flags & 0x0200 != 0,
        rcode: flags & 0x000f,
        addrs: Vec::new(),
        https: Vec::new(),
    };
    let mut https = Vec::new();
    for i in 0..u32::from(answers) + u32::from(authority) + u32::from(additional) {
        r.skip_name()?;
        let rtype = r.u16()?;
        let _class = r.u16()?;
        let ttl = r.take(4)?;
        let len = usize::from(r.u16()?);
        let data = r.take(len)?;
        if i >= u32::from(answers) {
            if rtype == 41 && i >= u32::from(answers) + u32::from(authority) {
                response.rcode |= u16::from(ttl[0]) << 4;
            }
            continue;
        }
        match (rtype, len) {
            (1, 4) => {
                let a = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
                response.addrs.push(IpAddr::V4(a));
            }
            (28, 16) => {
                let a: [u8; 16] = data.try_into().unwrap();
                response.addrs.push(IpAddr::V6(Ipv6Addr::from(a)));
            }
            (65, _) => https.push(https_record(data)?),
            _ => {}
        }
    }
    https.retain(|(priority, _)| *priority != 0);
    https.sort_by_key(|(priority, _)| *priority);
    response.https = https.into_iter().map(|(_, record)| record).collect();
    Ok(response)
}

fn https_record(data: &[u8]) -> Parsed<(u16, HttpsRecord)> {
    let mut r = Reader { msg: data, at: 0 };
    let priority = r.u16()?;
    r.skip_name()?;
    let mut record = HttpsRecord {
        ech_config_list: None,
        alpn: Vec::new(),
        port: None,
        ipv4hint: Vec::new(),
        ipv6hint: Vec::new(),
    };
    while r.at < data.len() {
        let key = r.u16()?;
        let len = usize::from(r.u16()?);
        let value = r.take(len)?;
        match key {
            1 => {
                let mut ids = Reader { msg: value, at: 0 };
                record.alpn.clear();
                while ids.at < value.len() {
                    let n = usize::from(ids.take(1)?[0]);
                    let id = std::str::from_utf8(ids.take(n)?).map_err(|_| "alpn is not UTF-8")?;
                    record.alpn.push(id.to_string());
                }
            }
            3 => {
                let port: [u8; 2] = value.try_into().map_err(|_| "bad port")?;
                record.port = Some(u16::from_be_bytes(port));
            }
            4 => {
                if !value.len().is_multiple_of(4) {
                    return Err("bad ipv4hint");
                }
                record.ipv4hint = value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|&c| Ipv4Addr::from(c))
                    .collect();
            }
            5 => record.ech_config_list = Some(value.to_vec()),
            6 => {
                if !value.len().is_multiple_of(16) {
                    return Err("bad ipv6hint");
                }
                record.ipv6hint = value
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|&c| Ipv6Addr::from(c))
                    .collect();
            }
            _ => {}
        }
    }
    Ok((priority, record))
}
