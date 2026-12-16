use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::Error;

const VERSION: u8 = 5;
const METHOD_NONE: u8 = 0;
const METHOD_PASSWORD: u8 = 2;
const METHOD_REFUSED: u8 = 0xFF;
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
pub(crate) const ATYP_V4: u8 = 1;
pub(crate) const ATYP_DOMAIN: u8 = 3;
pub(crate) const ATYP_V6: u8 = 4;

#[derive(Clone, Copy)]
pub(crate) enum Command<'a> {
    Connect { host: &'a str, port: u16 },
    UdpAssociate,
}

impl Command<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Connect { .. } => "SOCKS5 CONNECT",
            Self::UdpAssociate => "SOCKS5 UDP ASSOCIATE",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Bound {
    pub(crate) ip: Option<IpAddr>,
    pub(crate) port: u16,
}

fn fail(command: Command, what: impl std::fmt::Display) -> Error {
    Error::Proxy(format!("{}: {what}", command.name()), None)
}

fn io_fail(command: Command, what: &str, e: std::io::Error) -> Error {
    Error::Proxy(
        format!("{}: {what}: {e}", command.name()),
        crate::error::boxed(e),
    )
}

pub(crate) async fn negotiate<S>(
    stream: &mut S,
    auth: Option<(&str, &str)>,
    command: Command<'_>,
) -> Result<Bound, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let methods: &[u8] = if auth.is_some() {
        &[METHOD_NONE, METHOD_PASSWORD]
    } else {
        &[METHOD_NONE]
    };
    let mut greeting = vec![VERSION, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stream
        .write_all(&greeting)
        .await
        .map_err(|e| io_fail(command, "greeting", e))?;
    let mut answer = [0u8; 2];
    stream
        .read_exact(&mut answer)
        .await
        .map_err(|e| io_fail(command, "greeting", e))?;
    if answer[0] != VERSION {
        return Err(fail(command, "not a SOCKS5 proxy"));
    }
    match answer[1] {
        METHOD_NONE => {}
        METHOD_PASSWORD => {
            let (user, password) =
                auth.ok_or_else(|| fail(command, "the proxy asks for a login that is not set"))?;
            let (Ok(user_len), Ok(password_len)) =
                (u8::try_from(user.len()), u8::try_from(password.len()))
            else {
                return Err(fail(command, "user name or password longer than 255 bytes"));
            };
            let mut login = vec![1, user_len];
            login.extend_from_slice(user.as_bytes());
            login.push(password_len);
            login.extend_from_slice(password.as_bytes());
            stream
                .write_all(&login)
                .await
                .map_err(|e| io_fail(command, "login", e))?;
            let mut status = [0u8; 2];
            stream
                .read_exact(&mut status)
                .await
                .map_err(|e| io_fail(command, "login", e))?;
            if status[1] != 0 {
                return Err(fail(command, "login refused"));
            }
        }
        METHOD_REFUSED => {
            return Err(fail(
                command,
                "the proxy accepts none of the offered methods",
            ));
        }
        other => return Err(fail(command, format!("the proxy chose method {other}"))),
    }

    let mut request = vec![VERSION, 0, 0];
    match command {
        Command::UdpAssociate => {
            request[1] = CMD_UDP_ASSOCIATE;
            request.extend_from_slice(&[ATYP_V4, 0, 0, 0, 0, 0, 0]);
        }
        Command::Connect { host, port } => {
            request[1] = CMD_CONNECT;
            match host.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => {
                    request.push(ATYP_V4);
                    request.extend_from_slice(&ip.octets());
                }
                Ok(IpAddr::V6(ip)) => {
                    request.push(ATYP_V6);
                    request.extend_from_slice(&ip.octets());
                }
                Err(_) => {
                    let len = u8::try_from(host.len())
                        .map_err(|_| fail(command, "host name longer than 255 bytes"))?;
                    request.push(ATYP_DOMAIN);
                    request.push(len);
                    request.extend_from_slice(host.as_bytes());
                }
            }
            request.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream
        .write_all(&request)
        .await
        .map_err(|e| io_fail(command, "request", e))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| io_fail(command, "answer", e))?;
    if head[0] != VERSION {
        return Err(fail(command, "not a SOCKS5 answer"));
    }
    if head[1] != 0 {
        return Err(fail(command, format!("refused (reply {})", head[1])));
    }
    let ip = match head[3] {
        ATYP_V4 => {
            let mut octets = [0u8; 4];
            stream
                .read_exact(&mut octets)
                .await
                .map_err(|e| io_fail(command, "answer", e))?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATYP_V6 => {
            let mut octets = [0u8; 16];
            stream
                .read_exact(&mut octets)
                .await
                .map_err(|e| io_fail(command, "answer", e))?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        ATYP_DOMAIN if matches!(command, Command::Connect { .. }) => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| io_fail(command, "answer", e))?;
            let mut name = vec![0u8; usize::from(len[0])];
            stream
                .read_exact(&mut name)
                .await
                .map_err(|e| io_fail(command, "answer", e))?;
            None
        }
        other => {
            return Err(fail(
                command,
                format!("the bound address has type {other}, not an IP address"),
            ));
        }
    };
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .map_err(|e| io_fail(command, "answer", e))?;
    Ok(Bound {
        ip,
        port: u16::from_be_bytes(port),
    })
}
