use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::error::Error;

const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(5);

const VERSION: u8 = 5;
const METHOD_NONE: u8 = 0;
const METHOD_PASSWORD: u8 = 2;
const METHOD_REFUSED: u8 = 0xFF;
const CMD_UDP_ASSOCIATE: u8 = 3;
const ATYP_V4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_V6: u8 = 4;

fn proxy_error(message: impl Into<String>) -> Error {
    Error::Proxy(message.into(), None)
}

fn io_error(what: &str, e: io::Error) -> Error {
    Error::Proxy(
        format!("SOCKS5 UDP ASSOCIATE: {what}: {e}"),
        crate::error::boxed(e),
    )
}

async fn associate(tcp: &mut TcpStream, auth: Option<(&str, &str)>) -> Result<SocketAddr, Error> {
    let methods: &[u8] = if auth.is_some() {
        &[METHOD_NONE, METHOD_PASSWORD]
    } else {
        &[METHOD_NONE]
    };
    let mut greeting = vec![VERSION, u8::try_from(methods.len()).unwrap_or(1)];
    greeting.extend_from_slice(methods);
    tcp.write_all(&greeting)
        .await
        .map_err(|e| io_error("greeting", e))?;
    let mut answer = [0u8; 2];
    tcp.read_exact(&mut answer)
        .await
        .map_err(|e| io_error("greeting", e))?;
    if answer[0] != VERSION {
        return Err(proxy_error("SOCKS5 UDP ASSOCIATE: not a SOCKS5 proxy"));
    }
    match answer[1] {
        METHOD_NONE => {}
        METHOD_PASSWORD => {
            let (user, password) = auth.ok_or_else(|| {
                proxy_error("SOCKS5 UDP ASSOCIATE: the proxy asks for a login that is not set")
            })?;
            let (Ok(user_len), Ok(password_len)) =
                (u8::try_from(user.len()), u8::try_from(password.len()))
            else {
                return Err(proxy_error(
                    "SOCKS5 UDP ASSOCIATE: user name or password longer than 255 bytes",
                ));
            };
            let mut login = vec![1, user_len];
            login.extend_from_slice(user.as_bytes());
            login.push(password_len);
            login.extend_from_slice(password.as_bytes());
            tcp.write_all(&login)
                .await
                .map_err(|e| io_error("login", e))?;
            let mut status = [0u8; 2];
            tcp.read_exact(&mut status)
                .await
                .map_err(|e| io_error("login", e))?;
            if status[1] != 0 {
                return Err(proxy_error("SOCKS5 UDP ASSOCIATE: login refused"));
            }
        }
        METHOD_REFUSED => {
            return Err(proxy_error(
                "SOCKS5 UDP ASSOCIATE: the proxy accepts none of the offered methods",
            ));
        }
        other => {
            return Err(proxy_error(format!(
                "SOCKS5 UDP ASSOCIATE: the proxy chose method {other}"
            )));
        }
    }

    tcp.write_all(&[VERSION, CMD_UDP_ASSOCIATE, 0, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| io_error("request", e))?;
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head)
        .await
        .map_err(|e| io_error("answer", e))?;
    if head[0] != VERSION {
        return Err(proxy_error("SOCKS5 UDP ASSOCIATE: not a SOCKS5 answer"));
    }
    if head[1] != 0 {
        return Err(proxy_error(format!(
            "SOCKS5 UDP ASSOCIATE refused (reply {})",
            head[1]
        )));
    }
    let ip = match head[3] {
        ATYP_V4 => {
            let mut octets = [0u8; 4];
            tcp.read_exact(&mut octets)
                .await
                .map_err(|e| io_error("answer", e))?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        ATYP_V6 => {
            let mut octets = [0u8; 16];
            tcp.read_exact(&mut octets)
                .await
                .map_err(|e| io_error("answer", e))?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => {
            return Err(proxy_error(format!(
                "SOCKS5 UDP ASSOCIATE: the relay address has type {other}, not an IP address"
            )));
        }
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port)
        .await
        .map_err(|e| io_error("answer", e))?;
    let port = u16::from_be_bytes(port);
    if port == 0 {
        return Err(proxy_error("SOCKS5 UDP ASSOCIATE: the relay port is 0"));
    }
    let peer = tcp
        .peer_addr()
        .map_err(|e| io_error("proxy address", e))?
        .ip();
    let ip = if ip.is_unspecified() { peer } else { ip };
    Ok(SocketAddr::new(ip, port))
}

fn datagram_header(host: &str, port: u16) -> Result<Vec<u8>, Error> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let mut header = vec![0, 0, 0];
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            header.push(ATYP_V4);
            header.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            header.push(ATYP_V6);
            header.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let len = u8::try_from(host.len())
                .map_err(|_| proxy_error("host name longer than 255 bytes"))?;
            header.push(ATYP_DOMAIN);
            header.push(len);
            header.extend_from_slice(host.as_bytes());
        }
    }
    header.extend_from_slice(&port.to_be_bytes());
    Ok(header)
}

fn header_length(datagram: &[u8]) -> Option<usize> {
    if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
        return None;
    }
    let length = match datagram[3] {
        ATYP_V4 => 4 + 4 + 2,
        ATYP_V6 => 4 + 16 + 2,
        ATYP_DOMAIN => 4 + 1 + usize::from(*datagram.get(4)?) + 2,
        _ => return None,
    };
    (datagram.len() >= length).then_some(length)
}

fn unmapped(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[derive(Debug)]
struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
pub(crate) struct RelaySocket {
    udp: UdpSocket,
    relay: SocketAddr,
    placeholder: SocketAddr,
    header: Vec<u8>,
    lost: Arc<watch::Sender<bool>>,
    outgoing: std::sync::Mutex<Vec<u8>>,
    _control: AbortOnDrop,
}

pub(crate) type ControlLost = watch::Receiver<bool>;

impl RelaySocket {
    pub(crate) async fn open(
        mut tcp: TcpStream,
        auth: Option<(&str, &str)>,
        local: Option<IpAddr>,
        host: &str,
        port: u16,
    ) -> Result<(Arc<Self>, ControlLost), Error> {
        let header = datagram_header(host, port)?;
        let relay = tokio::time::timeout(ASSOCIATE_TIMEOUT, associate(&mut tcp, auth))
            .await
            .map_err(|_| proxy_error("SOCKS5 UDP ASSOCIATE timed out"))??;
        let relay = unmapped(relay);
        let bind = match local {
            Some(ip) => SocketAddr::new(ip, 0),
            None if relay.is_ipv6() => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            None => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        };
        let udp = UdpSocket::bind(bind)
            .await
            .map_err(|e| io_error("binding the UDP socket", e))?;
        let placeholder = if udp.local_addr().is_ok_and(|a| a.is_ipv6()) {
            SocketAddr::from((Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1), port))
        } else {
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), port))
        };
        let (lost, watcher) = watch::channel(false);
        let lost = Arc::new(lost);
        let signal = lost.clone();
        let control = tokio::spawn(async move {
            let mut byte = [0u8; 1];
            loop {
                match tcp.read(&mut byte).await {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
            }
            signal.send_replace(true);
        });
        let socket = Arc::new(Self {
            udp,
            relay,
            placeholder,
            header,
            lost,
            outgoing: std::sync::Mutex::default(),
            _control: AbortOnDrop(control.abort_handle()),
        });
        Ok((socket, watcher))
    }

    pub(crate) fn placeholder(&self) -> SocketAddr {
        self.placeholder
    }

    fn is_lost(&self) -> bool {
        *self.lost.borrow()
    }
}

#[derive(Debug)]
struct RelayPoller(Arc<RelaySocket>);

impl UdpPoller for RelayPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        if self.0.is_lost() {
            return Poll::Ready(Ok(()));
        }
        self.0.udp.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayPoller(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.is_lost() {
            return Ok(());
        }
        let mut datagram = crate::util::lock_recover(&self.outgoing);
        datagram.clear();
        datagram.extend_from_slice(&self.header);
        datagram.extend_from_slice(transmit.contents);
        match self.udp.try_send_to(&datagram, self.relay) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            _ => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.is_lost() || bufs.is_empty() || meta.is_empty() {
            return Poll::Pending;
        }
        let buf: &mut [u8] = &mut bufs[0];
        let capacity = buf.len();
        loop {
            let mut read = ReadBuf::new(&mut *buf);
            let from = match self.udp.poll_recv_from(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(from)) => from,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Poll::Ready(Err(_)) => {
                    self.lost.send_replace(true);
                    return Poll::Pending;
                }
            };
            let datagram = read.filled();
            let received = datagram.len();
            if unmapped(from) != self.relay || received == capacity {
                continue;
            }
            let Some(skip) = header_length(datagram) else {
                continue;
            };
            let payload_len = received - skip;
            buf.copy_within(skip..received, 0);
            meta[0] = RecvMeta {
                addr: self.placeholder,
                len: payload_len,
                stride: payload_len,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}
