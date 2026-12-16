use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncReadExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::error::Error;
use crate::socks5::{self, ATYP_DOMAIN, ATYP_V4, ATYP_V6, Command};

const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(5);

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
    let bound = socks5::negotiate(tcp, auth, Command::UdpAssociate).await?;
    let Some(ip) = bound.ip else {
        return Err(proxy_error(
            "SOCKS5 UDP ASSOCIATE: the relay address is not an IP address",
        ));
    };
    if bound.port == 0 {
        return Err(proxy_error("SOCKS5 UDP ASSOCIATE: the relay port is 0"));
    }
    let peer = tcp
        .peer_addr()
        .map_err(|e| io_error("proxy address", e))?
        .ip();
    let ip = if ip.is_unspecified() { peer } else { ip };
    Ok(SocketAddr::new(ip, bound.port))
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
