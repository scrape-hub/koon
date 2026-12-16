use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::client::BoxedIo;

const MAX_MESSAGE: usize = 64 << 20;

const TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

const WRITE_BACKLOG: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Params {
    server_no_context_takeover: bool,
    client_no_context_takeover: bool,
    client_max_window_bits: u8,
}

pub(crate) fn negotiate(
    offered: Option<&str>,
    selected: Option<&str>,
) -> Result<Option<Params>, String> {
    let Some(selected) = selected.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let offered = offered.unwrap_or_default();
    if !offered.contains("permessage-deflate") {
        return Err(format!(
            "the server selected an extension not offered: {selected}"
        ));
    }
    if selected.contains(',') {
        return Err(format!(
            "the server selected more than one extension: {selected}"
        ));
    }
    let mut parts = selected.split(';').map(str::trim);
    if parts.next() != Some("permessage-deflate") {
        return Err(format!(
            "the server selected an extension not offered: {selected}"
        ));
    }
    let mut params = Params {
        server_no_context_takeover: false,
        client_no_context_takeover: false,
        client_max_window_bits: 15,
    };
    let mut seen = Vec::new();
    let bits = |value: Option<&str>| {
        value
            .map(|v| v.trim().trim_matches('"'))
            .filter(|v| !v.starts_with('0'))
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|v| (8..=15).contains(v))
    };
    for part in parts {
        let (name, value) = match part.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value)),
            None => (part, None),
        };
        if seen.contains(&name) {
            return Err(format!("the server repeated the parameter {name}"));
        }
        seen.push(name);
        match (name, value) {
            ("server_no_context_takeover", None) => params.server_no_context_takeover = true,
            ("client_no_context_takeover", None) => params.client_no_context_takeover = true,
            ("server_max_window_bits", value) if bits(value).is_some() => {}
            ("client_max_window_bits", value)
                if offered.contains("client_max_window_bits") && bits(value).is_some() =>
            {
                params.client_max_window_bits = bits(value).unwrap_or(15);
            }
            _ => return Err(format!("the server sent an invalid parameter: {part}")),
        }
    }
    Ok(Some(params))
}

struct Frame {
    fin: bool,
    rsv1: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    header_len: usize,
    payload_len: usize,
}

fn frame_at(buf: &[u8]) -> io::Result<Option<Frame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (b0, b1) = (buf[0], buf[1]);
    let (length, mut at) = match b1 & 0x7f {
        126 if buf.len() >= 4 => (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
        127 if buf.len() >= 10 => (
            u64::from_be_bytes(buf[2..10].try_into().expect("eight bytes")),
            10,
        ),
        126 | 127 => return Ok(None),
        short => (u64::from(short), 2),
    };
    let payload_len = usize::try_from(length)
        .ok()
        .filter(|l| *l <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame too large"))?;
    let mask = if b1 & 0x80 != 0 {
        if buf.len() < at + 4 {
            return Ok(None);
        }
        let key = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        at += 4;
        Some(key)
    } else {
        None
    };
    if buf.len() < at + payload_len {
        return Ok(None);
    }
    Ok(Some(Frame {
        fin: b0 & 0x80 != 0,
        rsv1: b0 & 0x40 != 0,
        opcode: b0 & 0x0f,
        mask,
        header_len: at,
        payload_len,
    }))
}

fn put_frame(out: &mut Vec<u8>, first: u8, payload: &[u8], mask: Option<[u8; 4]>) {
    out.push(first);
    let masked = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(masked | n as u8),
        n if n <= usize::from(u16::MAX) => {
            out.push(masked | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(masked | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

pub(crate) struct DeflateStream {
    inner: BoxedIo,
    params: Params,
    min_size: usize,
    raw: Vec<u8>,
    ready: Vec<u8>,
    read_at: usize,
    message: Option<(u8, Vec<u8>)>,
    inflate: Decompress,
    ended: bool,
    written: Vec<u8>,
    out: VecDeque<Vec<u8>>,
    sent: usize,
    compresses: bool,
    deflate: Option<Compress>,
    fragmented: bool,
}

impl DeflateStream {
    pub(crate) fn new(inner: BoxedIo, params: Params, min_size: usize) -> Self {
        Self {
            inner,
            params,
            min_size,
            raw: Vec::new(),
            ready: Vec::new(),
            read_at: 0,
            message: None,
            inflate: Decompress::new(false),
            ended: false,
            written: Vec::new(),
            out: VecDeque::new(),
            sent: 0,
            compresses: params.client_max_window_bits == 15,
            deflate: None,
            fragmented: false,
        }
    }

    fn take_server_frames(&mut self) -> io::Result<()> {
        let mut at = 0;
        while let Some(frame) = frame_at(&self.raw[at..])? {
            let start = at + frame.header_len;
            let end = start + frame.payload_len;
            let whole = &self.raw[at..end];
            let payload = &self.raw[start..end];
            let data = matches!(frame.opcode, 1 | 2);
            if frame.mask.is_none() && data && frame.rsv1 {
                if frame.fin {
                    let plain = inflate(&mut self.inflate, self.params, payload)?;
                    put_frame(&mut self.ready, 0x80 | frame.opcode, &plain, None);
                } else {
                    self.message = Some((frame.opcode, payload.to_vec()));
                }
            } else if frame.mask.is_none()
                && frame.opcode == 0
                && !frame.rsv1
                && self.message.is_some()
            {
                let (opcode, mut so_far) = self.message.take().expect("a message under way");
                if so_far.len() + payload.len() > MAX_MESSAGE {
                    return Err(invalid("WebSocket message too large"));
                }
                so_far.extend_from_slice(payload);
                if frame.fin {
                    let plain = inflate(&mut self.inflate, self.params, &so_far)?;
                    put_frame(&mut self.ready, 0x80 | opcode, &plain, None);
                } else {
                    self.message = Some((opcode, so_far));
                }
            } else {
                self.ready.extend_from_slice(whole);
            }
            at = end;
        }
        self.raw.drain(..at);
        Ok(())
    }

    fn take_written_frames(&mut self) -> io::Result<()> {
        let mut at = 0;
        while let Some(frame) = frame_at(&self.written[at..])? {
            let start = at + frame.header_len;
            let end = start + frame.payload_len;
            let whole = &self.written[at..end];
            let data = matches!(frame.opcode, 1 | 2);
            let compress = data
                && frame.fin
                && !frame.rsv1
                && !self.fragmented
                && frame.payload_len >= self.min_size;
            if compress && self.compresses && self.deflate.is_none() {
                self.deflate = Some(Compress::new(Compression::default(), false));
            }
            match (compress, self.deflate.as_mut(), frame.mask) {
                (true, Some(encoder), Some(key)) => {
                    let plain: Vec<u8> = self.written[start..end]
                        .iter()
                        .enumerate()
                        .map(|(i, b)| b ^ key[i % 4])
                        .collect();
                    let packed = deflate(encoder, self.params, &plain)?;
                    let mut out = Vec::with_capacity(packed.len() + 14);
                    put_frame(&mut out, 0xc0 | frame.opcode, &packed, Some(rand::random()));
                    self.out.push_back(out);
                }
                _ => {
                    if data && !frame.fin {
                        self.fragmented = true;
                    } else if frame.opcode == 0 && frame.fin {
                        self.fragmented = false;
                    }
                    self.out.push_back(whole.to_vec());
                }
            }
            at = end;
        }
        self.written.drain(..at);
        Ok(())
    }

    fn backlog(&self) -> usize {
        self.out.iter().map(Vec::len).sum::<usize>() - self.sent
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(front) = self.out.front() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &front[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
            if self.sent == front.len() {
                self.out.pop_front();
                self.sent = 0;
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn inflate(decoder: &mut Decompress, params: Params, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut input = Vec::with_capacity(data.len() + TAIL.len());
    input.extend_from_slice(data);
    input.extend_from_slice(&TAIL);
    let start = decoder.total_in();
    let mut out = Vec::with_capacity(data.len().saturating_mul(3).max(64));
    let mut ended = false;
    loop {
        if out.capacity() - out.len() < 64 {
            out.reserve(out.capacity().max(64));
        }
        let consumed = (decoder.total_in() - start) as usize;
        let status = decoder
            .decompress_vec(&input[consumed..], &mut out, FlushDecompress::Sync)
            .map_err(|e| invalid(&format!("WebSocket message does not inflate: {e}")))?;
        if out.len() > MAX_MESSAGE {
            return Err(invalid("WebSocket message too large"));
        }
        let consumed = (decoder.total_in() - start) as usize;
        if status == Status::StreamEnd {
            ended = true;
            break;
        }
        if consumed == input.len() && out.len() < out.capacity() {
            break;
        }
    }
    if ended || params.server_no_context_takeover {
        decoder.reset(false);
    }
    Ok(out)
}

fn deflate(encoder: &mut Compress, params: Params, data: &[u8]) -> io::Result<Vec<u8>> {
    let start = encoder.total_in();
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    loop {
        if out.capacity() - out.len() < 64 {
            out.reserve(out.capacity().max(64));
        }
        let consumed = (encoder.total_in() - start) as usize;
        encoder
            .compress_vec(&data[consumed..], &mut out, FlushCompress::Sync)
            .map_err(|e| io::Error::other(format!("WebSocket message does not deflate: {e}")))?;
        let consumed = (encoder.total_in() - start) as usize;
        if consumed == data.len() && out.len() < out.capacity() {
            break;
        }
    }
    if out.ends_with(&TAIL) {
        out.truncate(out.len() - TAIL.len());
    }
    if params.client_no_context_takeover {
        encoder.reset();
    }
    Ok(out)
}

impl AsyncRead for DeflateStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_at < this.ready.len() {
                let n = (this.ready.len() - this.read_at).min(buf.remaining());
                buf.put_slice(&this.ready[this.read_at..this.read_at + n]);
                this.read_at += n;
                if this.read_at == this.ready.len() {
                    this.ready.clear();
                    this.read_at = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                this.ended = true;
                this.ready.append(&mut this.raw);
                continue;
            }
            this.raw.extend_from_slice(read.filled());
            this.take_server_frames()?;
        }
    }
}

impl AsyncWrite for DeflateStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.backlog() > WRITE_BACKLOG {
            if let Poll::Ready(Err(e)) = this.poll_send(cx) {
                return Poll::Ready(Err(e));
            }
            if this.backlog() > WRITE_BACKLOG {
                return Poll::Pending;
            }
        }
        this.written.extend_from_slice(buf);
        this.take_written_frames()?;
        if let Poll::Ready(Err(e)) = this.poll_send(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
