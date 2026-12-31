//! Minimal HTTP/3 transport for MASQUE CONNECT-IP / WARP over Quinn.
//!
//! We use Quinn directly for streams and QUIC datagrams and `h3`'s QPACK
//! codec for header blocks. A small frame layer issues SETTINGS, HEADERS and
//! DATA frames so that both `connect-ip` and Cloudflare's draft `cf-connect-ip`
//! protocol (including setting 0x276) can be negotiated.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use h3::qpack::HeaderField;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::sync::{mpsc, oneshot};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    MasqueConn, MasqueReject, MasqueRequest, MasqueRequestFilter,
    config::{self, Settings},
    server::PendingTunnel,
};
use crate::{
    TransportError,
    connectip::{ConnectIpConn, DatagramError, DatagramTransport, TunnelRead, TunnelWrite, varint},
};

const STREAM_CONTROL: u64 = 0x00;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const SETTING_H3_DATAGRAM: u64 = 0x33;
const SETTING_DATAGRAM_DRAFT: u64 = 0x276;
const MAX_HEADERS: usize = 256 * 1024;
const MAX_SETTINGS: u64 = 4096;
const H3_NO_ERROR: u64 = 0x100;
const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
const H3_MESSAGE_ERROR: u64 = 0x10e;

fn io_other<E: std::fmt::Display>(error: E) -> io::Error {
    io::Error::other(error.to_string())
}

fn invalid(message: &'static str) -> TransportError {
    TransportError::InvalidConfig(message)
}

/// Outgoing unidirectional streams that must remain open for the connection.
pub(crate) struct UniGuard {
    _control: SendStream,
    _qpack_encoder: SendStream,
    _qpack_decoder: SendStream,
}

fn put_varint(out: &mut Vec<u8>, value: u64) -> Result<(), TransportError> {
    varint::push(out, value).map_err(|_| invalid("invalid HTTP/3 varint"))
}

fn encode_settings(pairs: &[(u64, u64)]) -> Result<Vec<u8>, TransportError> {
    let mut payload = Vec::new();
    for (id, value) in pairs {
        put_varint(&mut payload, *id)?;
        put_varint(&mut payload, *value)?;
    }
    Ok(payload)
}

async fn write_frame(
    send: &mut SendStream,
    frame_type: u64,
    payload: &[u8],
) -> Result<(), TransportError> {
    let mut header = Vec::with_capacity(16);
    put_varint(&mut header, frame_type)?;
    put_varint(&mut header, payload.len() as u64)?;
    send.write_all(&header)
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    if !payload.is_empty() {
        send.write_all(payload)
            .await
            .map_err(|e| TransportError::Io(io_other(e)))?;
    }
    Ok(())
}

async fn open_local_streams(
    conn: &Connection,
    pairs: &[(u64, u64)],
) -> Result<UniGuard, TransportError> {
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    let settings = encode_settings(pairs)?;
    let mut prefix = Vec::with_capacity(8);
    put_varint(&mut prefix, STREAM_CONTROL)?;
    put_varint(&mut prefix, FRAME_SETTINGS)?;
    put_varint(&mut prefix, settings.len() as u64)?;
    control
        .write_all(&prefix)
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    control
        .write_all(&settings)
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;

    let mut qpack_encoder = conn
        .open_uni()
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    let mut ty = Vec::new();
    put_varint(&mut ty, STREAM_QPACK_ENCODER)?;
    qpack_encoder
        .write_all(&ty)
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    let mut qpack_decoder_stream = conn
        .open_uni()
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    ty.clear();
    put_varint(&mut ty, STREAM_QPACK_DECODER)?;
    qpack_decoder_stream
        .write_all(&ty)
        .await
        .map_err(|e| TransportError::Io(io_other(e)))?;
    Ok(UniGuard {
        _control: control,
        _qpack_encoder: qpack_encoder,
        _qpack_decoder: qpack_decoder_stream,
    })
}

async fn read_exact_recv(recv: &mut RecvStream, buf: &mut [u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        match recv.read(&mut buf[offset..]).await.map_err(io_other)? {
            Some(0) | None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of HTTP/3 stream",
                ));
            }
            Some(n) => offset += n,
        }
    }
    Ok(())
}

async fn read_varint_opt(recv: &mut RecvStream) -> io::Result<Option<u64>> {
    let mut first = [0u8; 1];
    match recv.read(&mut first).await.map_err(io_other)? {
        None | Some(0) => return Ok(None),
        Some(_) => {}
    }
    let size = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    if size > 1 {
        read_exact_recv(recv, &mut buf[1..size]).await?;
    }
    let (value, _) = varint::decode(&buf[..size])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed varint"))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed varint"))?;
    Ok(Some(value))
}

async fn read_varint_required(recv: &mut RecvStream) -> io::Result<u64> {
    read_varint_opt(recv)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing varint"))
}

async fn read_frame_header_opt(recv: &mut RecvStream) -> io::Result<Option<(u64, u64)>> {
    let Some(frame_type) = read_varint_opt(recv).await? else {
        return Ok(None);
    };
    let len = read_varint_required(recv).await?;
    Ok(Some((frame_type, len)))
}

async fn skip_recv(recv: &mut RecvStream, mut len: u64) -> io::Result<()> {
    let mut scratch = [0u8; 4096];
    while len > 0 {
        let take = len.min(scratch.len() as u64) as usize;
        read_exact_recv(recv, &mut scratch[..take]).await?;
        len -= take as u64;
    }
    Ok(())
}

async fn read_payload(recv: &mut RecvStream, len: u64, max: usize) -> io::Result<Vec<u8>> {
    if len > max as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP/3 frame payload too large",
        ));
    }
    let mut payload = vec![0u8; len as usize];
    read_exact_recv(recv, &mut payload).await?;
    Ok(payload)
}

struct PeerSettings {
    extended_connect: bool,
    datagrams: bool,
    draft_datagrams: bool,
}

fn parse_settings(payload: &[u8]) -> Result<PeerSettings, TransportError> {
    let mut input = payload;
    let mut seen = HashSet::new();
    let mut settings = PeerSettings {
        extended_connect: false,
        datagrams: false,
        draft_datagrams: false,
    };
    while !input.is_empty() {
        let id = varint::read(&mut input).map_err(|_| invalid("malformed HTTP/3 SETTINGS"))?;
        let value = varint::read(&mut input).map_err(|_| invalid("malformed HTTP/3 SETTINGS"))?;
        if !seen.insert(id) {
            return Err(invalid("duplicate HTTP/3 setting"));
        }
        match id {
            SETTING_MAX_FIELD_SECTION_SIZE => {}
            SETTING_ENABLE_CONNECT_PROTOCOL => {
                if value > 1 {
                    return Err(invalid("invalid HTTP/3 extended CONNECT setting"));
                }
                settings.extended_connect = value == 1;
            }
            SETTING_H3_DATAGRAM => {
                if value > 1 {
                    return Err(invalid("invalid HTTP/3 datagram setting"));
                }
                settings.datagrams = value == 1;
            }
            SETTING_DATAGRAM_DRAFT => {
                settings.draft_datagrams = value == 1;
            }
            _ => {}
        }
    }
    Ok(settings)
}

async fn drain_recv(mut recv: RecvStream, conn: Connection, cancel: CancellationToken) {
    let mut buf = [0u8; 1024];
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            _ = conn.closed() => return,
            result = recv.read(&mut buf) => match result {
                Ok(Some(_)) => {}
                _ => return,
            }
        }
    }
}

async fn control_stream_task(
    mut recv: RecvStream,
    conn: Connection,
    cancel: CancellationToken,
    settings_tx: Option<oneshot::Sender<Result<PeerSettings, String>>>,
) {
    let mut settings_tx = settings_tx;
    let mut got_settings = false;
    loop {
        let header = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            _ = conn.closed() => return,
            result = read_frame_header_opt(&mut recv) => result,
        };
        let Ok(Some((frame_type, len))) = header else {
            if let Some(tx) = settings_tx.take() {
                let _ = tx.send(Err("control stream closed before SETTINGS".into()));
            }
            let _ = recv.stop(VarInt::from_u64(H3_CLOSED_CRITICAL_STREAM).unwrap_or(VarInt::MAX));
            return;
        };
        if !got_settings {
            if frame_type != FRAME_SETTINGS || len > MAX_SETTINGS {
                if let Some(tx) = settings_tx.take() {
                    let _ = tx.send(Err("HTTP/3 stream did not start with SETTINGS".into()));
                }
                let _ =
                    recv.stop(VarInt::from_u64(H3_CLOSED_CRITICAL_STREAM).unwrap_or(VarInt::MAX));
                return;
            }
            let payload = match read_payload(&mut recv, len, MAX_SETTINGS as usize).await {
                Ok(payload) => payload,
                Err(error) => {
                    if let Some(tx) = settings_tx.take() {
                        let _ = tx.send(Err(error.to_string()));
                    }
                    return;
                }
            };
            match parse_settings(&payload) {
                Ok(settings) => {
                    if let Some(tx) = settings_tx.take() {
                        let _ = tx.send(Ok(settings));
                    }
                    got_settings = true;
                }
                Err(error) => {
                    if let Some(tx) = settings_tx.take() {
                        let _ = tx.send(Err(error.to_string()));
                    }
                    return;
                }
            }
        } else {
            if frame_type == FRAME_SETTINGS {
                let _ =
                    recv.stop(VarInt::from_u64(H3_CLOSED_CRITICAL_STREAM).unwrap_or(VarInt::MAX));
                return;
            }
            let skip = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                _ = conn.closed() => return,
                result = skip_recv(&mut recv, len) => result,
            };
            if skip.is_err() {
                return;
            }
        }
    }
}

async fn peer_uni_task(
    conn: Connection,
    cancel: CancellationToken,
    settings_tx: Option<oneshot::Sender<Result<PeerSettings, String>>>,
) {
    let mut settings_tx = settings_tx;
    let mut saw_control = false;
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = conn.closed() => break,
            result = conn.accept_uni() => result,
        };
        let Ok(mut recv) = next else {
            break;
        };
        let stream_type = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = conn.closed() => break,
            result = read_varint_opt(&mut recv) => result,
        };
        let Ok(Some(stream_type)) = stream_type else {
            continue;
        };
        match stream_type {
            STREAM_CONTROL => {
                if saw_control {
                    let _ = recv
                        .stop(VarInt::from_u64(H3_CLOSED_CRITICAL_STREAM).unwrap_or(VarInt::MAX));
                    continue;
                }
                saw_control = true;
                let tx = settings_tx.take();
                let conn = conn.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    control_stream_task(recv, conn, cancel, tx).await;
                });
            }
            STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => {
                let conn = conn.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    drain_recv(recv, conn, cancel).await;
                });
            }
            _ => {
                let _ = recv.stop(VarInt::from_u64(H3_NO_ERROR).unwrap_or(VarInt::MAX));
            }
        }
    }
    if let Some(tx) = settings_tx.take() {
        let _ = tx.send(Err("connection closed before SETTINGS".into()));
    }
}

// --- QPACK / HTTP headers ---------------------------------------------------

struct ParsedHeaders {
    method: Option<String>,
    scheme: Option<String>,
    authority: Option<String>,
    path: Option<String>,
    protocol: Option<String>,
    status: Option<u16>,
    headers: HeaderMap,
}

fn encode_header_block(fields: &[(&str, Vec<u8>)]) -> Result<Vec<u8>, TransportError> {
    let mut block = Vec::new();
    let headers: Vec<HeaderField> = fields
        .iter()
        .map(|(name, value)| HeaderField::new(name.as_bytes().to_vec(), value.clone()))
        .collect();
    h3::qpack::encode_stateless(&mut block, headers)
        .map_err(|_| invalid("failed to encode HTTP/3 headers"))?;
    Ok(block)
}

fn decode_header_block(block: &[u8]) -> Result<ParsedHeaders, TransportError> {
    let mut cursor = block;
    let decoded = h3::qpack::decode_stateless(&mut cursor, MAX_HEADERS as u64)
        .map_err(|_| invalid("failed to decode HTTP/3 headers"))?;
    if decoded.dyn_ref || !cursor.is_empty() {
        return Err(invalid("unsupported HTTP/3 header block"));
    }
    let mut parsed = ParsedHeaders {
        method: None,
        scheme: None,
        authority: None,
        path: None,
        protocol: None,
        status: None,
        headers: HeaderMap::new(),
    };
    let mut saw_regular = false;
    for field in decoded.fields {
        let name =
            std::str::from_utf8(&field.name).map_err(|_| invalid("invalid HTTP/3 header name"))?;
        if name.starts_with(':') {
            if saw_regular {
                return Err(invalid("pseudo-header after regular header"));
            }
            let value = std::str::from_utf8(&field.value)
                .map_err(|_| invalid("invalid HTTP/3 pseudo-header value"))?
                .to_owned();
            let slot = match name {
                ":method" => &mut parsed.method,
                ":scheme" => &mut parsed.scheme,
                ":authority" => &mut parsed.authority,
                ":path" => &mut parsed.path,
                ":protocol" => &mut parsed.protocol,
                ":status" => {
                    if parsed.status.is_some() {
                        return Err(invalid("duplicate HTTP/3 :status"));
                    }
                    let status = value
                        .parse::<u16>()
                        .map_err(|_| invalid("invalid HTTP/3 :status"))?;
                    if !(100..=999).contains(&status) {
                        return Err(invalid("invalid HTTP/3 :status"));
                    }
                    parsed.status = Some(status);
                    continue;
                }
                _ => return Err(invalid("unknown HTTP/3 pseudo-header")),
            };
            if slot.is_some() {
                return Err(invalid("duplicate HTTP/3 pseudo-header"));
            }
            *slot = Some(value);
        } else {
            saw_regular = true;
            if name.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(invalid("uppercase HTTP/3 header name"));
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| invalid("invalid HTTP/3 header name"))?;
            if matches!(
                name.as_str(),
                "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding" | "upgrade"
            ) {
                return Err(invalid("forbidden HTTP/3 header"));
            }
            let value = HeaderValue::from_bytes(&field.value)
                .map_err(|_| invalid("invalid HTTP/3 header value"))?;
            parsed.headers.append(name, value);
        }
    }
    Ok(parsed)
}

fn fields_from_headers<'a>(
    pseudo: &[(&'a str, &'a str)],
    headers: &'a HeaderMap,
) -> Vec<(&'a str, Vec<u8>)> {
    let mut fields: Vec<(&'a str, Vec<u8>)> = pseudo
        .iter()
        .map(|(name, value)| (*name, value.as_bytes().to_vec()))
        .collect();
    let mut regular: Vec<(&'a str, Vec<u8>)> = Vec::new();
    for (name, value) in headers {
        let name = name.as_str();
        if name == "host" {
            continue;
        }
        regular.push((name, value.as_bytes().to_vec()));
    }
    regular.sort_by(|a, b| a.0.cmp(b.0));
    fields.extend(regular);
    fields
}

// --- Frame stream IO --------------------------------------------------------

pub(crate) struct H3Read {
    recv: RecvStream,
    header: [u8; 8],
    header_len: usize,
    data_remaining: u64,
    skip_remaining: u64,
    eof: bool,
}

impl H3Read {
    fn new(recv: RecvStream) -> Self {
        Self {
            recv,
            header: [0u8; 8],
            header_len: 0,
            data_remaining: 0,
            skip_remaining: 0,
            eof: false,
        }
    }
}

#[async_trait]
impl TunnelRead for H3Read {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.data_remaining > 0 {
                if buf.is_empty() {
                    return Ok(0);
                }
                let max = buf
                    .len()
                    .min(self.data_remaining.min(usize::MAX as u64) as usize);
                match self.recv.read(&mut buf[..max]).await.map_err(io_other)? {
                    Some(n) => {
                        self.data_remaining -= n as u64;
                        return Ok(n);
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated HTTP/3 DATA frame",
                        ));
                    }
                }
            }
            if self.skip_remaining > 0 {
                let mut scratch = [0u8; 4096];
                let max = scratch.len().min(self.skip_remaining as usize);
                match self
                    .recv
                    .read(&mut scratch[..max])
                    .await
                    .map_err(io_other)?
                {
                    Some(n) => {
                        self.skip_remaining -= n as u64;
                        continue;
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated HTTP/3 frame",
                        ));
                    }
                }
            }
            if self.eof {
                return Ok(0);
            }
            // Read a frame header one byte at a time to avoid consuming DATA.
            if self.header_len >= self.header.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/3 frame header too long",
                ));
            }
            match self
                .recv
                .read(&mut self.header[self.header_len..self.header_len + 1])
                .await
                .map_err(io_other)?
            {
                None => {
                    if self.header_len == 0 {
                        self.eof = true;
                        return Ok(0);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated HTTP/3 frame header",
                    ));
                }
                Some(_) => {
                    self.header_len += 1;
                }
            }
            let slice = &self.header[..self.header_len];
            let (frame_type, type_len) = match varint::decode(slice) {
                Ok(Some(value)) => value,
                Ok(None) => continue,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed HTTP/3 frame type",
                    ));
                }
            };
            let rest = &slice[type_len..];
            if rest.is_empty() {
                continue;
            }
            let (len, len_len) = match varint::decode(rest) {
                Ok(Some(value)) => value,
                Ok(None) => continue,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed HTTP/3 frame length",
                    ));
                }
            };
            if type_len + len_len != self.header_len {
                continue;
            }
            self.header_len = 0;
            if len == 0 {
                continue;
            }
            if frame_type == FRAME_DATA {
                self.data_remaining = len;
            } else {
                self.skip_remaining = len;
            }
        }
    }

    fn cancel_read(&mut self, code: u64) {
        let _ = self
            .recv
            .stop(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }
}

pub(crate) struct H3Write {
    send: SendStream,
}

#[async_trait]
impl TunnelWrite for H3Write {
    async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let chunk = &data[..data.len().min(16 * 1024)];
            let mut header = Vec::with_capacity(8);
            varint::push(&mut header, FRAME_DATA)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid varint"))?;
            varint::push(&mut header, chunk.len() as u64)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid varint"))?;
            self.send.write_all(&header).await.map_err(io_other)?;
            self.send.write_all(chunk).await.map_err(io_other)?;
            data = &data[chunk.len()..];
        }
        Ok(())
    }

    async fn finish(&mut self) -> io::Result<()> {
        self.send.finish().map_err(io_other)
    }

    fn cancel_write(&mut self, code: u64) {
        let _ = self
            .send
            .reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }
}

// --- Datagrams --------------------------------------------------------------

struct Router {
    conn: Connection,
    entries: Mutex<HashMap<u64, mpsc::Sender<Bytes>>>,
}

impl Router {
    fn new(conn: Connection) -> Arc<Self> {
        Arc::new(Self {
            conn,
            entries: Mutex::new(HashMap::new()),
        })
    }

    fn register_with_receiver(self: &Arc<Self>, quarter: u64) -> H3Datagrams {
        let (tx, rx) = mpsc::channel(128);
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(quarter, tx);
        H3Datagrams {
            conn: self.conn.clone(),
            quarter,
            quarter_len: varint::encoded_len(quarter),
            rx: tokio::sync::Mutex::new(rx),
            router: self.clone(),
            closed: AtomicBool::new(false),
        }
    }

    fn unregister(&self, quarter: u64) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&quarter);
    }

    async fn run(self: Arc<Self>, cancel: CancellationToken) {
        loop {
            let data = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                result = self.conn.read_datagram() => match result {
                    Ok(data) => data,
                    Err(_) => break,
                },
            };
            let mut input: &[u8] = &data;
            let Ok(quarter) = varint::read(&mut input) else {
                continue;
            };
            let consumed = data.len() - input.len();
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = entries.get(&quarter) {
                let _ = tx.try_send(data.slice(consumed..));
            }
        }
    }
}

pub(crate) struct H3Datagrams {
    conn: Connection,
    quarter: u64,
    quarter_len: usize,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    router: Arc<Router>,
    closed: AtomicBool,
}

impl H3Datagrams {
    fn unregister(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.router.unregister(self.quarter);
        }
    }

    fn max_payload(&self) -> Option<usize> {
        self.conn
            .max_datagram_size()
            .map(|max| max.saturating_sub(self.quarter_len))
    }
}

impl Drop for H3Datagrams {
    fn drop(&mut self) {
        self.unregister();
    }
}

#[async_trait]
impl DatagramTransport for H3Datagrams {
    fn send(&self, data: &[u8]) -> Result<(), DatagramError> {
        let Some(max) = self.conn.max_datagram_size() else {
            return Err(DatagramError::Unsupported);
        };
        if self.quarter_len + data.len() > max {
            return Err(DatagramError::TooLarge {
                max_payload: max.saturating_sub(self.quarter_len),
            });
        }
        let mut payload = Vec::with_capacity(self.quarter_len + data.len());
        if varint::push(&mut payload, self.quarter).is_err() {
            return Err(DatagramError::Failed);
        }
        payload.extend_from_slice(data);
        match self.conn.send_datagram(Bytes::from(payload)) {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::TooLarge) => Err(DatagramError::TooLarge {
                max_payload: max.saturating_sub(self.quarter_len),
            }),
            Err(
                quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled,
            ) => Err(DatagramError::Unsupported),
            Err(quinn::SendDatagramError::ConnectionLost(_)) => Err(DatagramError::Closed),
        }
    }

    fn max_payload_size(&self) -> Option<usize> {
        self.max_payload()
    }

    async fn recv(&self) -> Result<Bytes, DatagramError> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(DatagramError::Closed)
    }

    fn close(&self) {
        self.unregister();
    }
}

// --- Client -----------------------------------------------------------------

pub(crate) struct H3TunnelParts {
    pub reader: Box<dyn TunnelRead>,
    pub writer: Box<dyn TunnelWrite>,
    pub datagrams: Option<Arc<dyn DatagramTransport>>,
}

pub(crate) async fn client_connect(
    conn: Connection,
    request: &config::ClientRequest,
    cancel: CancellationToken,
) -> Result<H3TunnelParts, TransportError> {
    let warp = request.warp;
    let mut pairs = vec![
        (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTING_H3_DATAGRAM, 1),
    ];
    if warp {
        pairs.push((SETTING_DATAGRAM_DRAFT, 1));
    }
    let uni_guard = open_local_streams(&conn, &pairs).await?;
    let (settings_tx, settings_rx) = oneshot::channel();
    tokio::spawn(peer_uni_task(
        conn.clone(),
        cancel.clone(),
        Some(settings_tx),
    ));
    let router = Router::new(conn.clone());
    tokio::spawn(router.clone().run(cancel.clone()));

    let peer_settings = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(TransportError::Cancelled),
        _ = conn.closed() => return Err(invalid("HTTP/3 connection closed during SETTINGS")),
        result = settings_rx => match result {
            Ok(Ok(settings)) => settings,
            Ok(Err(_message)) => return Err(invalid("HTTP/3 peer SETTINGS failed")),
            Err(_) => return Err(invalid("HTTP/3 SETTINGS task ended")),
        }
    };
    if !peer_settings.extended_connect && !warp {
        return Err(invalid("HTTP/3 server didn't enable Extended CONNECT"));
    }
    let draft_datagrams = warp && !peer_settings.datagrams && peer_settings.draft_datagrams;
    if !peer_settings.datagrams && !draft_datagrams {
        return Err(invalid("HTTP/3 server didn't enable datagrams"));
    }
    if conn.max_datagram_size().is_none() {
        return Err(invalid("HTTP/3 server doesn't support QUIC datagrams"));
    }

    let (mut send, mut recv) = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(TransportError::Cancelled),
        result = conn.open_bi() => result.map_err(|e| TransportError::Io(io_other(e)))?,
    };
    let quarter = send.id().index();
    let pseudo = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", request.authority.as_str()),
        (":path", request.h3_path.as_str()),
        (":protocol", request.protocol),
    ];
    let fields = fields_from_headers(&pseudo, &request.headers);
    let block = encode_header_block(&fields)?;
    write_frame(&mut send, FRAME_HEADERS, &block).await?;

    // Read the response HEADERS frame, skipping any unknown frames.
    let headers_block = loop {
        let (frame_type, len) = read_frame_header_opt(&mut recv)
            .await
            .map_err(TransportError::Io)?
            .ok_or_else(|| invalid("HTTP/3 connection closed before response"))?;
        if frame_type == FRAME_HEADERS {
            let payload = read_payload(&mut recv, len, MAX_HEADERS)
                .await
                .map_err(TransportError::Io)?;
            break payload;
        }
        skip_recv(&mut recv, len)
            .await
            .map_err(TransportError::Io)?;
    };
    let parsed = decode_header_block(&headers_block)?;
    let status = parsed
        .status
        .ok_or_else(|| invalid("HTTP/3 response has no :status"))?;
    if !(200..=299).contains(&status) {
        return Err(TransportError::HttpStatus(status));
    }

    let datagrams = router.register_with_receiver(quarter);
    let reader = H3Read::new(recv);
    let writer = H3Write { send };
    tokio::spawn(async move {
        tokio::select! {
            biased;
            () = cancel.cancelled() => (),
            _ = conn.closed() => (),
        }
        drop(uni_guard);
    });
    Ok(H3TunnelParts {
        reader: Box::new(reader),
        writer: Box::new(writer),
        datagrams: Some(Arc::new(datagrams)),
    })
}

// --- Server -----------------------------------------------------------------

pub(super) async fn serve_connection(
    conn: Connection,
    local: Option<std::net::SocketAddr>,
    settings: Arc<Settings>,
    out: mpsc::Sender<PendingTunnel>,
    cancel: CancellationToken,
    filter: Option<MasqueRequestFilter>,
) {
    let pairs = [
        (SETTING_MAX_FIELD_SECTION_SIZE, MAX_HEADERS as u64),
        (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTING_H3_DATAGRAM, 1),
        (SETTING_DATAGRAM_DRAFT, 1),
    ];
    let uni_guard = match open_local_streams(&conn, &pairs).await {
        Ok(guard) => guard,
        Err(_) => return,
    };
    let router = Router::new(conn.clone());
    tokio::spawn(router.clone().run(cancel.clone()));
    tokio::spawn(peer_uni_task(conn.clone(), cancel.clone(), None));
    loop {
        let incoming = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = conn.closed() => break,
            result = conn.accept_bi() => result,
        };
        let Ok((send, recv)) = incoming else {
            break;
        };
        let settings = settings.clone();
        let out = out.clone();
        let router = router.clone();
        let conn = conn.clone();
        let cancel = cancel.clone();
        let filter = filter.clone();
        tokio::spawn(async move {
            let _ = handle_bidi(
                send, recv, conn, local, settings, out, router, cancel, filter,
            )
            .await;
        });
    }
    drop(uni_guard);
}

async fn send_status(send: &mut SendStream, status: StatusCode) -> Result<(), TransportError> {
    send_status_with_headers(send, status, &[]).await
}

async fn send_status_with_headers(
    send: &mut SendStream,
    status: StatusCode,
    headers: &[(String, String)],
) -> Result<(), TransportError> {
    let status_text = status.as_str().to_owned();
    let mut extra: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(':')
            || http::HeaderName::from_bytes(lower.as_bytes()).is_err()
            || http::HeaderValue::from_str(value).is_err()
        {
            continue;
        }
        extra.push((lower, value.as_bytes().to_vec()));
    }
    let mut fields: Vec<(&str, Vec<u8>)> = Vec::with_capacity(1 + extra.len());
    fields.push((":status", status_text.into_bytes()));
    for (name, value) in &extra {
        fields.push((name.as_str(), value.clone()));
    }
    let block = encode_header_block(&fields)?;
    write_frame(send, FRAME_HEADERS, &block).await?;
    send.finish().map_err(|e| TransportError::Io(io_other(e)))?;
    Ok(())
}

async fn send_reject(send: &mut SendStream, reject: &MasqueReject) -> Result<(), TransportError> {
    let status = StatusCode::from_u16(reject.status).unwrap_or(StatusCode::BAD_REQUEST);
    send_status_with_headers(send, status, &reject.headers).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_bidi(
    mut send: SendStream,
    mut recv: RecvStream,
    conn: Connection,
    local: Option<std::net::SocketAddr>,
    settings: Arc<Settings>,
    out: mpsc::Sender<PendingTunnel>,
    router: Arc<Router>,
    cancel: CancellationToken,
    filter: Option<MasqueRequestFilter>,
) -> Result<(), TransportError> {
    let (frame_type, len) = match read_frame_header_opt(&mut recv).await {
        Ok(Some(header)) => header,
        _ => {
            let _ = send.reset(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap_or(VarInt::MAX));
            return Err(invalid("missing HTTP/3 request headers"));
        }
    };
    if frame_type != FRAME_HEADERS || len > MAX_HEADERS as u64 {
        let _ = send.reset(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap_or(VarInt::MAX));
        return Err(invalid("invalid HTTP/3 request frame"));
    }
    let block = read_payload(&mut recv, len, MAX_HEADERS)
        .await
        .map_err(TransportError::Io)?;
    let parsed = decode_header_block(&block)?;
    let method_text = parsed.method.as_deref().unwrap_or("");
    let method =
        Method::from_bytes(method_text.as_bytes()).map_err(|_| invalid("invalid HTTP/3 method"))?;
    // Enforce HTTP/3 CONNECT pseudo-header rules before routing.
    if method == Method::CONNECT {
        if parsed.protocol.is_some() {
            if parsed.scheme.as_deref().unwrap_or("").is_empty()
                || parsed.path.as_deref().unwrap_or("").is_empty()
                || parsed.authority.as_deref().unwrap_or("").is_empty()
            {
                let _ = send.reset(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap_or(VarInt::MAX));
                return Err(invalid("malformed HTTP/3 extended CONNECT"));
            }
        } else if parsed.scheme.is_some()
            || parsed.path.is_some()
            || parsed.authority.as_deref().unwrap_or("").is_empty()
        {
            let _ = send.reset(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap_or(VarInt::MAX));
            return Err(invalid("malformed HTTP/3 CONNECT"));
        }
    } else if parsed.path.as_deref().unwrap_or("").is_empty()
        || parsed.authority.as_deref().unwrap_or("").is_empty()
    {
        let _ = send.reset(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap_or(VarInt::MAX));
        return Err(invalid("malformed HTTP/3 request"));
    }
    let raw_path = parsed.path.unwrap_or_default();
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path.as_str(), None),
    };
    let authority = parsed.authority.unwrap_or_default();
    let validated = match config::validate_request(
        &settings,
        config::RequestHead {
            method: &method,
            protocol: parsed.protocol.as_deref(),
            path,
            query,
            authority: &authority,
            headers: &parsed.headers,
            h3: true,
        },
    ) {
        Ok(validated) => validated,
        Err(reject) => {
            let _ = send_status(&mut send, reject.status()).await;
            return Ok(());
        }
    };
    let request = MasqueRequest {
        method: method_text.to_owned(),
        protocol: validated.protocol.clone(),
        path: validated.path.clone(),
        authority: validated.authority.clone(),
        headers: parsed.headers,
        warp: validated.warp,
    };
    if cancel.is_cancelled() {
        return Ok(());
    }
    let accept = match filter.map(|filter| filter(&request)).transpose() {
        Ok(accept) => accept.unwrap_or_default(),
        Err(reject) => {
            let _ = send_reject(&mut send, &reject).await;
            return Ok(());
        }
    };
    let permit = match out.try_reserve() {
        Ok(permit) => permit,
        Err(_) => {
            drop(accept);
            let _ = send_status(&mut send, StatusCode::SERVICE_UNAVAILABLE).await;
            return Ok(());
        }
    };
    let quarter = recv.id().index();
    let response_fields = vec![
        (":status", b"200".to_vec()),
        ("capsule-protocol", b"?1".to_vec()),
    ];
    let response_block = encode_header_block(&response_fields)?;
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        result = write_frame(&mut send, FRAME_HEADERS, &response_block) => result?,
    }
    let datagrams = router.register_with_receiver(quarter);
    let ip = ConnectIpConn::new(
        Box::new(H3Read::new(recv)),
        Box::new(H3Write { send }),
        Some(Arc::new(datagrams)),
        false,
    );
    let remote = Some(conn.remote_address());
    let conn = MasqueConn::new(
        ip,
        local,
        remote,
        if validated.warp {
            settings
                .warp
                .as_ref()
                .map(|w| w.local_addrs.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        Some(request),
    )
    .with_accept(accept);
    PendingTunnel::publish(permit, conn, cancel).await;
    Ok(())
}
