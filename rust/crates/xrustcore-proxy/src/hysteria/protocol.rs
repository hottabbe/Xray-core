//! Wire format from `proxy/hysteria/protocol.go`, excluding the transport
//! stream type. Slice decoders return the exact number of consumed bytes;
//! async readers leave all following application data on the stream.

use std::{io, ops::Range};

use quinn_proto::{VarInt, coding::Codec};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_ADDRESS_LENGTH: usize = 2048;
pub const MAX_MESSAGE_LENGTH: usize = 2048;
pub const MAX_PADDING_LENGTH: usize = 4096;
const REQUEST_PADDING: Range<usize> = 64..512;
const RESPONSE_PADDING: Range<usize> = 128..1024;

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum HysteriaError {
    #[error("incomplete Hysteria message")]
    NeedMore,
    #[error("QUIC varint exceeds 62 bits")]
    VarintOverflow,
    #[error("invalid address length")]
    AddressLength,
    #[error("invalid message length")]
    MessageLength,
    #[error("invalid padding length")]
    PaddingLength,
    #[error("invalid Hysteria address encoding")]
    AddressEncoding,
    #[error("invalid Hysteria UDP fragment")]
    InvalidFragment,
    #[error("Hysteria UDP message does not fit the datagram limit")]
    DatagramTooLarge,
    #[error("Hysteria request rejected (status {status}): {message:?}")]
    Rejected { status: u8, message: String },
}

// Keep the protocol error as the source, including the peer's rejection
// message, when crossing the stream / ProxyError::Io boundary.
impl From<HysteriaError> for io::Error {
    fn from(error: HysteriaError) -> Self {
        let kind = match error {
            HysteriaError::NeedMore => io::ErrorKind::UnexpectedEof,
            HysteriaError::Rejected { .. } => io::ErrorKind::ConnectionRefused,
            _ => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// Append the shortest RFC 9000 §16 encoding. The output is unchanged on error.
pub fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<(), HysteriaError> {
    VarInt::from_u64(value)
        .map_err(|_| HysteriaError::VarintOverflow)?
        .encode(out);
    Ok(())
}

/// Non-minimal widths are legal for QUIC varints.
pub fn decode_varint(mut bytes: &[u8]) -> Result<(u64, usize), HysteriaError> {
    let before = bytes.len();
    let value = VarInt::decode(&mut bytes).map_err(|_| HysteriaError::NeedMore)?;
    Ok((value.into_inner(), before - bytes.len()))
}

pub async fn read_varint<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<u64> {
    let mut bytes = [0; VarInt::MAX_SIZE];
    bytes[0] = reader.read_u8().await?;
    let width = 1 << (bytes[0] >> 6);
    reader.read_exact(&mut bytes[1..width]).await?;
    Ok(decode_varint(&bytes[..width])?.0)
}

#[derive(Clone, Copy)]
pub(super) enum Field {
    Address,
    Message,
    Padding,
}

impl Field {
    fn checked_len(self, len: u64) -> Result<usize, HysteriaError> {
        match self {
            Self::Address if len == 0 || len > MAX_ADDRESS_LENGTH as u64 => {
                Err(HysteriaError::AddressLength)
            }
            Self::Message if len > MAX_MESSAGE_LENGTH as u64 => Err(HysteriaError::MessageLength),
            Self::Padding if len > MAX_PADDING_LENGTH as u64 => Err(HysteriaError::PaddingLength),
            _ => Ok(len as usize),
        }
    }

    pub(super) fn append(self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), HysteriaError> {
        self.checked_len(bytes.len() as u64)?;
        encode_varint(bytes.len() as u64, out)?;
        out.extend_from_slice(bytes);
        Ok(())
    }

    pub(super) fn take<'a>(self, input: &mut &'a [u8]) -> Result<&'a [u8], HysteriaError> {
        let (size, width) = decode_varint(input)?;
        let size = self.checked_len(size)?;
        let (value, rest) = input[width..]
            .split_at_checked(size)
            .ok_or(HysteriaError::NeedMore)?;
        *input = rest;
        Ok(value)
    }
}

fn encode_frame(
    status: Option<u8>,
    value: &[u8],
    padding: &[u8],
) -> Result<Vec<u8>, HysteriaError> {
    let mut frame = Vec::new();
    if let Some(status) = status {
        frame.push(status);
        Field::Message.append(value, &mut frame)?;
    } else {
        Field::Address.append(value, &mut frame)?;
    }
    Field::Padding.append(padding, &mut frame)?;
    Ok(frame)
}

pub fn encode_tcp_request(addr: &str, padding: &[u8]) -> Result<Vec<u8>, HysteriaError> {
    encode_frame(None, addr.as_bytes(), padding)
}

pub fn decode_tcp_request(input: &[u8]) -> Result<(&str, usize), HysteriaError> {
    let mut rest = input;
    let addr = Field::Address.take(&mut rest)?;
    Field::Padding.take(&mut rest)?;
    let addr = str::from_utf8(addr).map_err(|_| HysteriaError::AddressEncoding)?;
    Ok((addr, input.len() - rest.len()))
}

/// As in Go, only status 0 succeeds. The codec preserves arbitrary message
/// bytes; only the client-facing error converts them to display text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpResponse {
    pub status: u8,
    pub message: Vec<u8>,
}

impl TcpResponse {
    pub fn is_ok(&self) -> bool {
        self.status == 0
    }
}

pub fn encode_tcp_response(
    ok: bool,
    message: &[u8],
    padding: &[u8],
) -> Result<Vec<u8>, HysteriaError> {
    encode_frame(Some(u8::from(!ok)), message, padding)
}

pub fn decode_tcp_response(input: &[u8]) -> Result<(TcpResponse, usize), HysteriaError> {
    let (&status, mut rest) = input.split_first().ok_or(HysteriaError::NeedMore)?;
    let message = Field::Message.take(&mut rest)?;
    Field::Padding.take(&mut rest)?;
    let response = TcpResponse {
        status,
        message: message.to_vec(),
    };
    Ok((response, input.len() - rest.len()))
}

async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    field: Field,
) -> io::Result<Vec<u8>> {
    let len = field.checked_len(read_varint(reader).await?)?;
    let mut value = vec![0; len];
    reader.read_exact(&mut value).await?;
    let mut padding = Field::Padding.checked_len(read_varint(reader).await?)?;
    let mut scratch = [0; 512];
    while padding > 0 {
        let n = padding.min(scratch.len());
        reader.read_exact(&mut scratch[..n]).await?;
        padding -= n;
    }
    Ok(value)
}

pub async fn read_tcp_request<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<String> {
    let addr = read_frame(reader, Field::Address).await?;
    String::from_utf8(addr).map_err(|_| HysteriaError::AddressEncoding.into())
}

pub async fn read_tcp_response<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> io::Result<TcpResponse> {
    let status = reader.read_u8().await?;
    let message = read_frame(reader, Field::Message).await?;
    Ok(TcpResponse { status, message })
}

fn padding(range: Range<usize>) -> Vec<u8> {
    (0..fastrand::usize(range))
        .map(|_| fastrand::alphanumeric() as u8)
        .collect()
}

pub async fn write_tcp_request<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    addr: &str,
) -> io::Result<()> {
    let frame = encode_tcp_request(addr, &padding(REQUEST_PADDING))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

pub async fn write_tcp_response<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    ok: bool,
    message: &[u8],
) -> io::Result<()> {
    let frame = encode_tcp_response(ok, message, &padding(RESPONSE_PADDING))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}
