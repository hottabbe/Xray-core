use std::io;

use aes::{
    Aes128,
    cipher::{Block, BlockCipherEncrypt, KeyInit},
};
use flate2::{Decompress, FlushDecompress, Status};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

const MAX_DATA: usize = 1 << 20;
const MAX_BODY: usize = MAX_DATA + 5;

pub(super) fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid XMC packet")
}

/// Minecraft VarInt, including two's-complement negative values (5 bytes).
pub fn put_varint(mut n: u32, buf: &mut Vec<u8>) {
    while n >= 128 {
        buf.push((n as u8) | 128);
        n >>= 7;
    }
    buf.push(n as u8);
}

pub fn varint(input: &mut &[u8]) -> io::Result<u32> {
    let mut result = 0;
    for i in 0..5 {
        let (&part, tail) = input.split_first().ok_or_else(bad)?;
        if (i == 4 && part > 15) || (i > 0 && part == 0) {
            return Err(bad());
        }
        result |= u32::from(part & 127) << (7 * i);
        *input = tail;
        if part < 128 {
            return Ok(result);
        }
    }
    Err(bad())
}

pub(super) fn take<'a>(input: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(n).ok_or_else(bad)?;
    *input = b;
    Ok(a)
}

pub(super) fn field<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let n = varint(input)? as usize;
    if n > 4096 {
        return Err(bad());
    }
    take(input, n)
}

pub(super) fn put(data: &[u8], buf: &mut Vec<u8>) {
    put_varint(data.len() as u32, buf);
    buf.extend_from_slice(data);
}

pub(super) fn custom(channel: &str, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(channel.len() + 2 + data.len());
    put(channel.as_bytes(), &mut packet);
    packet.extend_from_slice(data);
    packet
}

pub(super) fn encode(buf: &mut Vec<u8>, id: u8, data: &[u8], compression: bool) -> io::Result<()> {
    if data.len() > MAX_DATA || id >= 128 {
        return Err(bad());
    }
    put_varint(data.len() as u32 + 1 + u32::from(compression), buf);
    // Go's compressionWriter always selects an uncompressed subframe.
    if compression {
        buf.push(0);
    }
    buf.push(id);
    buf.extend_from_slice(data);
    Ok(())
}

fn decode(mut body: Vec<u8>, compressed: bool) -> io::Result<(u32, Vec<u8>)> {
    let mut fields = body.as_slice();
    if compressed {
        let expected = varint(&mut fields)? as usize;
        // The outer compression layer permits 8 MiB but the inner packet
        // parser rejects anything over 1 MiB + VarInt. Bound before inflating.
        if expected > MAX_BODY {
            return Err(bad());
        }
        if expected != 0 {
            let mut plain = vec![0; expected + 1];
            let mut zlib = Decompress::new(true);
            if zlib.decompress(fields, &mut plain, FlushDecompress::Finish)? != Status::StreamEnd
                || zlib.total_out() != expected as u64
                || zlib.total_in() != fields.len() as u64
            {
                return Err(bad());
            }
            plain.truncate(expected);
            body = plain;
            fields = &body;
        }
    }
    let id = varint(&mut fields)?;
    if fields.len() > MAX_DATA || id > i32::MAX as u32 {
        return Err(bad());
    }
    body.drain(..body.len() - fields.len());
    Ok((id, body))
}

// Each direction has its own feedback register. Both the length and packet
// body are encrypted, and the ciphertext feeds back one byte at a time.
struct Cfb8 {
    cipher: Aes128,
    iv: [u8; 16],
}

impl Drop for Cfb8 {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl Cfb8 {
    fn new(secret: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new(&(*secret).into()),
            iv: *secret,
        }
    }

    fn apply(&mut self, data: &mut [u8], decrypt: bool) {
        for b in data {
            let mut block = Block::<Aes128>::from(self.iv);
            self.cipher.encrypt_block(&mut block);
            let original = *b;
            *b ^= block[0];
            self.iv.copy_within(1.., 0);
            self.iv[15] = if decrypt { original } else { *b };
        }
    }
}

pub(super) struct Wire<S> {
    pub io: S,
    pub compressed: bool,
    cipher: Option<Box<Cfb8>>,
}

impl<S> Wire<S> {
    pub(super) fn new(io: S) -> Self {
        Self {
            io,
            compressed: false,
            cipher: None,
        }
    }

    pub(super) fn enable(&mut self, secret: &[u8; 16]) {
        self.cipher = Some(Box::new(Cfb8::new(secret)));
    }
}

impl<S: AsyncRead + Unpin> Wire<S> {
    async fn exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.io.read_exact(buf).await?;
        if let Some(cipher) = &mut self.cipher {
            cipher.apply(buf, true);
        }
        Ok(())
    }

    pub(super) async fn read(&mut self) -> io::Result<(u32, Vec<u8>)> {
        let mut len = [0; 5];
        for b in &mut len {
            self.exact(std::slice::from_mut(b)).await?;
            if *b < 128 {
                break;
            }
        }
        let n = varint(&mut len.as_slice())? as usize;
        let max = if self.compressed {
            (1 << 21) - 1
        } else {
            MAX_BODY
        };
        if !(1..=max).contains(&n) {
            return Err(bad());
        }
        let mut body = vec![0; n];
        self.exact(&mut body).await?;
        decode(body, self.compressed)
    }
}

impl<S: AsyncWrite + Unpin> Wire<S> {
    pub(super) async fn batch(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if let Some(cipher) = &mut self.cipher {
            cipher.apply(buf, false);
        }
        self.io.write_all(buf).await?;
        self.io.flush().await
    }

    pub(super) async fn send(&mut self, id: u8, data: &[u8]) -> io::Result<()> {
        let mut buf = Vec::with_capacity(data.len() + 6);
        encode(&mut buf, id, data, self.compressed)?;
        self.batch(&mut buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_varints_and_malformed_inputs() {
        for n in [0, 1, 127, 128, 255, 1 << 14, u32::MAX] {
            let mut buf = Vec::new();
            put_varint(n, &mut buf);
            assert_eq!(varint(&mut &buf[..]).unwrap(), n);
            for i in 0..buf.len() {
                assert!(varint(&mut &buf[..i]).is_err());
            }
        }
        assert!(varint(&mut &[128, 0][..]).is_err());
        assert!(varint(&mut &[255, 255, 255, 255, 16][..]).is_err());
        let mut rng = fastrand::Rng::with_seed(733);
        for i in 0..2048 {
            let mut data = vec![0; i % 99];
            rng.fill(&mut data);
            let _ = field(&mut data.as_slice());
            let _ = decode(data, i % 2 == 0);
        }
    }

    #[test]
    fn cfb8_feedback_nist_sp800_38a() {
        let mut c = Cfb8::new(&[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ]);
        let iv = std::array::from_fn(|i| i as u8);
        c.iv = iv;
        let plain = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let mut bytes = plain;
        c.apply(&mut bytes, false);
        assert_eq!(
            bytes,
            [
                0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36, 0xba, 0xce, 0x9e, 0x0e, 0xd4, 0x58,
                0x6a, 0x4f
            ]
        );
        c.iv = iv;
        for b in bytes.chunks_mut(3) {
            c.apply(b, true);
        }
        assert_eq!(bytes, plain);
    }

    #[test]
    fn compressed_and_stored_subframes() {
        use std::io::Write;
        let mut compressed = flate2::write::ZlibEncoder::new(vec![4], flate2::Compression::fast());
        compressed.write_all(b"\x01abc").unwrap();
        let mut body = compressed.finish().unwrap();
        assert_eq!(decode(body.clone(), true).unwrap(), (1, b"abc".to_vec()));
        for n in 1..body.len() {
            assert!(decode(body[..n].to_vec(), true).is_err());
        }
        body[0] = 3;
        assert!(decode(body, true).is_err());
        let mut b = Vec::new();
        encode(&mut b, 2, b"abc", true).unwrap();
        assert_eq!(b, b"\x05\x00\x02abc");
        assert_eq!(decode(b[1..].to_vec(), true).unwrap().0, 2);
    }
}
