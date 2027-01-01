//! RFC 8879. Only the Certificate **body** is compressed. The original
//! type-25 message, not the inflated certificate, goes into the transcript.
use std::{
    borrow::Cow,
    io::{Read, Write},
};

use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, enc::StandardAlloc};
use rustls::{
    CertificateCompressionAlgorithm,
    compress::{
        CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
    },
};
use xrustcore_utls::ClientHello;

use crate::{
    Error, Result,
    messages::{CERTIFICATE, COMPRESSED_CERTIFICATE, INVALID, Reader, contains, message},
};

const ZLIB: u16 = 1;
const BROTLI: u16 = 2;
const ZSTD: u16 = 3;

/// Opt in per listener. Enabling rustls' global compression features would
/// also change ClientHello and server defaults for unrelated transports.
#[derive(Debug)]
pub struct Brotli;

#[derive(Debug)]
pub struct Zlib;

/// Firefox advertises all three RFC 8879 algorithms. Bound the window
/// separately from the TLS certificate length, even for streaming frames.
#[derive(Debug)]
pub struct Zstd;

impl CertDecompressor for Zstd {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }

    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), DecompressionFailed> {
        let mut reader =
            ruzstd::decoding::StreamingDecoder::new_with_max_window_size(input, 1 << 20)
                .map_err(|_| DecompressionFailed)?;
        reader.read_exact(output).map_err(|_| DecompressionFailed)?;
        if !matches!(reader.read(&mut [0]), Ok(0)) {
            return Err(DecompressionFailed);
        }
        let (remaining, frame) = reader.into_parts();
        if !remaining.is_empty()
            || !frame.is_finished()
            || (frame.content_size() != 0 && frame.content_size() != output.len() as u64)
            || frame
                .get_checksum_from_data()
                .is_some_and(|sum| Some(sum) != frame.get_calculated_checksum())
        {
            return Err(DecompressionFailed);
        }
        Ok(())
    }
}

impl CertDecompressor for Zlib {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zlib
    }

    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), DecompressionFailed> {
        let mut decoder = flate2::Decompress::new(true);
        if matches!(
            decoder.decompress(input, output, flate2::FlushDecompress::Finish),
            Ok(flate2::Status::StreamEnd)
        ) && decoder.total_in() == input.len() as u64
            && decoder.total_out() == output.len() as u64
        {
            Ok(())
        } else {
            Err(DecompressionFailed)
        }
    }
}

impl CertDecompressor for Brotli {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }

    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), DecompressionFailed> {
        let mut state = BrotliState::new_strict(
            StandardAlloc::default(),
            StandardAlloc::default(),
            StandardAlloc::default(),
        );
        let mut remaining = input.len();
        let mut space = output.len();
        let result = BrotliDecompressStream(
            &mut remaining,
            &mut 0,
            input,
            &mut space,
            &mut 0,
            output,
            &mut 0,
            &mut state,
        );
        if matches!(result, BrotliResult::ResultSuccess) && remaining == 0 && space == 0 {
            Ok(())
        } else {
            Err(DecompressionFailed)
        }
    }
}

impl CertCompressor for Brotli {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }

    fn compress(
        &self,
        input: Vec<u8>,
        level: CompressionLevel,
    ) -> std::result::Result<Vec<u8>, CompressionFailed> {
        let quality = match level {
            CompressionLevel::Interactive => 4,
            CompressionLevel::Amortized => 6,
        };
        let mut writer = brotli::CompressorWriter::new(Vec::new(), 4096, quality, 16);
        writer.write_all(&input).map_err(|_| CompressionFailed)?;
        Ok(writer.into_inner())
    }
}

fn offered(hello: &ClientHello<'_>, alg: u16) -> Result<bool> {
    let Some(list) = hello.extension(27) else {
        return Ok(false);
    };
    let mut r = Reader(list);
    let ids = r.vec8()?;
    r.end()?;
    if ids.is_empty() || !ids.len().is_multiple_of(2) {
        return Err(INVALID);
    }
    Ok(contains(ids, alg))
}

pub(crate) fn certificate(hello: &ClientHello<'_>, cert: Vec<u8>) -> Result<Vec<u8>> {
    if !offered(hello, BROTLI)? {
        return Ok(cert);
    }
    let original = &cert[4..];
    let Ok(data) = Brotli.compress(original.to_vec(), CompressionLevel::Interactive) else {
        return Ok(cert);
    };
    if data.len() + 8 >= original.len() {
        return Ok(cert);
    }
    let mut body = BROTLI.to_be_bytes().to_vec();
    body.extend_from_slice(&cert[1..4]);
    body.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    body.extend(data);
    message(COMPRESSED_CERTIFICATE, &body)
}

pub(crate) fn body<'a>(hello: &ClientHello<'_>, raw: &'a [u8]) -> Result<Cow<'a, [u8]>> {
    let [kind, _, _, _, body @ ..] = raw else {
        return Err(INVALID);
    };
    if *kind == CERTIFICATE {
        return Ok(Cow::Borrowed(body));
    }
    let mut r = Reader(body);
    let alg = r.u16()?;
    if *kind != COMPRESSED_CERTIFICATE || !offered(hello, alg)? {
        return Err(Error::Protocol("unoffered certificate compression"));
    }
    // Apply the same 65535-byte limit as the uncompressed deframer before
    // allocating. All decoders must consume and produce *exactly* the
    // declared lengths; trailing streams or a short output are errors.
    if r.take(1)? != [0] {
        return Err(INVALID);
    }
    let size = usize::from(r.u16()?);
    let input = r.vec24()?;
    r.end()?;
    if size == 0 || input.is_empty() {
        return Err(INVALID);
    }
    let mut output = vec![0; size];
    let ok = match alg {
        BROTLI => Brotli.decompress(input, &mut output).is_ok(),
        ZLIB => Zlib.decompress(input, &mut output).is_ok(),
        ZSTD => Zstd.decompress(input, &mut output).is_ok(),
        _ => false,
    };
    if !ok {
        return Err(Error::Protocol("invalid compressed certificate"));
    }
    Ok(Cow::Owned(output))
}

#[test]
fn zstd_requires_one_complete_frame_of_exact_size() {
    // Single-segment frame, final raw block containing "abc".
    let frame = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 3, 25, 0, 0, b'a', b'b', b'c'];
    let mut out = [0; 3];
    Zstd.decompress(&frame, &mut out).unwrap();
    assert_eq!(&out, b"abc");
    assert!(Zstd.decompress(&frame, &mut [0; 2]).is_err());
    assert!(Zstd.decompress(&frame, &mut [0; 4]).is_err());
    assert!(Zstd.decompress(&frame[..11], &mut out).is_err());
    assert!(Zstd.decompress(&[frame, frame].concat(), &mut out).is_err());
}
