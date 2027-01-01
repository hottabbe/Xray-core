//! Selective, streaming readers for GeoIP and GeoSite list assets.
//!
//! The whole-dataset constructors remain available for callers that need every
//! entry. Runtime lookups usually need one code out of a multi-megabyte asset;
//! scanning the entry framing and decoding only the requested body avoids
//! compiling hundreds of unrelated matchers and keeps peak RSS close to the
//! selected entry. Top-level protobuf framing is still validated end to end so
//! malformed assets and trailing decode errors keep precedence over matcher
//! validation errors, while malformed bodies of unselected entries are skipped
//! like Go's geodat loader.

use std::{
    io::{self, BufRead, BufReader, Cursor, Read},
    path::Path,
};

use prost::{
    DecodeError, Message,
    encoding::{DecodeContext, WireType, check_wire_type, decode_key, decode_varint, skip_field},
};

use crate::{
    Cidr, GeoDataError, GeoIp, GeoIpMatcher, GeoSite, GeoSiteMatcher, MatcherError, domain::Type,
    ip::IpBuilder, site::SiteBuilder,
};

enum ScanError {
    Io(io::Error),
    Decode(DecodeError),
}

impl From<DecodeError> for ScanError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

// prost keeps its constructor doc(hidden); decoder implementations use it for
// stream-level errors that have no slice-based prost primitive equivalent.
#[allow(deprecated)]
fn decode_error(description: &'static str) -> DecodeError {
    DecodeError::new(description)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ValidationEvent {
    EmptyCode,
    DuplicateCode,
}

pub(crate) struct ScanOutcome {
    pub(crate) selected: Option<(usize, Vec<u8>)>,
    pub(crate) validation: Option<(usize, ValidationEvent)>,
}

#[derive(Clone, Copy)]
pub(crate) enum ScanMode {
    /// Match the whole-database loader's validation errors for requested codes.
    Validate,
    /// Return the first matching entry without whole-database code errors, as
    /// the raw CIDR helper did.
    FirstMatch,
}

struct Scanner<R: BufRead> {
    reader: R,
    total: u64,
    consumed: u64,
    code: Vec<u8>,
    mode: ScanMode,
    outcome: ScanOutcome,
}

impl<R: BufRead> Scanner<R> {
    fn new(reader: R, total: u64, code: &str, mode: ScanMode) -> Self {
        Self {
            reader,
            total,
            consumed: 0,
            code: code.as_bytes().to_vec(),
            mode,
            outcome: ScanOutcome {
                selected: None,
                validation: None,
            },
        }
    }

    fn has_more(&mut self) -> Result<bool, ScanError> {
        if self.consumed >= self.total {
            return Ok(false);
        }
        let buf = self.reader.fill_buf().map_err(ScanError::Io)?;
        Ok(!buf.is_empty())
    }

    fn read_byte(&mut self) -> Result<u8, ScanError> {
        let byte = {
            let buf = self.reader.fill_buf().map_err(ScanError::Io)?;
            if buf.is_empty() {
                return Err(ScanError::Decode(decode_error("buffer underflow")));
            }
            buf[0]
        };
        self.reader.consume(1);
        self.consumed += 1;
        Ok(byte)
    }

    fn read_varint_raw(&mut self, raw: &mut [u8; 10]) -> Result<(u64, usize), ScanError> {
        let mut value = 0u64;
        let mut len = 0;
        for shift in (0..=63).step_by(7) {
            let byte = self.read_byte()?;
            raw[len] = byte;
            len += 1;
            if shift == 63 && byte > 1 {
                let mut slice = &raw[..len];
                let error = decode_varint(&mut slice).expect_err("invalid varint must fail");
                return Err(ScanError::Decode(error));
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Ok((value, len));
            }
        }
        let mut slice = &raw[..len];
        let error = decode_varint(&mut slice).expect_err("overlong varint must fail");
        Err(ScanError::Decode(error))
    }

    fn read_varint(&mut self) -> Result<u64, ScanError> {
        let mut raw = [0u8; 10];
        Ok(self.read_varint_raw(&mut raw)?.0)
    }

    fn read_key(&mut self, raw: &mut [u8; 10]) -> Result<(u32, WireType, usize), ScanError> {
        let (_, len) = self.read_varint_raw(raw)?;
        let mut slice = &raw[..len];
        let (tag, wire_type) = decode_key(&mut slice)?;
        Ok((tag, wire_type, len))
    }

    fn remaining(&self) -> u64 {
        self.total.saturating_sub(self.consumed)
    }

    fn skip_bytes(&mut self, mut count: u64) -> Result<(), ScanError> {
        while count > 0 {
            let take = {
                let buf = self.reader.fill_buf().map_err(ScanError::Io)?;
                if buf.is_empty() {
                    return Err(ScanError::Decode(decode_error("buffer underflow")));
                }
                usize::try_from(count.min(buf.len() as u64)).unwrap_or(buf.len())
            };
            self.reader.consume(take);
            self.consumed += take as u64;
            count -= take as u64;
        }
        Ok(())
    }

    fn read_into(&mut self, mut count: u64, out: &mut Vec<u8>) -> Result<(), ScanError> {
        while count > 0 {
            let take = {
                let buf = self.reader.fill_buf().map_err(ScanError::Io)?;
                if buf.is_empty() {
                    return Err(ScanError::Decode(decode_error("buffer underflow")));
                }
                let take = usize::try_from(count.min(buf.len() as u64)).unwrap_or(buf.len());
                out.extend_from_slice(&buf[..take]);
                take
            };
            self.reader.consume(take);
            self.consumed += take as u64;
            count -= take as u64;
        }
        Ok(())
    }

    fn skip_field(&mut self, wire_type: WireType, tag: u32, depth: usize) -> Result<(), ScanError> {
        if depth > 100 {
            return Err(ScanError::Decode(decode_error("recursion limit reached")));
        }
        match wire_type {
            WireType::Varint => {
                self.read_varint()?;
            }
            WireType::SixtyFourBit => self.skip_bytes(8)?,
            WireType::ThirtyTwoBit => self.skip_bytes(4)?,
            WireType::LengthDelimited => {
                let len = self.read_varint()?;
                if len > self.remaining() {
                    return Err(ScanError::Decode(decode_error("buffer underflow")));
                }
                self.skip_bytes(len)?;
            }
            WireType::StartGroup => loop {
                let mut raw = [0u8; 10];
                let (inner_tag, inner_wire, _) = self.read_key(&mut raw)?;
                match inner_wire {
                    WireType::EndGroup => {
                        if inner_tag != tag {
                            return Err(ScanError::Decode(decode_error(
                                "unexpected end group tag",
                            )));
                        }
                        break;
                    }
                    _ => self.skip_field(inner_wire, inner_tag, depth + 1)?,
                }
            },
            WireType::EndGroup => {
                return Err(ScanError::Decode(decode_error("unexpected end group tag")));
            }
        }
        Ok(())
    }

    fn record_validation(&mut self, index: usize, event: ValidationEvent) {
        if matches!(self.mode, ScanMode::FirstMatch) {
            return;
        }
        if self.outcome.validation.is_none() {
            self.outcome.validation = Some((index, event));
        }
    }

    fn scan_entry(&mut self, index: usize, body_len: u64) -> Result<(), ScanError> {
        if body_len > self.remaining() {
            return Err(ScanError::Decode(decode_error("buffer underflow")));
        }
        let body_start = self.consumed;
        let body_end = body_start + body_len;
        if body_len == 0 {
            self.record_validation(index, ValidationEvent::EmptyCode);
            return Ok(());
        }
        let mut key_raw = [0u8; 10];
        let (tag, wire_type, key_len) = self.read_key(&mut key_raw)?;
        if self.consumed > body_end {
            return Err(ScanError::Decode(decode_error("buffer underflow")));
        }
        if tag == 1 {
            if wire_type != WireType::LengthDelimited {
                check_wire_type(WireType::LengthDelimited, wire_type)?;
            }
            let mut len_raw = [0u8; 10];
            let (code_len, len_len) = self.read_varint_raw(&mut len_raw)?;
            let prefix_len = (key_len + len_len) as u64;
            if prefix_len > body_len || code_len > body_len - prefix_len {
                return Err(ScanError::Decode(decode_error("buffer underflow")));
            }
            if code_len == 0 {
                self.record_validation(index, ValidationEvent::EmptyCode);
                self.skip_bytes(body_len - (key_len + len_len) as u64)?;
                return Ok(());
            }
            if code_len == self.code.len() as u64 {
                let mut candidate = Vec::with_capacity(self.code.len());
                self.read_into(code_len, &mut candidate)?;
                if candidate.eq_ignore_ascii_case(&self.code) {
                    if matches!(self.mode, ScanMode::Validate) && self.outcome.selected.is_some() {
                        self.record_validation(index, ValidationEvent::DuplicateCode);
                        let consumed = self.consumed - body_start;
                        self.skip_bytes(body_len - consumed)?;
                        return Ok(());
                    }
                    let mut body = Vec::with_capacity(usize::try_from(body_len).map_err(|_| {
                        ScanError::Decode(decode_error(
                            "length delimiter exceeds maximum usize value",
                        ))
                    })?);
                    body.extend_from_slice(&key_raw[..key_len]);
                    body.extend_from_slice(&len_raw[..len_len]);
                    body.extend_from_slice(&candidate);
                    let consumed = self.consumed - body_start;
                    self.read_into(body_len - consumed, &mut body)?;
                    if self.outcome.selected.is_none() {
                        self.outcome.selected = Some((index, body));
                    }
                    return Ok(());
                }
                let consumed = self.consumed - body_start;
                self.skip_bytes(body_len - consumed)?;
                return Ok(());
            }
            let consumed = self.consumed - body_start;
            self.skip_bytes(body_len - consumed)?;
            return Ok(());
        }

        // Uncommon field order: read this entry once and look for its code
        // field without decoding its body. Real assets put the code first.
        const SLOW_PATH_LIMIT: u64 = 8 * 1024 * 1024;
        let consumed = self.consumed - body_start;
        if body_len <= SLOW_PATH_LIMIT {
            let mut body = Vec::with_capacity(body_len as usize);
            body.extend_from_slice(&key_raw[..key_len]);
            self.read_into(body_len - consumed, &mut body)?;
            if let Some(code) = entry_code_bytes(&body) {
                if code.is_empty() {
                    self.record_validation(index, ValidationEvent::EmptyCode);
                } else if code.as_bytes().eq_ignore_ascii_case(&self.code) {
                    if matches!(self.mode, ScanMode::Validate) && self.outcome.selected.is_some() {
                        self.record_validation(index, ValidationEvent::DuplicateCode);
                    } else if self.outcome.selected.is_none() {
                        self.outcome.selected = Some((index, body));
                    }
                }
            }
        } else {
            self.skip_bytes(body_len - consumed)?;
        }
        Ok(())
    }

    fn run(mut self) -> Result<ScanOutcome, ScanError> {
        let mut index = 0usize;
        loop {
            if !self.has_more()? {
                break;
            }
            let mut key_raw = [0u8; 10];
            let (tag, wire_type, _) = self.read_key(&mut key_raw)?;
            if tag == 1 {
                if wire_type != WireType::LengthDelimited {
                    check_wire_type(WireType::LengthDelimited, wire_type)?;
                }
                let mut len_raw = [0u8; 10];
                let (body_len, _) = self.read_varint_raw(&mut len_raw)?;
                if body_len > self.remaining() {
                    return Err(ScanError::Decode(decode_error("buffer underflow")));
                }
                self.scan_entry(index, body_len)?;
                index += 1;
            } else {
                self.skip_field(wire_type, tag, 0)?;
            }
        }
        Ok(self.outcome)
    }
}

/// Find the final code string in an encoded entry body, ignoring malformed
/// unselected bodies.
fn entry_code_bytes(mut body: &[u8]) -> Option<&str> {
    let mut code = None;
    while !body.is_empty() {
        let (tag, wire_type) = decode_key(&mut body).ok()?;
        if tag == 1 {
            if wire_type != WireType::LengthDelimited {
                return None;
            }
            let len = decode_varint(&mut body).ok()?;
            if len > body.len() as u64 {
                return None;
            }
            let (head, tail) = body.split_at(len as usize);
            body = tail;
            code = std::str::from_utf8(head).ok();
            code?;
        } else if skip_field(wire_type, tag, &mut body, DecodeContext::default()).is_err() {
            return None;
        }
    }
    code
}

fn scan_reader<R: BufRead>(
    reader: R,
    total: u64,
    code: &str,
    mode: ScanMode,
) -> Result<ScanOutcome, ScanError> {
    Scanner::new(reader, total, code, mode).run()
}

pub(crate) fn scan_bytes(
    dataset: &'static str,
    bytes: &[u8],
    code: &str,
    mode: ScanMode,
) -> Result<ScanOutcome, GeoDataError> {
    scan_reader(Cursor::new(bytes), bytes.len() as u64, code, mode).map_err(|error| match error {
        ScanError::Io(source) => GeoDataError::Read {
            dataset,
            path: Path::new("").to_owned(),
            source,
        },
        ScanError::Decode(source) => GeoDataError::Decode { dataset, source },
    })
}

struct LimitedReader {
    file: std::fs::File,
    read: u64,
    limit: u64,
}

impl Read for LimitedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use xrustcore_util::input::GEODATA_LIMIT;
        let remaining = self.limit.saturating_add(1).saturating_sub(self.read);
        if remaining == 0 {
            return Err(io::Error::other(format!(
                "input exceeds {GEODATA_LIMIT} bytes"
            )));
        }
        let max = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = self.file.read(&mut buf[..max])?;
        if read == 0 {
            return Ok(0);
        }
        self.read += read as u64;
        if self.read > self.limit {
            return Err(io::Error::other(format!(
                "input exceeds {GEODATA_LIMIT} bytes"
            )));
        }
        Ok(read)
    }
}

fn open_asset(path: &Path) -> Result<(BufReader<LimitedReader>, u64), io::Error> {
    use std::io::Seek;
    use xrustcore_util::input::{GEODATA_LIMIT, open_geodata_file};
    let (mut file, meta) = open_geodata_file(path)?;
    let start = file.stream_position()?;
    let total = meta.len().saturating_sub(start);
    // The reader is already positioned after the optional Lua guard; its body
    // is capped by the same limit as read_limited.
    let reader = LimitedReader {
        file,
        read: 0,
        limit: GEODATA_LIMIT as u64,
    };
    Ok((BufReader::with_capacity(64 * 1024, reader), total))
}

pub(crate) fn scan_file(
    dataset: &'static str,
    path: &Path,
    code: &str,
    mode: ScanMode,
) -> Result<ScanOutcome, GeoDataError> {
    let (reader, total) = open_asset(path).map_err(|source| GeoDataError::Read {
        dataset,
        path: path.to_owned(),
        source,
    })?;
    scan_reader(reader, total, code, mode).map_err(|error| match error {
        ScanError::Io(source) => GeoDataError::Read {
            dataset,
            path: path.to_owned(),
            source,
        },
        ScanError::Decode(source) => GeoDataError::Decode { dataset, source },
    })
}

enum BodyError {
    Decode(DecodeError),
    Matcher(MatcherError),
    Fallback,
}

impl From<DecodeError> for BodyError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

fn take_bytes<'a>(buf: &mut &'a [u8], wire_type: WireType) -> Result<&'a [u8], BodyError> {
    check_wire_type(WireType::LengthDelimited, wire_type)?;
    let len = decode_varint(buf)?;
    if len > buf.len() as u64 {
        return Err(BodyError::Fallback);
    }
    let (head, tail) = buf.split_at(len as usize);
    *buf = tail;
    Ok(head)
}

fn take_str<'a>(buf: &mut &'a [u8], wire_type: WireType) -> Result<&'a str, BodyError> {
    let bytes = take_bytes(buf, wire_type)?;
    std::str::from_utf8(bytes).map_err(|_| BodyError::Fallback)
}

fn parse_attribute(mut buf: &[u8]) -> Result<&str, BodyError> {
    let mut key = None;
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        match tag {
            1 => key = Some(take_str(&mut buf, wire_type)?),
            2 | 3 => {
                check_wire_type(WireType::Varint, wire_type)?;
                decode_varint(&mut buf)?;
            }
            _ => skip_field(wire_type, tag, &mut buf, DecodeContext::default())?,
        }
    }
    Ok(key.unwrap_or(""))
}

fn parse_domain(buf: &[u8], builder: &mut SiteBuilder) -> Result<(), BodyError> {
    let mut buf = buf;
    let mut kind = 0i32;
    let mut value = None;
    let mut attributes = Vec::new();
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        match tag {
            1 => {
                check_wire_type(WireType::Varint, wire_type)?;
                kind = decode_varint(&mut buf)? as i32;
            }
            2 => value = Some(take_str(&mut buf, wire_type)?),
            3 => {
                let attribute = take_bytes(&mut buf, wire_type)?;
                let key = parse_attribute(attribute)?;
                attributes.push(key.to_owned());
            }
            _ => skip_field(wire_type, tag, &mut buf, DecodeContext::default())?,
        }
    }
    let kind_type = Type::try_from(kind).map_err(|_| {
        BodyError::Matcher(MatcherError::DomainType {
            index: builder.index,
            kind,
        })
    })?;
    builder
        .push(kind_type, value.unwrap_or(""), attributes)
        .map_err(BodyError::Matcher)
}

fn parse_site_body(body: &[u8]) -> Result<SiteBuilder, BodyError> {
    let mut buf = body;
    let mut builder = SiteBuilder::new();
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        match tag {
            1 => {
                let _ = take_str(&mut buf, wire_type)?;
            }
            2 => {
                let domain = take_bytes(&mut buf, wire_type)?;
                parse_domain(domain, &mut builder)?;
            }
            _ => skip_field(wire_type, tag, &mut buf, DecodeContext::default())?,
        }
    }
    Ok(builder)
}

pub(crate) fn decode_site_entry(body: &[u8], code: &str) -> Result<GeoSiteMatcher, GeoDataError> {
    match parse_site_body(body) {
        Ok(builder) => builder
            .finish()
            .map_err(|source| GeoDataError::InvalidEntry {
                dataset: "GeoSite",
                code: code.to_ascii_lowercase(),
                source,
            }),
        Err(BodyError::Decode(source)) => Err(GeoDataError::Decode {
            dataset: "GeoSite",
            source,
        }),
        Err(BodyError::Matcher(source)) => Err(GeoDataError::InvalidEntry {
            dataset: "GeoSite",
            code: code.to_ascii_lowercase(),
            source,
        }),
        Err(BodyError::Fallback) => {
            let entry = GeoSite::decode(body).map_err(|source| GeoDataError::Decode {
                dataset: "GeoSite",
                source,
            })?;
            let code = if entry.code.is_empty() {
                code.to_ascii_lowercase()
            } else {
                entry.code.to_ascii_lowercase()
            };
            GeoSiteMatcher::new(entry.domain).map_err(|source| GeoDataError::InvalidEntry {
                dataset: "GeoSite",
                code,
                source,
            })
        }
    }
}

fn parse_cidr(
    buf: &[u8],
    on_cidr: &mut impl FnMut(&[u8], u32) -> Result<(), MatcherError>,
) -> Result<(), BodyError> {
    let mut buf = buf;
    let mut ip: &[u8] = &[];
    let mut prefix = 0u32;
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        match tag {
            1 => ip = take_bytes(&mut buf, wire_type)?,
            2 => {
                check_wire_type(WireType::Varint, wire_type)?;
                prefix = decode_varint(&mut buf)? as u32;
            }
            _ => skip_field(wire_type, tag, &mut buf, DecodeContext::default())?,
        }
    }
    on_cidr(ip, prefix).map_err(BodyError::Matcher)
}

fn parse_ip_body(
    body: &[u8],
    on_cidr: &mut impl FnMut(&[u8], u32) -> Result<(), MatcherError>,
) -> Result<bool, BodyError> {
    let mut buf = body;
    let mut reverse_match = false;
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        match tag {
            1 => {
                let _ = take_str(&mut buf, wire_type)?;
            }
            2 => {
                let cidr = take_bytes(&mut buf, wire_type)?;
                parse_cidr(cidr, on_cidr)?;
            }
            3 => {
                check_wire_type(WireType::Varint, wire_type)?;
                reverse_match = decode_varint(&mut buf)? != 0;
            }
            _ => skip_field(wire_type, tag, &mut buf, DecodeContext::default())?,
        }
    }
    Ok(reverse_match)
}

pub(crate) fn decode_ip_entry_matcher(
    body: &[u8],
    code: &str,
) -> Result<GeoIpMatcher, GeoDataError> {
    let mut builder = IpBuilder::new(false);
    let result = parse_ip_body(body, &mut |ip, prefix| builder.push(ip, prefix));
    match result {
        Ok(reverse_match) => {
            builder.set_reverse_match(reverse_match);
            Ok(builder.finish())
        }
        Err(BodyError::Decode(source)) => Err(GeoDataError::Decode {
            dataset: "GeoIP",
            source,
        }),
        Err(BodyError::Matcher(source)) => Err(GeoDataError::InvalidEntry {
            dataset: "GeoIP",
            code: code.to_ascii_lowercase(),
            source,
        }),
        Err(BodyError::Fallback) => {
            let entry = GeoIp::decode(body).map_err(|source| GeoDataError::Decode {
                dataset: "GeoIP",
                source,
            })?;
            let code = if entry.code.is_empty() {
                code.to_ascii_lowercase()
            } else {
                entry.code.to_ascii_lowercase()
            };
            GeoIpMatcher::new(entry.cidr, entry.reverse_match).map_err(|source| {
                GeoDataError::InvalidEntry {
                    dataset: "GeoIP",
                    code,
                    source,
                }
            })
        }
    }
}

pub(crate) fn decode_ip_entry_cidrs(body: &[u8], code: &str) -> Result<Vec<Cidr>, GeoDataError> {
    let mut cidrs = Vec::new();
    let result = parse_ip_body(body, &mut |ip, prefix| {
        cidrs.push(Cidr {
            ip: ip.to_vec(),
            prefix,
        });
        Ok(())
    });
    match result {
        Ok(_) => Ok(cidrs),
        Err(BodyError::Decode(source)) => Err(GeoDataError::Decode {
            dataset: "GeoIP",
            source,
        }),
        Err(BodyError::Matcher(source)) => Err(GeoDataError::InvalidEntry {
            dataset: "GeoIP",
            code: code.to_ascii_lowercase(),
            source,
        }),
        Err(BodyError::Fallback) => {
            let entry = GeoIp::decode(body).map_err(|source| GeoDataError::Decode {
                dataset: "GeoIP",
                source,
            })?;
            Ok(entry.cidr)
        }
    }
}

/// Resolve the first body decode/validation outcome shared by file and bytes
/// selective loaders.
pub(crate) fn finish_scan<T>(
    dataset: &'static str,
    code: &str,
    outcome: ScanOutcome,
    compile: impl FnOnce(&[u8], &str) -> Result<T, GeoDataError>,
) -> Result<T, GeoDataError> {
    let Some((selected_index, body)) = outcome.selected else {
        if let Some((index, event)) = outcome.validation {
            return Err(validation_error(dataset, code, index, event));
        }
        return Err(GeoDataError::UnknownCode {
            dataset,
            code: code.to_owned(),
        });
    };
    match compile(&body, code) {
        Err(error @ GeoDataError::Decode { .. }) => Err(error),
        Err(error @ GeoDataError::InvalidEntry { .. }) => {
            if let Some((index, event)) = outcome.validation
                && index < selected_index
            {
                return Err(validation_error(dataset, code, index, event));
            }
            Err(error)
        }
        Ok(value) => {
            if let Some((index, event)) = outcome.validation {
                return Err(validation_error(dataset, code, index, event));
            }
            Ok(value)
        }
        Err(other) => Err(other),
    }
}

fn validation_error(
    dataset: &'static str,
    code: &str,
    index: usize,
    event: ValidationEvent,
) -> GeoDataError {
    match event {
        ValidationEvent::EmptyCode => GeoDataError::EmptyCode { dataset, index },
        ValidationEvent::DuplicateCode => GeoDataError::DuplicateCode {
            dataset,
            code: code.to_ascii_lowercase(),
        },
    }
}
