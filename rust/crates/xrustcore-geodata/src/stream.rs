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
    cell::RefCell,
    fs::Metadata,
    io::{self, BufRead, BufReader, Cursor, Read, Seek},
    path::{Path, PathBuf},
    sync::Arc,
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

struct ByteReader<R: BufRead> {
    reader: R,
    total: u64,
    consumed: u64,
}

impl<R: BufRead> ByteReader<R> {
    fn new(reader: R, total: u64) -> Self {
        Self {
            reader,
            total,
            consumed: 0,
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
}

struct Scanner<R: BufRead> {
    input: ByteReader<R>,
    code: Vec<u8>,
    mode: ScanMode,
    outcome: ScanOutcome,
}

impl<R: BufRead> Scanner<R> {
    fn new(reader: R, total: u64, code: &str, mode: ScanMode) -> Self {
        Self {
            input: ByteReader::new(reader, total),
            code: code.as_bytes().to_vec(),
            mode,
            outcome: ScanOutcome {
                selected: None,
                validation: None,
            },
        }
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
        if body_len > self.input.remaining() {
            return Err(ScanError::Decode(decode_error("buffer underflow")));
        }
        let body_start = self.input.consumed;
        let body_end = body_start + body_len;
        if body_len == 0 {
            self.record_validation(index, ValidationEvent::EmptyCode);
            return Ok(());
        }
        let mut key_raw = [0u8; 10];
        let (tag, wire_type, key_len) = self.input.read_key(&mut key_raw)?;
        if self.input.consumed > body_end {
            return Err(ScanError::Decode(decode_error("buffer underflow")));
        }
        if tag == 1 {
            if wire_type != WireType::LengthDelimited {
                check_wire_type(WireType::LengthDelimited, wire_type)?;
            }
            let mut len_raw = [0u8; 10];
            let (code_len, len_len) = self.input.read_varint_raw(&mut len_raw)?;
            let prefix_len = (key_len + len_len) as u64;
            if prefix_len > body_len || code_len > body_len - prefix_len {
                return Err(ScanError::Decode(decode_error("buffer underflow")));
            }
            if code_len == 0 {
                self.record_validation(index, ValidationEvent::EmptyCode);
                self.input.skip_bytes(body_len - prefix_len)?;
                return Ok(());
            }
            if code_len == self.code.len() as u64 {
                let mut candidate = Vec::with_capacity(self.code.len());
                self.input.read_into(code_len, &mut candidate)?;
                if candidate.eq_ignore_ascii_case(&self.code) {
                    if matches!(self.mode, ScanMode::Validate) && self.outcome.selected.is_some() {
                        self.record_validation(index, ValidationEvent::DuplicateCode);
                        let consumed = self.input.consumed - body_start;
                        self.input.skip_bytes(body_len - consumed)?;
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
                    let consumed = self.input.consumed - body_start;
                    self.input.read_into(body_len - consumed, &mut body)?;
                    if self.outcome.selected.is_none() {
                        self.outcome.selected = Some((index, body));
                    }
                    return Ok(());
                }
                let consumed = self.input.consumed - body_start;
                self.input.skip_bytes(body_len - consumed)?;
                return Ok(());
            }
            let consumed = self.input.consumed - body_start;
            self.input.skip_bytes(body_len - consumed)?;
            return Ok(());
        }

        // Uncommon field order: read this entry once and look for its code
        // field without decoding its body. Real assets put the code first.
        const SLOW_PATH_LIMIT: u64 = 8 * 1024 * 1024;
        let consumed = self.input.consumed - body_start;
        if body_len <= SLOW_PATH_LIMIT {
            let mut body = Vec::with_capacity(body_len as usize);
            body.extend_from_slice(&key_raw[..key_len]);
            self.input.read_into(body_len - consumed, &mut body)?;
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
            self.input.skip_bytes(body_len - consumed)?;
        }
        Ok(())
    }

    fn run(mut self) -> Result<ScanOutcome, ScanError> {
        let mut index = 0usize;
        loop {
            if !self.input.has_more()? {
                break;
            }
            let mut key_raw = [0u8; 10];
            let (tag, wire_type, _) = self.input.read_key(&mut key_raw)?;
            if tag == 1 {
                if wire_type != WireType::LengthDelimited {
                    check_wire_type(WireType::LengthDelimited, wire_type)?;
                }
                let mut len_raw = [0u8; 10];
                let (body_len, _) = self.input.read_varint_raw(&mut len_raw)?;
                if body_len > self.input.remaining() {
                    return Err(ScanError::Decode(decode_error("buffer underflow")));
                }
                self.scan_entry(index, body_len)?;
                index += 1;
            } else {
                self.input.skip_field(wire_type, tag, 0)?;
            }
        }
        Ok(self.outcome)
    }
}

const NO_CODE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct IndexEntry {
    code_start: u32,
    code_len: u32,
    body_offset: u64,
    body_len: u64,
}

/// Per-file lightweight entry offset/code index. Built once while a runtime
/// loads a configuration and reused for multiple requested codes from the same
/// asset; it is scoped to the owning `GeoData`/registry generation, so reloads
/// rebuild it from the replacement file.
#[derive(Debug)]
pub(crate) struct AssetIndex {
    entries: Vec<IndexEntry>,
    codes: Vec<u8>,
    first_empty: Option<usize>,
    schema_compatible: bool,
}

impl ByteReader<BufReader<LimitedReader>> {
    /// For an indexed regular file we know the end offset from the bounded
    /// descriptor. Keep the existing read-ahead for clustered small entries,
    /// but don't copy whole multi-megabyte bodies to find the next header.
    fn skip_body(&mut self, count: u64) -> Result<(), ScanError> {
        let buffered = self.reader.buffer().len();
        let unread = count.saturating_sub(buffered as u64);
        if unread <= self.reader.capacity() as u64 {
            return self.skip_bytes(count);
        }
        // A seek alone would accept a file truncated while indexing it.
        // Read the final skipped byte even when this is the last entry.
        let skip = unread - 1;
        if skip
            >= self
                .reader
                .get_ref()
                .limit
                .saturating_sub(self.reader.get_ref().read)
        {
            return self.skip_bytes(count);
        }
        self.reader.consume(buffered);
        let input = self.reader.get_mut();
        input
            .file
            .seek_relative(skip as i64)
            .map_err(ScanError::Io)?;
        input.read += skip;
        self.consumed += buffered as u64 + skip;
        self.skip_bytes(1)
    }
}

impl AssetIndex {
    fn build_reader(reader: BufReader<LimitedReader>, total: u64) -> Result<Self, ScanError> {
        let mut input = ByteReader::new(reader, total);
        let mut entries = Vec::new();
        let mut codes = Vec::new();
        let mut first_empty = None;
        let mut schema_compatible = true;
        loop {
            if !input.has_more()? {
                break;
            }
            let mut key_raw = [0u8; 10];
            let (tag, wire_type, _) = input.read_key(&mut key_raw)?;
            if tag == 1 {
                if wire_type != WireType::LengthDelimited {
                    check_wire_type(WireType::LengthDelimited, wire_type)?;
                }
                let mut len_raw = [0u8; 10];
                let (body_len, _) = input.read_varint_raw(&mut len_raw)?;
                if body_len > input.remaining() {
                    return Err(ScanError::Decode(decode_error("buffer underflow")));
                }
                let index = entries.len();
                let (entry, entry_schema_compatible) =
                    index_entry(&mut input, &mut codes, body_len)?;
                schema_compatible &= entry_schema_compatible;
                if first_empty.is_none() && entry.code_start != NO_CODE && entry.code_len == 0 {
                    first_empty = Some(index);
                }
                entries.push(entry);
            } else {
                schema_compatible = false;
                input.skip_field(wire_type, tag, 0)?;
            }
        }
        Ok(Self {
            entries,
            codes,
            first_empty,
            schema_compatible,
        })
    }

    /// Whether the schema check can be answered from this index without
    /// changing its header-scan diagnostics/early-exit semantics.
    pub(crate) fn schema_header_contains(&self, code: &str) -> Option<bool> {
        if !self.schema_compatible || code.len() > 255 {
            return None;
        }
        let wanted = code.as_bytes();
        Some(self.entries.iter().any(|entry| {
            if entry.code_start == NO_CODE {
                return false;
            }
            let start = entry.code_start as usize;
            let end = start + entry.code_len as usize;
            &self.codes[start..end] == wanted
        }))
    }

    pub(crate) fn select(
        &self,
        dataset: &'static str,
        path: &Path,
        code: &str,
        mode: ScanMode,
    ) -> Result<ScanOutcome, GeoDataError> {
        let wanted = code.as_bytes();
        let mut selected: Option<(usize, IndexEntry)> = None;
        let mut validation = if matches!(mode, ScanMode::Validate) {
            self.first_empty
                .map(|index| (index, ValidationEvent::EmptyCode))
        } else {
            None
        };
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.code_start == NO_CODE || entry.code_len == 0 {
                continue;
            }
            let start = entry.code_start as usize;
            let end = start + entry.code_len as usize;
            if self.codes[start..end].eq_ignore_ascii_case(wanted) {
                if selected.is_none() {
                    selected = Some((index, *entry));
                    if matches!(mode, ScanMode::FirstMatch) {
                        break;
                    }
                } else if matches!(mode, ScanMode::Validate) {
                    if validation
                        .as_ref()
                        .is_none_or(|(validation_index, _)| index < *validation_index)
                    {
                        validation = Some((index, ValidationEvent::DuplicateCode));
                    }
                    break;
                }
            }
        }
        let selected = match selected {
            Some((index, entry)) => Some((
                index,
                read_indexed_body(dataset, path, entry.body_offset, entry.body_len)?,
            )),
            None => None,
        };
        Ok(ScanOutcome {
            selected,
            validation,
        })
    }
}

fn index_entry(
    input: &mut ByteReader<BufReader<LimitedReader>>,
    codes: &mut Vec<u8>,
    body_len: u64,
) -> Result<(IndexEntry, bool), ScanError> {
    let body_offset = input.consumed;
    if body_len == 0 {
        let code_start = u32::try_from(codes.len()).map_err(|_| {
            ScanError::Decode(decode_error("length delimiter exceeds maximum usize value"))
        })?;
        return Ok((
            IndexEntry {
                code_start,
                code_len: 0,
                body_offset,
                body_len,
            },
            false,
        ));
    }
    let body_end = body_offset + body_len;
    let mut key_raw = [0u8; 10];
    let (tag, wire_type, key_len) = input.read_key(&mut key_raw)?;
    if input.consumed > body_end {
        return Err(ScanError::Decode(decode_error("buffer underflow")));
    }
    if tag == 1 {
        if wire_type != WireType::LengthDelimited {
            check_wire_type(WireType::LengthDelimited, wire_type)?;
        }
        let mut len_raw = [0u8; 10];
        let (code_len, len_len) = input.read_varint_raw(&mut len_raw)?;
        let prefix_len = (key_len + len_len) as u64;
        if prefix_len > body_len || code_len > body_len - prefix_len {
            return Err(ScanError::Decode(decode_error("buffer underflow")));
        }
        let code_start = u32::try_from(codes.len()).map_err(|_| {
            ScanError::Decode(decode_error("length delimiter exceeds maximum usize value"))
        })?;
        input.read_into(code_len, codes)?;
        let code_len = u32::try_from(code_len).map_err(|_| {
            ScanError::Decode(decode_error("length delimiter exceeds maximum usize value"))
        })?;
        let consumed = input.consumed - body_offset;
        input.skip_body(body_len - consumed)?;
        return Ok((
            IndexEntry {
                code_start,
                code_len,
                body_offset,
                body_len,
            },
            code_len < 128,
        ));
    }
    const SLOW_PATH_LIMIT: u64 = 8 * 1024 * 1024;
    let consumed = input.consumed - body_offset;
    if body_len <= SLOW_PATH_LIMIT {
        let mut body = Vec::with_capacity(body_len as usize);
        body.extend_from_slice(&key_raw[..key_len]);
        input.read_into(body_len - consumed, &mut body)?;
        if let Some(code) = entry_code_bytes(&body) {
            let code_start = u32::try_from(codes.len()).map_err(|_| {
                ScanError::Decode(decode_error("length delimiter exceeds maximum usize value"))
            })?;
            codes.extend_from_slice(code.as_bytes());
            let code_len = u32::try_from(code.len()).map_err(|_| {
                ScanError::Decode(decode_error("length delimiter exceeds maximum usize value"))
            })?;
            return Ok((
                IndexEntry {
                    code_start,
                    code_len,
                    body_offset,
                    body_len,
                },
                false,
            ));
        }
    } else {
        input.skip_body(body_len - consumed)?;
    }
    Ok((
        IndexEntry {
            code_start: NO_CODE,
            code_len: 0,
            body_offset,
            body_len,
        },
        false,
    ))
}

fn read_indexed_body(
    dataset: &'static str,
    path: &Path,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, GeoDataError> {
    use std::io::{Seek, SeekFrom};
    use xrustcore_util::input::open_geodata_file;
    let map_open = |source: io::Error| GeoDataError::Read {
        dataset,
        path: path.to_owned(),
        source,
    };
    let (mut file, meta) = open_geodata_file(path).map_err(map_open)?;
    let start = file.stream_position().map_err(map_open)?;
    let absolute = start
        .checked_add(offset)
        .ok_or_else(|| GeoDataError::Decode {
            dataset,
            source: decode_error("buffer underflow"),
        })?;
    if absolute.checked_add(len).is_none_or(|end| end > meta.len()) {
        return Err(GeoDataError::Decode {
            dataset,
            source: decode_error("buffer underflow"),
        });
    }
    let capacity = usize::try_from(len).map_err(|_| GeoDataError::Decode {
        dataset,
        source: decode_error("length delimiter exceeds maximum usize value"),
    })?;
    file.seek(SeekFrom::Start(absolute)).map_err(map_open)?;
    let mut body = Vec::with_capacity(capacity);
    let mut reader = (&mut file).take(len);
    reader.read_to_end(&mut body).map_err(map_open)?;
    if body.len() as u64 != len {
        return Err(GeoDataError::Decode {
            dataset,
            source: decode_error("buffer underflow"),
        });
    }
    Ok(body)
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct AssetIdentity {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl AssetIdentity {
    fn from_metadata(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

fn open_asset(path: &Path) -> Result<(BufReader<LimitedReader>, u64, AssetIdentity), io::Error> {
    use xrustcore_util::input::{GEODATA_LIMIT, open_geodata_file};
    let (mut file, meta) = open_geodata_file(path)?;
    let identity = AssetIdentity::from_metadata(&meta);
    let start = file.stream_position()?;
    let total = meta.len().saturating_sub(start);
    // The reader is already positioned after the optional Lua guard; its body
    // is capped by the same limit as read_limited.
    let reader = LimitedReader {
        file,
        read: 0,
        limit: GEODATA_LIMIT as u64,
    };
    Ok((BufReader::with_capacity(64 * 1024, reader), total, identity))
}

struct CachedAssetIndex {
    path: PathBuf,
    identity: AssetIdentity,
    index: Arc<AssetIndex>,
}

thread_local! {
    static ASSET_INDEX_CACHE: RefCell<Vec<CachedAssetIndex>> = const { RefCell::new(Vec::new()) };
}

const ASSET_INDEX_CACHE_CAPACITY: usize = 8;

/// Open the lightweight index for an asset, reusing the index built for the
/// same path and file identity on this thread (including between schema
/// validation and runtime configuration loading). Reloads or replaced files
/// have a different identity and rebuild the index.
pub(crate) fn open_shared_asset_index(
    dataset: &'static str,
    path: &Path,
) -> Result<Arc<AssetIndex>, GeoDataError> {
    let (reader, total, identity) = open_asset(path).map_err(|source| GeoDataError::Read {
        dataset,
        path: path.to_owned(),
        source,
    })?;
    let cached = ASSET_INDEX_CACHE.with(|cache| {
        let cache = cache.borrow();
        cache
            .iter()
            .find(|entry| entry.path == path && entry.identity == identity)
            .map(|entry| entry.index.clone())
    });
    if let Some(index) = cached {
        return Ok(index);
    }
    let index = Arc::new(
        AssetIndex::build_reader(reader, total).map_err(|error| match error {
            ScanError::Io(source) => GeoDataError::Read {
                dataset,
                path: path.to_owned(),
                source,
            },
            ScanError::Decode(source) => GeoDataError::Decode { dataset, source },
        })?,
    );
    ASSET_INDEX_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        cache.retain(|entry| entry.path != path);
        // Drop any stale entry for the same path first, then enforce the cap.
        if cache.len() >= ASSET_INDEX_CACHE_CAPACITY {
            cache.remove(0);
        }
        cache.push(CachedAssetIndex {
            path: path.to_owned(),
            identity,
            index: index.clone(),
        });
    });
    Ok(index)
}

/// Answer the schema `checkFile` style code test from the shared asset index
/// when the file has ordinary framing. Returns `None` when the caller must use
/// its own header scanner to preserve malformed/exotic diagnostics.
pub fn schema_header_contains(path: &Path, code: &str) -> Option<bool> {
    let index = open_shared_asset_index("GeoData", path).ok()?;
    index.schema_header_contains(code)
}

pub(crate) fn scan_file(
    dataset: &'static str,
    path: &Path,
    code: &str,
    mode: ScanMode,
) -> Result<ScanOutcome, GeoDataError> {
    let (reader, total, _) = open_asset(path).map_err(|source| GeoDataError::Read {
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
    // The usual record is exactly two fields: a one-byte Domain/Full enum
    // and a short string. Leave all other encodings (including repeated
    // fields, attributes and multi-byte varints) to the generic decoder.
    if let [0x08, kind @ (2 | 3), 0x12, len @ 0..=127, bytes @ ..] = buf
        && usize::from(*len) == bytes.len()
    {
        let value = std::str::from_utf8(bytes).map_err(|_| BodyError::Fallback)?;
        let kind = if *kind == 2 { Type::Domain } else { Type::Full };
        return builder
            .push(kind, value, Vec::new())
            .map_err(BodyError::Matcher);
    }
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
    let kind_type = match Type::try_from(kind) {
        Ok(kind) => kind,
        Err(_) => {
            builder
                .check_pending_regexes()
                .map_err(BodyError::Matcher)?;
            return Err(BodyError::Matcher(MatcherError::DomainType {
                index: builder.index,
                kind,
            }));
        }
    };
    builder
        .push(kind_type, value.unwrap_or(""), attributes)
        .map_err(BodyError::Matcher)
}

fn parse_site_body(body: &[u8]) -> Result<SiteBuilder, BodyError> {
    let mut buf = body;
    let hint = (body.len() / 16).min(131_072);
    let mut builder = SiteBuilder::with_hint(hint);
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
