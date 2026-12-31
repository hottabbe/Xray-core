//! DNS wire format (RFC 1035), with EDNS OPT and opaque HTTPS data.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::{self, FromStr};

use crate::DnsError;

pub const MAX_MESSAGE_SIZE: usize = u16::MAX as usize;
const MAX_NAME_SIZE: usize = 255;
const MAX_LABEL_SIZE: usize = 63;

/// A normalized, absolute DNS name. ASCII letters are folded to lowercase.
/// Text labels may contain UTF-8 but do not support zone-file escapes.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Name(String);

impl Name {
    pub fn new(name: &str) -> Result<Self, DnsError> {
        if name == "." {
            return Ok(Self(String::from(".")));
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.len() > MAX_NAME_SIZE - 2 || !name.split('.').all(valid_label) {
            return Err(DnsError::InvalidName);
        }
        let mut fqdn = name.to_ascii_lowercase();
        fqdn.push('.');
        Ok(Self(fqdn))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_SIZE
        && !label
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '.' | '\\'))
}

impl FromStr for Name {
    type Err = DnsError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::new(name)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Numeric DNS type. Unrecognized type codes are preserved on the wire.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RecordType(pub u16);

impl RecordType {
    pub const A: Self = Self(1);
    pub const CNAME: Self = Self(5);
    pub const SOA: Self = Self(6);
    pub const PTR: Self = Self(12);
    pub const MX: Self = Self(15);
    pub const TXT: Self = Self(16);
    pub const AAAA: Self = Self(28);
    pub const SRV: Self = Self(33);
    pub const OPT: Self = Self(41);
    pub const HTTPS: Self = Self(65);
}

/// Numeric DNS class. For OPT, the field holds the advertised UDP payload size.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RecordClass(pub u16);

impl RecordClass {
    pub const IN: Self = Self(1);
}

/// DNS response code, including possible EDNS extension bits.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RCode(pub u16);

impl RCode {
    pub const NO_ERROR: Self = Self(0);
    pub const FORM_ERR: Self = Self(1);
    pub const SERV_FAIL: Self = Self(2);
    pub const NX_DOMAIN: Self = Self(3);
    pub const NOT_IMP: Self = Self(4);
    pub const REFUSED: Self = Self(5);
}

/// The fixed DNS header. Counts are derived from the sections on [`Message`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Header {
    pub id: u16,
    /// Full flags word, including opcode and the low four RCODE bits.
    pub flags: u16,
}

impl Header {
    pub const RESPONSE: u16 = 0x8000;
    pub const TRUNCATED: u16 = 0x0200;
    pub const RECURSION_DESIRED: u16 = 0x0100;

    pub fn is_response(self) -> bool {
        self.flags & Self::RESPONSE != 0
    }

    pub fn is_truncated(self) -> bool {
        self.flags & Self::TRUNCATED != 0
    }

    pub fn opcode(self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }

    pub fn rcode(self) -> RCode {
        RCode(self.flags & 0x0f)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Question {
    pub name: Name,
    pub qtype: RecordType,
    pub class: RecordClass,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub name: Name,
    pub class: RecordClass,
    /// TTL in seconds, or extended RCODE/version/flags for OPT.
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptOption {
    pub code: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(Name),
    Ptr(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    /// Each TXT character-string is an independent byte string.
    Txt(Vec<Vec<u8>>),
    /// Opaque HTTPS RDATA (RFC 9460 forbids target name compression).
    Https(Vec<u8>),
    Opt(Vec<OptOption>),
    /// Opaque data for unrecognized types. Embedded legacy compression
    /// pointers, if any, are not relocated on serialization.
    Unknown {
        rtype: RecordType,
        data: Vec<u8>,
    },
}

impl RecordData {
    pub fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::AAAA,
            Self::Cname(_) => RecordType::CNAME,
            Self::Ptr(_) => RecordType::PTR,
            Self::Mx { .. } => RecordType::MX,
            Self::Srv { .. } => RecordType::SRV,
            Self::Soa { .. } => RecordType::SOA,
            Self::Txt(_) => RecordType::TXT,
            Self::Https(_) => RecordType::HTTPS,
            Self::Opt(_) => RecordType::OPT,
            Self::Unknown { rtype, .. } => *rtype,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

impl Message {
    /// Builds a recursive IN query. Set `header.id` before sending it.
    pub fn query(name: &str, qtype: RecordType) -> Result<Self, DnsError> {
        Ok(Self::query_name(Name::new(name)?, qtype))
    }

    pub(crate) fn query_name(name: Name, qtype: RecordType) -> Self {
        Self {
            header: Header {
                id: 0,
                flags: Header::RECURSION_DESIRED,
            },
            questions: vec![Question {
                name,
                qtype,
                class: RecordClass::IN,
            }],
            ..Self::default()
        }
    }

    pub fn rcode(&self) -> RCode {
        let extended = self
            .additionals
            .iter()
            .find(|record| matches!(record.data, RecordData::Opt(_)))
            .map_or(0, |record| (record.ttl >> 24) as u16);
        RCode((extended << 4) | self.header.rcode().0)
    }

    /// Counts in wire order: questions, answers, authority, additional.
    pub fn counts(&self) -> [usize; 4] {
        [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ]
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, DnsError> {
        let mut reader = Reader::new(bytes)?;
        let (header, [qd, an, ns, ar]) = reader.header()?;
        // A root question occupies at least 5 bytes, a root RR at least 11.
        if bytes.len() - reader.pos
            < usize::from(qd) * 5 + (usize::from(an) + usize::from(ns) + usize::from(ar)) * 11
        {
            return Err(DnsError::Truncated);
        }
        let questions = (0..qd)
            .map(|_| reader.question())
            .collect::<Result<_, _>>()?;
        let answers = reader.records(an)?;
        let authorities = reader.records(ns)?;
        let additionals = reader.records(ar)?;
        if reader.pos != bytes.len() {
            return Err(DnsError::TrailingBytes);
        }
        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Serializes the message without name compression.
    pub fn to_bytes(&self) -> Result<Vec<u8>, DnsError> {
        let mut writer = Writer(Vec::new());
        writer.u16(self.header.id)?;
        writer.u16(self.header.flags)?;
        for count in self.counts() {
            writer.u16(u16::try_from(count).map_err(|_| DnsError::MessageTooLarge)?)?;
        }
        for question in &self.questions {
            writer.name(&question.name)?;
            writer.u16(question.qtype.0)?;
            writer.u16(question.class.0)?;
        }
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            writer.record(record)?;
        }
        Ok(writer.0)
    }
}

/// Builds the additional EDNS0 OPT record with an EDNS Client Subnet option
/// (RFC 7871), matching Go Xray's `genEDNS0Options` and
/// `ResourceHeader.SetEDNS0(1350, 0xfe00, true)`.
pub fn edns_client_subnet(client_ip: IpAddr) -> Record {
    Record {
        name: Name(String::from(".")),
        class: RecordClass(EDNS0_UDP_PAYLOAD_SIZE),
        ttl: EDNS0_TTL,
        data: RecordData::Opt(vec![OptOption {
            code: EDNS0_CLIENT_SUBNET,
            data: ecs_data(client_ip),
        }]),
    }
}

const EDNS0_CLIENT_SUBNET: u16 = 8;
const EDNS0_PADDING: u16 = 12;
const EDNS0_UDP_PAYLOAD_SIZE: u16 = 1350;
// SetEDNS0(1350, 0xfe00, true): ((0xfe00 >> 4) << 24) | DNSSEC OK.
const EDNS0_TTL: u32 = 0xe000_8000;

fn ecs_data(client_ip: IpAddr) -> Vec<u8> {
    let mut data = Vec::with_capacity(16);
    match client_ip {
        IpAddr::V4(ip) => {
            data.extend_from_slice(&1u16.to_be_bytes());
            data.push(24);
            data.push(0);
            data.extend_from_slice(&ip.octets()[..3]);
        }
        IpAddr::V6(ip) => {
            data.extend_from_slice(&2u16.to_be_bytes());
            data.push(96);
            data.push(0);
            data.extend_from_slice(&ip.octets()[..12]);
        }
    }
    data
}

/// Builds the EDNS0 OPT record matching Go Xray's `genEDNS0Options(clientIP,
/// padding)`: option 8 (ECS) is included when `client_ip` is set, followed by
/// option 12 (padding) with `padding` zero bytes when `padding > 0`. Returns
/// `None` when neither is requested, so no OPT record is added.
pub fn edns_options(client_ip: Option<IpAddr>, padding: usize) -> Option<Record> {
    if client_ip.is_none() && padding == 0 {
        return None;
    }
    let mut options = Vec::with_capacity(2);
    if let Some(client_ip) = client_ip {
        options.push(OptOption {
            code: EDNS0_CLIENT_SUBNET,
            data: ecs_data(client_ip),
        });
    }
    if padding > 0 {
        options.push(OptOption {
            code: EDNS0_PADDING,
            data: vec![0; padding],
        });
    }
    Some(Record {
        name: Name(String::from(".")),
        class: RecordClass(EDNS0_UDP_PAYLOAD_SIZE),
        ttl: EDNS0_TTL,
        data: RecordData::Opt(options),
    })
}

/// Checks the echoed question separately because a TC response may have an
/// incomplete record section. Returns `None` for unrelated responses.
pub fn matching_header(bytes: &[u8], query: &Message) -> Result<Option<Header>, DnsError> {
    if bytes.get(..2) != Some(query.header.id.to_be_bytes().as_slice()) {
        return Ok(None);
    }
    let mut reader = Reader::new(bytes)?;
    let (header, [qd, ..]) = reader.header()?;
    if !header.is_response() || header.opcode() != query.header.opcode() || qd != 1 {
        return Ok(None);
    }
    let question = reader.question()?;
    Ok((query.questions.as_slice() == [question]).then_some(header))
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, DnsError> {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(DnsError::MessageTooLarge);
        }
        Ok(Self {
            bytes,
            pos: 0,
            end: bytes.len(),
        })
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DnsError> {
        let end = self.pos + len;
        if end > self.end {
            return Err(DnsError::Truncated);
        }
        let value = self.bytes.get(self.pos..end).ok_or(DnsError::Truncated)?;
        self.pos = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DnsError> {
        self.take(N)?.try_into().map_err(|_| DnsError::Truncated)
    }

    fn u16(&mut self) -> Result<u16, DnsError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, DnsError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn header(&mut self) -> Result<(Header, [u16; 4]), DnsError> {
        let header = Header {
            id: self.u16()?,
            flags: self.u16()?,
        };
        Ok((header, [self.u16()?, self.u16()?, self.u16()?, self.u16()?]))
    }

    fn name(&mut self) -> Result<Name, DnsError> {
        let mut reader = Self {
            bytes: self.bytes,
            pos: self.pos,
            end: self.end,
        };
        let mut fqdn = String::new();
        let mut jumps = 0;
        loop {
            let label_pos = reader.pos;
            match reader.array::<1>()?[0] {
                0 => {
                    if jumps == 0 {
                        self.pos = reader.pos;
                    }
                    if fqdn.is_empty() {
                        fqdn.push('.');
                    }
                    fqdn.make_ascii_lowercase();
                    return Ok(Name(fqdn));
                }
                len @ 1..=63 => {
                    let label = str::from_utf8(reader.take(usize::from(len))?)
                        .map_err(|_| DnsError::InvalidName)?;
                    if !valid_label(label) || fqdn.len() + label.len() + 2 > MAX_NAME_SIZE {
                        return Err(DnsError::InvalidName);
                    }
                    fqdn.push_str(label);
                    fqdn.push('.');
                }
                high @ 0xc0..=0xff => {
                    let target =
                        usize::from(u16::from_be_bytes([high & 0x3f, reader.array::<1>()?[0]]));
                    // RFC 1035 points to prior occurrences. Each jump shrinks
                    // the readable window, forbidding overlap and cycles.
                    if target < 12 || target >= label_pos || jumps == 128 {
                        return Err(DnsError::InvalidCompression);
                    }
                    if jumps == 0 {
                        self.pos = reader.pos;
                    }
                    jumps += 1;
                    reader.pos = target;
                    reader.end = label_pos;
                }
                _ => return Err(DnsError::InvalidName),
            }
        }
    }

    fn question(&mut self) -> Result<Question, DnsError> {
        Ok(Question {
            name: self.name()?,
            qtype: RecordType(self.u16()?),
            class: RecordClass(self.u16()?),
        })
    }

    fn records(&mut self, count: u16) -> Result<Vec<Record>, DnsError> {
        (0..count).map(|_| self.record()).collect()
    }

    fn record(&mut self) -> Result<Record, DnsError> {
        let name = self.name()?;
        let rtype = RecordType(self.u16()?);
        let class = RecordClass(self.u16()?);
        let ttl = self.u32()?;
        let len = usize::from(self.u16()?);
        let pos = self.pos;
        self.take(len)?;
        let mut rdata = Self {
            bytes: self.bytes,
            pos,
            end: self.pos,
        };
        let data = rdata.record_data(rtype).map_err(|err| match err {
            DnsError::Truncated => DnsError::InvalidRecordData,
            other => other,
        })?;
        if rdata.pos != rdata.end {
            return Err(DnsError::InvalidRecordData);
        }
        Ok(Record {
            name,
            class,
            ttl,
            data,
        })
    }

    fn record_data(&mut self, rtype: RecordType) -> Result<RecordData, DnsError> {
        let data = match rtype {
            RecordType::A => RecordData::A(Ipv4Addr::from(self.array::<4>()?)),
            RecordType::AAAA => RecordData::Aaaa(Ipv6Addr::from(self.array::<16>()?)),
            RecordType::CNAME => RecordData::Cname(self.name()?),
            RecordType::PTR => RecordData::Ptr(self.name()?),
            RecordType::MX => RecordData::Mx {
                preference: self.u16()?,
                exchange: self.name()?,
            },
            RecordType::SRV => RecordData::Srv {
                priority: self.u16()?,
                weight: self.u16()?,
                port: self.u16()?,
                target: self.name()?,
            },
            RecordType::SOA => RecordData::Soa {
                mname: self.name()?,
                rname: self.name()?,
                serial: self.u32()?,
                refresh: self.u32()?,
                retry: self.u32()?,
                expire: self.u32()?,
                minimum: self.u32()?,
            },
            RecordType::TXT => {
                let mut strings = Vec::new();
                while self.pos < self.end {
                    let [len] = self.array()?;
                    strings.push(self.take(usize::from(len))?.to_vec());
                }
                if strings.is_empty() {
                    return Err(DnsError::InvalidRecordData);
                }
                RecordData::Txt(strings)
            }
            RecordType::OPT => {
                let mut options = Vec::new();
                while self.pos < self.end {
                    let code = self.u16()?;
                    let len = usize::from(self.u16()?);
                    options.push(OptOption {
                        code,
                        data: self.take(len)?.to_vec(),
                    });
                }
                RecordData::Opt(options)
            }
            RecordType::HTTPS => RecordData::Https(self.take(self.end - self.pos)?.to_vec()),
            _ => RecordData::Unknown {
                rtype,
                data: self.take(self.end - self.pos)?.to_vec(),
            },
        };
        Ok(data)
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn put(&mut self, bytes: &[u8]) -> Result<(), DnsError> {
        if bytes.len() > MAX_MESSAGE_SIZE - self.0.len() {
            return Err(DnsError::MessageTooLarge);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn u16(&mut self, value: u16) -> Result<(), DnsError> {
        self.put(&value.to_be_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<(), DnsError> {
        self.put(&value.to_be_bytes())
    }

    fn name(&mut self, name: &Name) -> Result<(), DnsError> {
        if name.as_str() != "." {
            for label in name.as_str().split_terminator('.') {
                self.put(&[label.len() as u8])?;
                self.put(label.as_bytes())?;
            }
        }
        self.put(&[0])
    }

    fn record(&mut self, record: &Record) -> Result<(), DnsError> {
        self.name(&record.name)?;
        self.u16(record.data.record_type().0)?;
        self.u16(record.class.0)?;
        self.u32(record.ttl)?;
        self.u16(0)?;
        let start = self.0.len();
        self.record_data(&record.data)?;
        // start is after the two-byte placeholder and put() caps total size.
        let len = (self.0.len() - start) as u16;
        self.0[start - 2..start].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }

    fn record_data(&mut self, data: &RecordData) -> Result<(), DnsError> {
        match data {
            RecordData::A(ip) => self.put(&ip.octets()),
            RecordData::Aaaa(ip) => self.put(&ip.octets()),
            RecordData::Cname(name) | RecordData::Ptr(name) => self.name(name),
            RecordData::Mx {
                preference,
                exchange,
            } => {
                self.u16(*preference)?;
                self.name(exchange)
            }
            RecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                self.u16(*priority)?;
                self.u16(*weight)?;
                self.u16(*port)?;
                self.name(target)
            }
            RecordData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                self.name(mname)?;
                self.name(rname)?;
                for value in [serial, refresh, retry, expire, minimum] {
                    self.u32(*value)?;
                }
                Ok(())
            }
            RecordData::Txt(strings) => {
                if strings.is_empty() {
                    return Err(DnsError::InvalidRecordData);
                }
                for string in strings {
                    let len =
                        u8::try_from(string.len()).map_err(|_| DnsError::InvalidRecordData)?;
                    self.put(&[len])?;
                    self.put(string)?;
                }
                Ok(())
            }
            RecordData::Opt(options) => {
                for option in options {
                    self.u16(option.code)?;
                    self.u16(
                        u16::try_from(option.data.len())
                            .map_err(|_| DnsError::InvalidRecordData)?,
                    )?;
                    self.put(&option.data)?;
                }
                Ok(())
            }
            RecordData::Https(bytes) => self.put(bytes),
            RecordData::Unknown { rtype, data } => match *rtype {
                RecordType::A
                | RecordType::AAAA
                | RecordType::CNAME
                | RecordType::PTR
                | RecordType::MX
                | RecordType::SRV
                | RecordType::SOA
                | RecordType::TXT
                | RecordType::OPT
                | RecordType::HTTPS => Err(DnsError::InvalidRecordData),
                _ => self.put(data),
            },
        }
    }
}
